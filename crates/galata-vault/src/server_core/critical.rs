//! The journaled operations: token revocation, leaked-token reports, vault
//! rotation and vault deletion.
//!
//! Each one commits locally, writes its journal record while the transaction
//! is still open, and only then answers success. If the journal write fails,
//! the transaction rolls back and the caller gets `unavailable`, so an
//! acknowledged operation always survives a restore.
//!
//! The protocol has no rekey operation: a client re-roots a subtree by
//! creating vaults, writing records and children, and deleting old vaults
//!. Deletion is journaled here.

use std::collections::{HashMap, HashSet};

use crate::backend::{Ctx, StoreError};
use crate::proto::api::{
    AGE_HEADER, DeleteVaultResponse, ErrorCode, OWNER_SCOPE_CODE, OWNER_TOKEN_ID,
    ReportTokenRequest, RevokeResponse, RotatedVersion, RotationRequest, RotationResponse,
    report_signing_input, verify_token_kem_record, verify_token_record,
};
use crate::proto::audit::{Actor, AuditAction};
use crate::proto::descriptor::Descriptor;
use crate::proto::ids::{Key32, NameHmac, TokenId, VaultId};
use crate::proto::integrity::{IntegrityError, verify_ed25519};
use crate::proto::record::{RecordContext, RecordKind};
use crate::proto::sig::MAX_SKEW_SECS;

use crate::server_core::auth::{Caller, Need, json};
use crate::server_core::error::CoreError;
use crate::server_core::{Core, CoreResponse};

/// `DELETE /v1/tokens/{id}`: owner or admin. Forward-only: the holder keeps
/// whatever key material it already unwrapped; a rotation is the cut-off.
pub(crate) fn revoke(core: &Core, caller: &Caller, id: &str) -> Result<CoreResponse, CoreError> {
    core.require(caller, Need::Manage, AuditAction::TokenRevoke, None)?;
    let id = TokenId::from_hex(id)
        .map_err(|_| CoreError::invalid("a token id is 32 hexadecimal characters"))?;
    let (pk, ctx) = (caller.vault.pk, caller.ctx(core.now()));
    let revoked = core.critical(|s, hook| s.revoke_tokens(pk, &[id], false, ctx, hook))?;
    CoreResponse::json(200, &RevokeResponse::new(revoked))
}

/// `POST /v1/tokens/report`: whoever holds a token string may revoke it, by
/// proving possession with the token-auth key. The token string
/// itself never reaches the core: it would open the token's bundle.
pub(crate) fn report(core: &Core, body: &[u8]) -> Result<CoreResponse, CoreError> {
    let request: ReportTokenRequest = json(body, "token report")?;
    let id = request.token_id;
    let row = core
        .store()
        .token_by_id(&id)?
        .ok_or_else(CoreError::unauthorized)?;
    let now = core.now();
    if (now - request.ts).abs() > MAX_SKEW_SECS {
        return Err(CoreError::unauthorized());
    }
    verify_ed25519(
        &row.auth_pub,
        &report_signing_input(&id, request.ts),
        &request.sig,
        "report",
    )
    .map_err(|_| CoreError::unauthorized())?;
    let ctx = Ctx {
        actor: Actor::Token(id),
        now,
    };
    let pk = row.vault_pk;
    let revoked = core.critical(|s, hook| s.revoke_tokens(pk, &[id], true, ctx, hook))?;
    CoreResponse::json(200, &RevokeResponse::new(revoked))
}

fn verify_versions(
    vault_id: VaultId,
    generation: u32,
    kind: RecordKind,
    writer_pub: &Key32,
    batch: &[RotatedVersion],
) -> Result<(), IntegrityError> {
    for v in batch {
        RecordContext::new(
            vault_id,
            generation,
            kind,
            v.name_hmac,
            v.version,
            v.written_at,
            &v.name_ct.0,
            v.value_ct.as_ref().map(|c| &c.0[..]),
        )
        .verify(writer_pub, &v.sig)?;
    }
    Ok(())
}

/// `POST /v1/vault/rotations`: owner only; one atomic batch.
pub(crate) fn rotate(core: &Core, caller: &Caller, body: &[u8]) -> Result<CoreResponse, CoreError> {
    core.require(caller, Need::Owner, AuditAction::VaultRotate, None)?;
    let request: RotationRequest = json(body, "rotation batch")?;
    if request
        .secrets
        .iter()
        .chain(&request.configs)
        .filter_map(|s| s.value_ct.as_ref())
        .any(|v| !v.0.starts_with(AGE_HEADER))
    {
        return Err(CoreError::new(
            ErrorCode::NotAgeCiphertext,
            "every re-encrypted value must be age v1 ciphertext",
        ));
    }
    let vault = &caller.vault;
    if request.from_generation != vault.generation || request.from_revision != vault.revision {
        return Err(StoreError::Conflict.into());
    }

    // The new generation: owner-signed, and linked to the current one.
    let current: Descriptor = caller.descriptor()?;
    let next = request
        .descriptor
        .verify_for(&vault.vault_id, &vault.owner_sign_pub)?;
    if !next.follows(&current) {
        return Err(CoreError::new(
            ErrorCode::KeyMismatch,
            "the new descriptor does not follow the current one",
        ));
    }
    // A hybrid vault does not go back: a classical successor of a hybrid
    // generation is refused, though it is owner-signed and links by hash.
    if next.version() < current.version() {
        return Err(CoreError::new(
            ErrorCode::KeyMismatch,
            "the new descriptor is classical and the current one is hybrid; a hybrid vault does not go back",
        ));
    }
    let hybrid = next.is_hybrid();
    let age = |sealed: &[u8]| sealed.starts_with(AGE_HEADER);
    if hybrid && !age(&request.owner_bundle.sealed.0) {
        return Err(CoreError::invalid(
            "a hybrid generation's owner bundle is sealed to the owner's hybrid key",
        ));
    }
    // Every record re-signed by the new generation's writer key for its kind.
    verify_versions(
        vault.vault_id,
        next.generation,
        RecordKind::Secret,
        &next.secret_writer_pub,
        &request.secrets,
    )?;
    verify_versions(
        vault.vault_id,
        next.generation,
        RecordKind::Config,
        &next.config_writer_pub,
        &request.configs,
    )?;
    // Every bundle owner-signed for the new generation.
    request.owner_bundle.verify(
        &vault.owner_sign_pub,
        &vault.vault_id,
        &OWNER_TOKEN_ID,
        OWNER_SCOPE_CODE,
        next.generation,
    )?;
    let pk = vault.pk;
    let stored: HashMap<TokenId, _> = core
        .store()
        .tokens(pk)?
        .into_iter()
        .map(|t| {
            (
                t.token_id,
                (
                    t.scope,
                    t.box_pub,
                    t.kem_pub,
                    t.kem_record_sig.is_some(),
                    t.allow_list.is_some(),
                ),
            )
        })
        .collect();
    let next_names: HashSet<NameHmac> = request.secrets.iter().map(|v| v.name_hmac).collect();
    for t in &request.tokens {
        let (scope, box_pub, kem_pub, kem_signed, scoped) =
            stored.get(&t.token_id).ok_or_else(|| {
                CoreError::from(StoreError::IncompleteRotation(
                    "a resealed bundle names a token not in this vault",
                ))
            })?;
        t.bundle.verify(
            &vault.owner_sign_pub,
            &vault.vault_id,
            &t.token_id,
            scope.code(),
            next.generation,
        )?;
        // A record the owner signs in this rotation, for a token that had
        // none, must be for the scope and box key this server holds.
        if let Some(sig) = &t.record_sig {
            verify_token_record(
                &vault.owner_sign_pub,
                &vault.vault_id,
                &t.token_id,
                scope.code(),
                box_pub,
                sig,
            )?;
        }
        // The same for a hybrid key record: for the scope and hybrid key
        // this server holds for the token.
        if let Some(sig) = &t.kem_record_sig {
            let kem_pub = kem_pub.as_ref().ok_or_else(|| {
                CoreError::invalid("a hybrid key record names a token with no hybrid key")
            })?;
            verify_token_kem_record(
                &vault.owner_sign_pub,
                &vault.vault_id,
                &t.token_id,
                scope.code(),
                kem_pub,
                sig,
            )?;
        }
        // A read token's allow-list is indexed by the generation's name key,
        // so it is carried re-indexed, or the token would read nothing after
        // the rotation. Only a token that has one carries one, and it names
        // secrets of the new generation, each once.
        match (&t.allow_list, *scoped) {
            (None, true) => {
                return Err(CoreError::from(StoreError::IncompleteRotation(
                    "a surviving read token's allow-list is not carried into the new generation; \
                     a client that predates carrying it must be upgraded to rotate this vault",
                )));
            }
            (Some(_), false) => {
                return Err(CoreError::invalid(
                    "a rotation carries an allow-list only for a token that has one",
                ));
            }
            (Some(list), true) => {
                let mut seen = HashSet::with_capacity(list.len());
                if !list
                    .iter()
                    .all(|h| next_names.contains(h) && seen.insert(*h))
                {
                    return Err(CoreError::invalid(
                        "a carried allow-list names each secret of the new generation at most once",
                    ));
                }
            }
            (None, false) => {}
        }
        // In a hybrid generation every surviving token has a hybrid key the
        // owner signed for, and a bundle sealed to it.
        if hybrid && !((*kem_signed || t.kem_record_sig.is_some()) && age(&t.bundle.sealed.0)) {
            return Err(CoreError::from(StoreError::IncompleteRotation(
                "a surviving token has no owner-signed hybrid key, or its bundle is not sealed to one",
            )));
        }
    }
    // The children record resealed in the same step is the owner's, for
    // the version after the stored one. A vault that becomes hybrid with a
    // children record must carry it: its child keys are sealed under X25519.
    let stored_children = core.store().children(pk)?;
    match &request.children {
        Some(blob) => blob.verify(&vault.vault_id, &vault.owner_sign_pub)?,
        None if hybrid && !current.is_hybrid() && stored_children.is_some() => {
            return Err(CoreError::from(StoreError::IncompleteRotation(
                "a rotation that makes a vault hybrid reseals its children record",
            )));
        }
        None => {}
    }

    let ctx = caller.ctx(core.now());
    let generation = core.critical(|s, hook| s.apply_rotation(pk, &request, ctx, hook))?;
    CoreResponse::json(200, &RotationResponse::new(generation))
}

/// `DELETE /v1/vault`: owner only.
pub(crate) fn delete_vault(core: &Core, caller: &Caller) -> Result<CoreResponse, CoreError> {
    core.require(caller, Need::Owner, AuditAction::VaultDelete, None)?;
    let (pk, now) = (caller.vault.pk, core.now());
    core.critical(|s, hook| s.delete_vault(pk, now, hook))?;
    CoreResponse::json(200, &DeleteVaultResponse::new(caller.vault.vault_id))
}
