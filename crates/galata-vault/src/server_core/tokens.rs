//! Registering client-minted tokens (owner only), and a token's view of
//! itself.

use crate::backend::NewToken;
use crate::proto::api::{
    AGE_HEADER, ErrorCode, RegisterTokenKemRequest, RegisterTokenRequest, RegisterTokenResponse,
    Scope, TokenSelf, verify_token_kem_record, verify_token_record,
};
use crate::proto::audit::AuditAction;

use crate::server_core::auth::{Caller, Need, Principal, json};
use crate::server_core::error::CoreError;
use crate::server_core::{Core, CoreResponse};

/// `POST /v1/tokens`: owner only. The core receives two public
/// keys and an owner-signed sealed bundle; it never sees the token secret,
/// and nothing it receives derives the key that opens the bundle.
pub(crate) fn register(
    core: &Core,
    caller: &Caller,
    body: &[u8],
) -> Result<CoreResponse, CoreError> {
    core.require(caller, Need::Owner, AuditAction::TokenMint, None)?;
    let r: RegisterTokenRequest = json(body, "token registration")?;
    let ttl = if r.ttl_secs == 0 {
        r.scope.default_ttl_secs()
    } else {
        r.ttl_secs
    };
    if ttl > r.scope.max_ttl_secs() {
        return Err(CoreError::new(
            ErrorCode::TtlTooLong,
            format!(
                "a {} token lives at most {} days",
                r.scope,
                r.scope.max_ttl_secs() / 86_400
            ),
        ));
    }
    if r.allow_list.is_some() && r.scope != Scope::Read {
        return Err(CoreError::invalid(
            "only read tokens take a name allow-list",
        ));
    }
    // The bundle must be the owner's, for this token, scope and generation.
    if let Err(e) = r.bundle.verify(
        &caller.vault.owner_sign_pub,
        &caller.vault.vault_id,
        &r.token_id,
        r.scope.code(),
        r.generation,
    ) {
        core.refuse(caller, AuditAction::TokenMint, None);
        return Err(e.into());
    }
    // So must the record, when the client sends one: the owner's statement
    // of this token's scope and box key, which a later rotation relies on.
    // A client that predates records sends none, and its token is listed
    // without one.
    if let Some(sig) = &r.record_sig
        && let Err(e) = verify_token_record(
            &caller.vault.owner_sign_pub,
            &caller.vault.vault_id,
            &r.token_id,
            r.scope.code(),
            &r.box_pub,
            sig,
        )
    {
        core.refuse(caller, AuditAction::TokenMint, None);
        return Err(e.into());
    }
    // The token's hybrid key travels with the owner's record of it, and a
    // record that does not verify is refused like the other.
    match (&r.kem_pub, &r.kem_record_sig) {
        (Some(kem_pub), Some(sig)) => {
            if let Err(e) = verify_token_kem_record(
                &caller.vault.owner_sign_pub,
                &caller.vault.vault_id,
                &r.token_id,
                r.scope.code(),
                kem_pub,
                sig,
            ) {
                core.refuse(caller, AuditAction::TokenMint, None);
                return Err(e.into());
            }
        }
        (None, None) => {}
        _ => {
            return Err(CoreError::invalid(
                "a token's hybrid key and the owner's record of it are sent together",
            ));
        }
    }
    // In a hybrid generation the bundle is sealed to that key: a token
    // without one, or with a bundle that is not an age file, has nothing a
    // hybrid generation may hold.
    if caller.descriptor()?.is_hybrid()
        && (r.kem_pub.is_none() || !r.bundle.sealed.0.starts_with(AGE_HEADER))
    {
        return Err(CoreError::invalid(
            "a token in a hybrid vault is registered with its hybrid key, and its bundle sealed to it",
        ));
    }
    let now = core.now();
    let token = NewToken {
        token_id: r.token_id,
        auth_pub: r.auth_pub,
        box_pub: r.box_pub,
        scope: r.scope,
        expires_at: now + ttl as i64,
        bundle: r.bundle,
        generation: r.generation,
        allow_list: r.allow_list,
        record_sig: r.record_sig,
        kem_pub: r.kem_pub,
        kem_record_sig: r.kem_record_sig,
    };
    let limits = core.policy().limits;
    let row = core
        .store()
        .register_token(caller.vault.pk, &token, caller.ctx(now), &limits)?;
    let response = RegisterTokenResponse::new(row.token_id, row.expires_at);
    CoreResponse::json(201, &response)
}

/// `GET /v1/tokens/self`: everything the calling token needs to verify its
/// vault from the vault id in its token string.
pub(crate) fn whoami(caller: &Caller) -> Result<CoreResponse, CoreError> {
    let Principal::Token(t) = &caller.principal else {
        return Err(CoreError::invalid(
            "the owner has no token; use GET /v1/vault for the owner bundle",
        ));
    };
    CoreResponse::json(200, &token_self(caller, t, None))
}

/// What a token is told about itself. `kem_registered` is given by a
/// registration that just succeeded, and read from the row otherwise.
fn token_self(
    caller: &Caller,
    t: &crate::backend::TokenRow,
    registered: Option<bool>,
) -> TokenSelf {
    TokenSelf::new(
        t.token_id,
        caller.vault.vault_id,
        t.scope,
        t.expires_at,
        t.allow_list.clone(),
        caller.vault.owner_sign_pub,
        caller.vault.descriptor.clone(),
        t.bundle.clone(),
    )
    .with_kem_registered(registered.unwrap_or_else(|| kem_settled(t, caller.vault.generation)))
}

/// Whether the hybrid key on record for a token still counts: the owner
/// signed for it, or its holder proved it for the current generation.
fn kem_settled(t: &crate::backend::TokenRow, generation: u32) -> bool {
    t.kem_record_sig.is_some()
        || (t.kem_pub.is_some() && t.kem_proof.is_some_and(|p| p.generation == generation))
}

/// `PUT /v1/tokens/self/kem`: a token registers the hybrid key its bundle
/// is to be sealed to once the vault is hybrid, with a proof keyed by the
/// bundle it holds. The core cannot check the proof (it holds no bundle
/// key); the owner does, before it seals anything to the key. Once only.
/// Answers as `GET /v1/tokens/self` does, with `kem_registered` set.
pub(crate) fn register_kem(
    core: &Core,
    caller: &Caller,
    body: &[u8],
) -> Result<CoreResponse, CoreError> {
    let Principal::Token(t) = &caller.principal else {
        return Err(CoreError::invalid(
            "the owner derives its own hybrid key; only a token registers one",
        ));
    };
    let r: RegisterTokenKemRequest = json(body, "hybrid key registration")?;
    if r.proof.generation != caller.vault.generation {
        return Err(CoreError::new(
            ErrorCode::StaleGeneration,
            "the proof is for another generation than the vault's current one",
        ));
    }
    core.store()
        .set_token_kem(caller.vault.pk, &t.token_id, &r.kem_pub, &r.proof)?;
    CoreResponse::json(200, &token_self(caller, t, Some(true)))
}
