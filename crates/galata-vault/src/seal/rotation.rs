//! The rotation batch: everything the server needs to move a
//! vault to a new generation in one transaction. Owner-only.
//!
//! Built entirely on the client, from what the server already stores:
//! 1. a fresh generation: vault and config keypairs, name key and both writer
//!    keys, named by a new descriptor linked to the current one by hash and
//!    signed by the owner;
//! 2. every retained secret and config version, **verified against the
//!    current descriptor first** (so a forged record is refused rather than
//!    laundered into the new generation), then re-encrypted and re-signed
//!    with its original version and write time;
//! 3. owner-signed bundles for the owner and every surviving token, each
//!    getting exactly what its scope allows, **sealed only to a box key the
//!    owner itself signed for**: the token list comes from the server, and
//!    a bundle sealed to a key or a scope the server chose would hand it the
//!    new generation;
//! 4. the tokens to revoke, dropped in the same transaction.
//!
//! A rotation is also how a vault becomes hybrid. When the plan asks for it
//! the new generation's keys are ML-KEM-768 + X25519, every bundle is sealed
//! to its holder's hybrid key, and the children record is resealed in the
//! same batch. A token's hybrid key is checked like its box key: by a record
//! the owner signed, or, for a token minted before the vault was hybrid, by
//! the holder's proof made with its own bundle keys, which the owner then
//! signs a record for. A hybrid vault never rotates back.
//!
//! The server applies all of it or none of it, and refuses a batch built from
//! a stale revision, missing any retained version, or failing any signature.

use std::collections::HashMap;

use crate::keys::{
    FullBundle, KeyError, OwnerKeys, seal_child_key, seal_for_scope, seal_owner_bundle,
    verify_kem_proof,
};
use crate::proto::api::{
    ResealedBundle, RotatedVersion, RotationRequest, SecretVersion, VaultStatus,
};
use crate::proto::children::{ChildEntry, ChildMode, ChildrenRecord};
use crate::proto::descriptor::Descriptor;
use crate::proto::ids::{B64, EncKey, NameHmac, TokenId};
use crate::proto::record::RecordKind;

use crate::seal::SealError;
use crate::seal::record::{Writer, open_config_record, open_secret};

/// What a rotation does with a surviving token that has no owner-signed
/// record ([`crate::proto::api::token_record_signing_input`]): one registered
/// by a client that predates records, or one whose record the server left
/// out. The owner cannot tell the two apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum Unsigned {
    /// Stop, naming the tokens. Nothing is built.
    #[default]
    Refuse,
    /// Take the server's entry as it stands, this once, and sign a record
    /// for it so that it cannot be changed afterwards. If the server already
    /// changed it, this seals the new generation to the server's key.
    Trust,
    /// Revoke them in this rotation.
    Revoke,
}

/// What a rotation that makes a vault hybrid does with a surviving token
/// that has no verified hybrid key: its holder has not run a release that
/// registers one, or registered it before an earlier rotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum NotReady {
    /// Stop, naming the tokens. Nothing is built.
    #[default]
    Refuse,
    /// Revoke them in this rotation.
    Revoke,
    /// Rotate without making the vault hybrid this time. For a rotation
    /// that must not wait on anyone, as the one that follows revoking a
    /// leaked token. Read by the caller that builds the plan: the builder
    /// itself stops as for [`NotReady::Refuse`], and the caller builds again
    /// with [`RotationPlan::hybrid`] off.
    Stay,
}

/// What a rotation is asked to do beyond moving to fresh keys.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct RotationPlan<'a> {
    /// Tokens to revoke in the batch.
    pub revoke: &'a [TokenId],
    pub unsigned: Unsigned,
    /// Make the next generation hybrid. Asked for when the server accepts
    /// hybrid generations; a vault that is already hybrid stays hybrid
    /// whatever this says.
    pub hybrid: bool,
    pub not_ready: NotReady,
    /// The vault's children record as it stands, opened, with its version:
    /// resealed in the batch when the vault becomes hybrid. `None` when the
    /// vault has no children record.
    pub children: Option<(&'a ChildrenRecord, u64)>,
}

impl<'a> RotationPlan<'a> {
    pub fn new(revoke: &'a [TokenId]) -> RotationPlan<'a> {
        RotationPlan {
            revoke,
            ..RotationPlan::default()
        }
    }

    pub fn unsigned(mut self, unsigned: Unsigned) -> Self {
        self.unsigned = unsigned;
        self
    }

    pub fn hybrid(mut self, hybrid: bool) -> Self {
        self.hybrid = hybrid;
        self
    }

    pub fn not_ready(mut self, not_ready: NotReady) -> Self {
        self.not_ready = not_ready;
        self
    }

    pub fn children(mut self, children: Option<(&'a ChildrenRecord, u64)>) -> Self {
        self.children = children;
        self
    }
}

pub struct Rotation {
    pub request: RotationRequest,
    /// Whether this rotation takes a classical vault to a hybrid generation.
    pub upgrades: bool,
    /// Tokens whose hybrid key was verified by the holder's proof and given
    /// an owner-signed record in this rotation.
    pub upgraded: Vec<TokenId>,
    /// Tokens that had no verified hybrid key and were revoked
    /// ([`NotReady::Revoke`]).
    pub left_behind: Vec<TokenId>,
    /// Tokens that had no record and were given one ([`Unsigned::Trust`]).
    pub adopted: Vec<TokenId>,
    /// Tokens that had no record and were revoked ([`Unsigned::Revoke`]),
    /// beyond the ones the caller named.
    pub dropped: Vec<TokenId>,
    /// The new generation, for the caller to keep using once the server accepts.
    pub new_bundle: FullBundle,
    pub new_descriptor: Descriptor,
}

impl std::fmt::Debug for Rotation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Rotation")
            .field("to_generation", &self.new_bundle.generation)
            .field("secrets", &self.request.secrets.len())
            .field("configs", &self.request.configs.len())
            .field("tokens", &self.request.tokens.len())
            .field("revoke", &self.request.revoke.len())
            .finish()
    }
}

/// `secrets` and `configs` must be every retained version of each kind (the
/// server refuses an incomplete batch). `current` is the owner's bundle for
/// `descriptor`, which the caller has verified.
#[allow(clippy::too_many_arguments)]
pub fn build_rotation_with(
    owner: &OwnerKeys,
    status: &VaultStatus,
    descriptor: &Descriptor,
    current: &FullBundle,
    secrets: &[SecretVersion],
    configs: &[SecretVersion],
    revoke: &[TokenId],
    unsigned: Unsigned,
    now: i64,
) -> Result<Rotation, SealError> {
    build_rotation_plan(
        owner,
        status,
        descriptor,
        current,
        secrets,
        configs,
        &RotationPlan::new(revoke).unsigned(unsigned),
        now,
    )
}

/// The key a token's next bundle is sealed to, once checked.
enum TokenKey {
    /// The X25519 box key the owner signed for.
    Box,
    /// A hybrid key the owner already signed for.
    Signed,
    /// A hybrid key the holder proved; the owner signs for it now.
    Proved,
}

/// The children record resealed for a hybrid vault: the same entries, each
/// sealed child key opened with the box key and sealed again to the hybrid
/// key.
fn hybrid_children(
    owner: &OwnerKeys,
    record: &ChildrenRecord,
) -> Result<ChildrenRecord, SealError> {
    let to = owner.seal_key(true)?;
    let mut out = ChildrenRecord::new_hybrid();
    for child in record.children() {
        let mode = match &child.mode {
            ChildMode::Sealed { key_ct } => {
                let key = owner.open_child_key(&key_ct.0, record.is_hybrid())?;
                ChildMode::Sealed {
                    key_ct: B64(seal_child_key(&to, &owner.vault_id(), &key)?),
                }
            }
            other => other.clone(),
        };
        out.insert(ChildEntry::new(child.seg.clone(), child.created_at, mode))
            .map_err(KeyError::Children)?;
    }
    Ok(out)
}

/// As [`build_rotation_with`], with everything a rotation can be asked for
/// ([`RotationPlan`]): revocations, tokens without a record, and making the
/// vault hybrid.
#[allow(clippy::too_many_arguments)]
pub fn build_rotation_plan(
    owner: &OwnerKeys,
    status: &VaultStatus,
    descriptor: &Descriptor,
    current: &FullBundle,
    secrets: &[SecretVersion],
    configs: &[SecretVersion],
    plan: &RotationPlan<'_>,
    now: i64,
) -> Result<Rotation, SealError> {
    let (revoke, unsigned) = (plan.revoke, plan.unsigned);
    // A hybrid vault stays hybrid: there is no way back to X25519 alone.
    let hybrid = descriptor.is_hybrid() || plan.hybrid;
    let upgrades = hybrid && !descriptor.is_hybrid();
    if current.generation != status.generation || descriptor.generation != status.generation {
        return Err(SealError::StaleGeneration {
            bundle: current.generation,
            vault: status.generation,
        });
    }
    let tokens = status.tokens.as_ref().ok_or(SealError::TokensNotVisible)?;
    // Every surviving token's bundle is resealed for its scope. A scope this
    // build does not know has no bundle kind here: refuse before anything is
    // built, rather than reseal it as something else or leave it out.
    if let Some(t) = tokens
        .iter()
        .filter(|t| !revoke.contains(&t.token_id))
        .find(|t| t.scope.known().is_none())
    {
        return Err(SealError::UnsupportedByClient(format!(
            "token {} has scope {:?}, which this client does not know, so it cannot reseal its bundle",
            t.token_id,
            t.scope.unknown().unwrap_or("?")
        )));
    }
    if let Some(unknown) = revoke
        .iter()
        .find(|id| !tokens.iter().any(|t| &t.token_id == *id))
    {
        return Err(SealError::UnknownToken(*unknown));
    }
    // The list is the server's. Before anything is sealed to a token, its
    // scope and box key must be the ones this owner signed for it.
    let mut revoke = revoke.to_vec();
    let (mut adopted, mut dropped, mut refused) = (Vec::new(), Vec::new(), Vec::new());
    for t in tokens {
        if revoke.contains(&t.token_id) {
            continue;
        }
        let scope = t.scope.get().ok_or_else(|| {
            SealError::UnsupportedByClient(format!("token {} has an unknown scope", t.token_id))
        })?;
        match &t.record_sig {
            Some(sig) => owner
                .verify_token_record(&t.token_id, scope.code(), &t.box_pub, sig)
                .map_err(|_| SealError::ForgedTokenRecord(t.token_id))?,
            None => match unsigned {
                Unsigned::Refuse => refused.push(t.token_id),
                Unsigned::Trust => adopted.push(t.token_id),
                Unsigned::Revoke => dropped.push(t.token_id),
            },
        }
    }
    if !refused.is_empty() {
        return Err(SealError::UnsignedTokens(refused));
    }
    revoke.extend(&dropped);

    // A hybrid generation's bundles go to hybrid keys, and the list that
    // names those is the server's too. Each must be one the owner signed
    // for, or one its holder proved with the keys of the bundle its signed
    // scope holds; the owner then signs for it. A token with neither is not
    // ready: its holder has yet to run a release that registers a key.
    let mut keys = Vec::with_capacity(tokens.len());
    let (mut upgraded, mut left_behind, mut not_ready) = (Vec::new(), Vec::new(), Vec::new());
    for t in tokens {
        if revoke.contains(&t.token_id) {
            continue;
        }
        if !hybrid {
            keys.push((t.token_id, TokenKey::Box));
            continue;
        }
        let scope = t.scope.get().ok_or_else(|| {
            SealError::UnsupportedByClient(format!("token {} has an unknown scope", t.token_id))
        })?;
        match (&t.kem_pub, &t.kem_record_sig, &t.kem_proof) {
            (Some(kem_pub), Some(sig), _) => {
                owner
                    .verify_token_kem_record(&t.token_id, scope.code(), kem_pub, sig)
                    .map_err(|_| SealError::ForgedTokenRecord(t.token_id))?;
                keys.push((t.token_id, TokenKey::Signed));
            }
            // A proof is keyed by the current generation's bundle, which is
            // classical here: in a hybrid vault every token has a record.
            (Some(kem_pub), None, Some(proof))
                if upgrades && proof.generation == current.generation =>
            {
                verify_kem_proof(
                    current,
                    scope,
                    &owner.vault_id(),
                    &t.token_id,
                    kem_pub,
                    proof,
                )
                .map_err(|_| SealError::ForgedTokenKey(t.token_id))?;
                upgraded.push(t.token_id);
                keys.push((t.token_id, TokenKey::Proved));
            }
            _ => match plan.not_ready {
                NotReady::Refuse | NotReady::Stay => not_ready.push(t.token_id),
                NotReady::Revoke => left_behind.push(t.token_id),
            },
        }
    }
    if !not_ready.is_empty() {
        return Err(SealError::TokensNotReady(not_ready));
    }
    revoke.extend(&left_behind);
    let revoke = revoke.as_slice();

    let next = if hybrid {
        FullBundle::generate_hybrid(status.generation + 1)?
    } else {
        FullBundle::generate(status.generation + 1)
    };
    let next_descriptor = next.descriptor(owner.vault_id(), descriptor.hash(), now);

    let mut rotated_secrets = Vec::with_capacity(secrets.len());
    {
        let w = Writer {
            descriptor: &next_descriptor,
            name_key: &next.name_key,
            writer: &next.secret_writer,
        };
        for v in secrets {
            let opened = open_secret(descriptor, &current.name_key, &current.vault_secret, v)?;
            let rec = match &opened.value {
                Some(value) => w.secret(&opened.name, value, v.version, v.written_at)?,
                None => w.tombstone(RecordKind::Secret, &opened.name, v.version, v.written_at)?,
            };
            rotated_secrets.push(RotatedVersion::new(
                v.name_hmac,
                v.version,
                rec.name_hmac,
                B64(rec.name_ct),
                rec.value_ct.map(B64),
                v.written_at,
                rec.sig,
            ));
        }
    }

    let mut rotated_configs = Vec::with_capacity(configs.len());
    {
        let w = Writer {
            descriptor: &next_descriptor,
            name_key: &next.name_key,
            writer: &next.config_writer,
        };
        for v in configs {
            let opened =
                open_config_record(descriptor, &current.name_key, &current.config_secret, v)?;
            let rec = match (&opened.value, opened.format) {
                (Some(body), Some(format)) => {
                    w.config(&opened.name, format, body, v.version, v.written_at)?
                }
                _ => w.tombstone(RecordKind::Config, &opened.name, v.version, v.written_at)?,
            };
            rotated_configs.push(RotatedVersion::new(
                v.name_hmac,
                v.version,
                rec.name_hmac,
                B64(rec.name_ct),
                rec.value_ct.map(B64),
                v.written_at,
                rec.sig,
            ));
        }
    }

    // Each generation indexes names with its own key, so a read token's
    // allow-list is carried over by re-indexing each name it holds: the old
    // index of every retained secret version and its new one are both in
    // the batch. An index that names no retained secret cannot be carried;
    // the rotation stops and names the token rather than leave it reading
    // nothing, or reading a name it was never meant to.
    let reindex: HashMap<NameHmac, NameHmac> = rotated_secrets
        .iter()
        .map(|v| (v.old_name_hmac, v.name_hmac))
        .collect();
    let mut allow_lists = HashMap::new();
    let mut unmapped = Vec::new();
    for t in tokens.iter().filter(|t| !revoke.contains(&t.token_id)) {
        let Some(list) = &t.allow_list else { continue };
        let mut next_list: Vec<NameHmac> = Vec::with_capacity(list.len());
        for h in list {
            match reindex.get(h) {
                Some(n) if !next_list.contains(n) => next_list.push(*n),
                Some(_) => {}
                None => {
                    unmapped.push(t.token_id);
                    break;
                }
            }
        }
        allow_lists.insert(t.token_id, next_list);
    }
    if !unmapped.is_empty() {
        return Err(SealError::AllowListNotCarried(unmapped));
    }

    let mut resealed = Vec::with_capacity(tokens.len());
    for t in tokens.iter().filter(|t| !revoke.contains(&t.token_id)) {
        let scope = t.scope.get().ok_or_else(|| {
            SealError::UnsupportedByClient(format!("token {} has an unknown scope", t.token_id))
        })?;
        let key = keys
            .iter()
            .find(|(id, _)| *id == t.token_id)
            .map(|(_, key)| key);
        let (holder, kem_record) = match (key, &t.kem_pub) {
            (Some(TokenKey::Box), _) => (EncKey::X25519(t.box_pub), None),
            (Some(TokenKey::Signed), Some(kem_pub)) => (EncKey::Hybrid(kem_pub.clone()), None),
            (Some(TokenKey::Proved), Some(kem_pub)) => (
                EncKey::Hybrid(kem_pub.clone()),
                Some(owner.sign_token_kem_record(&t.token_id, scope.code(), kem_pub)),
            ),
            // Every surviving token was given a key above.
            _ => return Err(SealError::TokensNotReady(vec![t.token_id])),
        };
        let bundle = seal_for_scope(owner, &holder, &t.token_id, scope, &next)?;
        let record = adopted
            .contains(&t.token_id)
            .then(|| owner.sign_token_record(&t.token_id, scope.code(), &t.box_pub));
        resealed.push(
            ResealedBundle::new(t.token_id, bundle)
                .with_record(record)
                .with_kem_record(kem_record)
                .with_allow_list(allow_lists.remove(&t.token_id)),
        );
    }

    // Becoming hybrid reseals the children record in the same step, so no
    // child key is left under X25519 alone.
    let children = match (upgrades, plan.children) {
        (true, Some((record, version))) => {
            Some(owner.seal_children(version + 1, &hybrid_children(owner, record)?)?)
        }
        _ => None,
    };

    Ok(Rotation {
        request: RotationRequest::new(
            status.generation,
            status.revision,
            owner.sign_descriptor(&next_descriptor),
            seal_owner_bundle(owner, &next)?,
            rotated_secrets,
            rotated_configs,
            resealed,
            revoke.to_vec(),
        )
        .with_children(children),
        upgrades,
        upgraded,
        left_behind,
        adopted,
        dropped,
        new_bundle: next,
        new_descriptor: next_descriptor,
    })
}

/// [`build_rotation_with`], refusing while a surviving token has no
/// owner-signed record ([`Unsigned::Refuse`]).
#[allow(clippy::too_many_arguments)]
pub fn build_rotation(
    owner: &OwnerKeys,
    status: &VaultStatus,
    descriptor: &Descriptor,
    current: &FullBundle,
    secrets: &[SecretVersion],
    configs: &[SecretVersion],
    revoke: &[TokenId],
    now: i64,
) -> Result<Rotation, SealError> {
    build_rotation_with(
        owner,
        status,
        descriptor,
        current,
        secrets,
        configs,
        revoke,
        Unsigned::Refuse,
        now,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{NodeKey, TokenKeys};
    use crate::proto::api::{Limits, Scope, TokenSummary};
    use crate::proto::audit::Actor;
    use crate::proto::ids::Hash32;
    use crate::seal::ConfigFormat;
    use crate::seal::record::{WrittenRecord, verify_version};

    struct Fixture {
        owner: OwnerKeys,
        status: VaultStatus,
        descriptor: Descriptor,
        current: FullBundle,
        secrets: Vec<SecretVersion>,
        configs: Vec<SecretVersion>,
        tokens: Vec<(Scope, TokenKeys)>,
    }

    fn as_version(w: WrittenRecord) -> SecretVersion {
        let tombstone = w.value_ct.is_none();
        SecretVersion::new(
            w.name_hmac,
            w.version,
            B64(w.name_ct),
            w.value_ct.map(B64),
            w.generation,
            w.written_at,
            Actor::Owner,
            tombstone,
            w.sig,
        )
    }

    fn fixture() -> Fixture {
        let owner = NodeKey::generate().owner();
        let current = FullBundle::generate(1);
        let descriptor = current.descriptor(owner.vault_id(), Hash32([0; 32]), 0);
        let sw = Writer {
            descriptor: &descriptor,
            name_key: &current.name_key,
            writer: &current.secret_writer,
        };
        let secrets = vec![
            as_version(sw.secret("DATABASE_URL", b"postgres://a", 1, 101).unwrap()),
            as_version(sw.secret("DATABASE_URL", b"postgres://b", 2, 102).unwrap()),
            as_version(sw.tombstone(RecordKind::Secret, "OLD_KEY", 1, 103).unwrap()),
        ];
        let cw = Writer {
            descriptor: &descriptor,
            name_key: &current.name_key,
            writer: &current.config_writer,
        };
        let configs = vec![
            as_version(
                cw.config("app", ConfigFormat::Toml, b"a = 1\r\n", 1, 201)
                    .unwrap(),
            ),
            as_version(
                cw.config("app", ConfigFormat::Toml, b"a = 2", 2, 202)
                    .unwrap(),
            ),
            as_version(cw.tombstone(RecordKind::Config, "gone", 1, 203).unwrap()),
        ];
        let tokens: Vec<(Scope, TokenKeys)> = Scope::ALL
            .into_iter()
            .map(|s| (s, TokenKeys::generate(owner.vault_id())))
            .collect();
        let status = VaultStatus::new(
            owner.vault_id(),
            1,
            9,
            owner.sign_pub(),
            owner.box_pub(),
            owner.sign_descriptor(&descriptor),
            1,
            0,
            0,
            None,
            0,
            Limits::default(),
            Some(
                tokens
                    .iter()
                    .map(|(scope, t)| {
                        TokenSummary::new(t.id(), *scope, 0, 0, t.box_pub(), None).with_record(
                            Some(owner.sign_token_record(&t.id(), scope.code(), &t.box_pub())),
                        )
                    })
                    .collect(),
            ),
            None,
        );
        Fixture {
            owner,
            status,
            descriptor,
            current,
            secrets,
            configs,
            tokens,
        }
    }

    fn rotated_as_version(r: &RotatedVersion) -> SecretVersion {
        SecretVersion::new(
            r.name_hmac,
            r.version,
            r.name_ct.clone(),
            r.value_ct.clone(),
            2,
            r.written_at,
            Actor::Owner,
            r.value_ct.is_none(),
            r.sig,
        )
    }

    #[test]
    fn a_rotation_re_encrypts_re_signs_and_reseals() {
        let f = fixture();
        let revoked = f.tokens[2].1.id(); // the read token
        let r = build_rotation_with(
            &f.owner,
            &f.status,
            &f.descriptor,
            &f.current,
            &f.secrets,
            &f.configs,
            &[revoked],
            Unsigned::Refuse,
            500,
        )
        .unwrap();
        let next = &r.new_bundle;
        let nd = &r.new_descriptor;
        assert_eq!(next.generation, 2);
        assert!(nd.follows(&f.descriptor), "linked by hash");
        assert_eq!(
            r.request
                .descriptor
                .verify_for(&f.owner.vault_id(), &f.owner.sign_pub())
                .unwrap(),
            *nd
        );
        assert!(next.matches(nd));

        for (old, new) in f.secrets.iter().zip(&r.request.secrets) {
            let v = rotated_as_version(new);
            verify_version(nd, RecordKind::Secret, &v).unwrap();
            let after = open_secret(nd, &next.name_key, &next.vault_secret, &v).unwrap();
            let before = open_secret(
                &f.descriptor,
                &f.current.name_key,
                &f.current.vault_secret,
                old,
            )
            .unwrap();
            assert_eq!(after.name, before.name);
            assert_eq!(after.version, before.version);
            assert_eq!(after.written_at, before.written_at);
            assert_eq!(
                after.value.as_deref().map(|v| v.to_vec()),
                before.value.as_deref().map(|v| v.to_vec())
            );
            // The old generation's keys neither verify nor open the new record.
            assert!(verify_version(&f.descriptor, RecordKind::Secret, &v).is_err());
        }
        for new in &r.request.configs {
            let v = rotated_as_version(new);
            verify_version(nd, RecordKind::Config, &v).unwrap();
            open_config_record(nd, &next.name_key, &next.config_secret, &v).unwrap();
        }

        let owner_full = f
            .owner
            .open_own_bundle(&r.request.owner_bundle, 2, false)
            .unwrap();
        assert!(owner_full.matches(nd));
        assert_eq!(r.request.revoke, vec![revoked]);
        assert_eq!(r.request.tokens.len(), f.tokens.len() - 1);
        for resealed in &r.request.tokens {
            let (scope, keys) = f
                .tokens
                .iter()
                .find(|(_, t)| t.id() == resealed.token_id)
                .unwrap();
            let bundle = keys
                .open_bundle(&resealed.bundle, &f.owner.sign_pub(), *scope, 2, false)
                .unwrap();
            assert!(bundle.matches(nd), "{scope}");
        }
    }

    #[test]
    fn a_forged_record_is_refused_not_laundered() {
        let f = fixture();
        let mut forged = f.secrets.clone();
        forged[0].sig = crate::proto::ids::Sig64([0; 64]);
        assert!(
            build_rotation_with(
                &f.owner,
                &f.status,
                &f.descriptor,
                &f.current,
                &forged,
                &f.configs,
                &[],
                Unsigned::Refuse,
                0
            )
            .is_err()
        );
    }

    #[test]
    fn stale_or_incomplete_inputs_are_refused() {
        let f = fixture();
        let old = FullBundle::generate(0);
        assert!(matches!(
            build_rotation_with(
                &f.owner,
                &f.status,
                &f.descriptor,
                &old,
                &f.secrets,
                &f.configs,
                &[],
                Unsigned::Refuse,
                0
            ),
            Err(SealError::StaleGeneration { .. })
        ));
        let mut no_tokens = f.status.clone();
        no_tokens.tokens = None;
        assert!(matches!(
            build_rotation_with(
                &f.owner,
                &no_tokens,
                &f.descriptor,
                &f.current,
                &f.secrets,
                &f.configs,
                &[],
                Unsigned::Refuse,
                0
            ),
            Err(SealError::TokensNotVisible)
        ));
        assert!(matches!(
            build_rotation_with(
                &f.owner,
                &f.status,
                &f.descriptor,
                &f.current,
                &f.secrets,
                &f.configs,
                &[TokenId([7; 16])],
                Unsigned::Refuse,
                0
            ),
            Err(SealError::UnknownToken(_))
        ));
    }

    fn rotate(
        f: &Fixture,
        status: &VaultStatus,
        unsigned: Unsigned,
    ) -> Result<Rotation, SealError> {
        build_rotation_with(
            &f.owner,
            status,
            &f.descriptor,
            &f.current,
            &f.secrets,
            &f.configs,
            &[],
            unsigned,
            0,
        )
    }

    /// What a malicious server would do: name its own key for a token that
    /// reads secrets, and wait for the owner to rotate.
    #[test]
    fn a_box_key_the_owner_did_not_sign_for_is_never_sealed_to() {
        let f = fixture();
        let read = f
            .tokens
            .iter()
            .find(|(s, _)| *s == Scope::Read)
            .unwrap()
            .1
            .id();
        let servers = TokenKeys::generate(f.owner.vault_id());
        for unsigned in [Unsigned::Refuse, Unsigned::Trust, Unsigned::Revoke] {
            let mut status = f.status.clone();
            let entry = status
                .tokens
                .as_mut()
                .unwrap()
                .iter_mut()
                .find(|t| t.token_id == read)
                .unwrap();
            entry.box_pub = servers.box_pub();
            assert!(matches!(
                rotate(&f, &status, unsigned),
                Err(SealError::ForgedTokenRecord(id)) if id == read
            ));
        }
    }

    /// The other substitution: a token that may only list names, reported as
    /// one that holds every key.
    #[test]
    fn a_scope_the_owner_did_not_sign_for_gets_no_bundle() {
        let f = fixture();
        let meta = f
            .tokens
            .iter()
            .find(|(s, _)| *s == Scope::Meta)
            .unwrap()
            .1
            .id();
        let mut status = f.status.clone();
        let entry = status
            .tokens
            .as_mut()
            .unwrap()
            .iter_mut()
            .find(|t| t.token_id == meta)
            .unwrap();
        entry.scope = Scope::Admin.into();
        assert!(matches!(
            rotate(&f, &status, Unsigned::Trust),
            Err(SealError::ForgedTokenRecord(id)) if id == meta
        ));
        // Nor does a record signed by someone else pass.
        let other = NodeKey::generate().owner();
        let mut status = f.status.clone();
        let entry = &mut status.tokens.as_mut().unwrap()[0];
        let scope = entry.scope.get().unwrap();
        entry.record_sig =
            Some(other.sign_token_record(&entry.token_id, scope.code(), &entry.box_pub));
        assert!(matches!(
            rotate(&f, &status, Unsigned::Refuse),
            Err(SealError::ForgedTokenRecord(_))
        ));
    }

    /// A token with no record cannot be checked, and stripping a record is
    /// how a server would make a signed token look like an old one.
    #[test]
    fn a_token_without_a_record_stops_the_rotation_until_the_owner_decides() {
        let f = fixture();
        let mut status = f.status.clone();
        let bare: Vec<TokenId> = {
            let tokens = status.tokens.as_mut().unwrap();
            tokens[1].record_sig = None;
            tokens[3].record_sig = None;
            vec![tokens[1].token_id, tokens[3].token_id]
        };
        match rotate(&f, &status, Unsigned::Refuse) {
            Err(SealError::UnsignedTokens(ids)) => assert_eq!(ids, bare),
            other => panic!("expected UnsignedTokens, got {other:?}"),
        }
        let e = rotate(&f, &status, Unsigned::Refuse)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("--revoke-unsigned") && e.contains("--trust-unsigned"),
            "{e}"
        );

        // Revoked: they are in the revoke list and get no bundle.
        let r = rotate(&f, &status, Unsigned::Revoke).unwrap();
        assert_eq!(r.dropped, bare);
        assert!(r.adopted.is_empty());
        assert_eq!(r.request.revoke, bare);
        assert_eq!(r.request.tokens.len(), f.tokens.len() - 2);
        assert!(r.request.tokens.iter().all(|t| !bare.contains(&t.token_id)));
        assert!(r.request.tokens.iter().all(|t| t.record_sig.is_none()));

        // Trusted: each gets a bundle and a record the owner's key verifies,
        // for the scope and key the list named. The others carry none.
        let r = rotate(&f, &status, Unsigned::Trust).unwrap();
        assert_eq!(r.adopted, bare);
        assert!(r.dropped.is_empty() && r.request.revoke.is_empty());
        assert_eq!(r.request.tokens.len(), f.tokens.len());
        for resealed in &r.request.tokens {
            let entry = status
                .tokens
                .as_ref()
                .unwrap()
                .iter()
                .find(|t| t.token_id == resealed.token_id)
                .unwrap();
            match &resealed.record_sig {
                Some(sig) => {
                    assert!(bare.contains(&resealed.token_id));
                    f.owner
                        .verify_token_record(
                            &entry.token_id,
                            entry.scope.get().unwrap().code(),
                            &entry.box_pub,
                            sig,
                        )
                        .unwrap();
                }
                None => assert!(!bare.contains(&resealed.token_id)),
            }
        }
        // A token the caller revokes needs no record.
        let r = build_rotation_with(
            &f.owner,
            &status,
            &f.descriptor,
            &f.current,
            &f.secrets,
            &f.configs,
            &bare,
            Unsigned::Refuse,
            0,
        )
        .unwrap();
        assert_eq!(r.request.revoke, bare);
    }
}
