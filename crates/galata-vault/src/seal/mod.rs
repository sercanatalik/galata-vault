//! The only crate that can read a secret value: age v1 encryption to a
//! descriptor's public keys, decryption with a generation's private keys,
//! signed records, and the rotation batch that re-encrypts a whole vault.
//!
//! **Implementation detail of galata-vault.** No semver guarantee beyond the
//! workspace version: applications depend on the `galata-vault` crate. The
//! formats this crate implements are specified in the repository's
//! `docs/spec/`, and their stability promise lives there, not in this API.
//!
//! **Client-only.** `galata-vault-cli` links it. `galata-vault-server` and `galata-vault-mcp`
//! must not, and the linkage guards in `scripts/` fail the build if one does.
//!
//! Non-test code never panics on its input: `unwrap`, `expect` and `panic!`
//! are denied outside `#[cfg(test)]`. Integration tests and benches are
//! separate crates, and
//! exempt.

mod envelope;
mod keys;
#[cfg(test)]
mod properties;
mod record;
mod rotation;
#[cfg(feature = "vectors")]
pub mod vectors;

pub use envelope::{
    ConfigFormat, EnvelopeContext, EnvelopeFault, MAX_NAME_LEN, Opened, OpenedConfig, open_config,
    open_value, seal_config, seal_value,
};
pub use keys::{
    config_public_key, new_config_keypair, new_hybrid_config_keypair, new_hybrid_vault_keypair,
    new_vault_keypair, vault_public_key,
};
pub use record::{
    OpenedRecord, Writer, WrittenRecord, open_config_record, open_name, open_secret, verify_listed,
    verify_meta, verify_version,
};
pub use rotation::{
    NotReady, Rotation, RotationPlan, Unsigned, build_rotation, build_rotation_plan,
    build_rotation_with,
};

use crate::keys::KeyError;
use crate::proto::ids::TokenId;
use crate::proto::integrity::IntegrityError;

fn unsigned_tokens(ids: &[TokenId]) -> String {
    let list = ids
        .iter()
        .map(|id| id.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "{} token{} no owner-signed record ({list}), so the key the server names for {} \
         cannot be checked and a rotation would seal the new keys to it unverified; \
         revoke {} in this rotation and mint again, or trust the server's entry once \
         (on the command line: `rotate --revoke-unsigned` or `rotate --trust-unsigned`)",
        ids.len(),
        if ids.len() == 1 { " has" } else { "s have" },
        if ids.len() == 1 { "it" } else { "them" },
        if ids.len() == 1 { "it" } else { "them" },
    )
}

fn allow_list_not_carried(ids: &[TokenId]) -> String {
    let list = ids
        .iter()
        .map(|id| id.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "{} read token{} an allow-list naming a secret this vault does not hold ({list}), so          {} cannot be carried into the new generation; revoke {} (`token revoke`), rotate,          and mint again",
        ids.len(),
        if ids.len() == 1 { " has" } else { "s have" },
        if ids.len() == 1 { "it" } else { "they" },
        if ids.len() == 1 { "it" } else { "them" },
    )
}

fn tokens_not_ready(ids: &[TokenId]) -> String {
    let list = ids
        .iter()
        .map(|id| id.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "{} token{} not registered a hybrid key ({list}), so {} bundle cannot be sealed for a \
         hybrid vault; start each application once on this release and rotate again, or \
         revoke {} in this rotation (on the command line: `rotate --revoke-not-ready`)",
        ids.len(),
        if ids.len() == 1 { " has" } else { "s have" },
        if ids.len() == 1 { "its" } else { "their" },
        if ids.len() == 1 { "it" } else { "them" },
    )
}

#[derive(Debug, thiserror::Error)]
pub enum SealError {
    #[error("the ciphertext is not age v1")]
    NotAge,
    #[error("the value does not decrypt with this key")]
    Decrypt,
    #[error("the value's envelope is malformed: {0}")]
    Envelope(EnvelopeFault),
    #[error("the value belongs to a different record name; the server may have swapped entries")]
    NameMismatch,
    #[error("the value's envelope names a different {0} than the record")]
    Binding(&'static str),
    #[error("record names are at most {MAX_NAME_LEN} bytes")]
    NameTooLong,
    #[error("the public key is not a valid X25519 key")]
    BadPublicKey,
    #[error("age encryption failed: {0}")]
    Encrypt(String),
    #[error(transparent)]
    Key(#[from] KeyError),
    #[error(transparent)]
    Integrity(#[from] IntegrityError),
    #[error("the keys are for generation {bundle}, the record or vault is at generation {vault}")]
    StaleGeneration { bundle: u32, vault: u32 },
    #[error("a rotation needs the vault's token list; request status as the owner")]
    TokensNotVisible,
    #[error("token {0} is not in this vault")]
    UnknownToken(TokenId),
    /// A token's entry in the server's list does not carry the record the
    /// owner signed for it: its scope or its box key is not the one the
    /// owner registered. Nothing was built or sent.
    #[error(
        "token {0}: the server's entry for it does not match the record the owner signed \
         (its scope or its box key was changed); nothing was sealed to it"
    )]
    ForgedTokenRecord(TokenId),
    /// A token's hybrid key in the server's list is not one its holder
    /// proved: the proof was not made with the keys of that token's bundle.
    /// Nothing was built or sent.
    #[error(
        "token {0}: the hybrid key the server lists for it was not proved by the token's \
         holder (the key or the token's scope was changed); nothing was sealed to it"
    )]
    ForgedTokenKey(TokenId),
    /// Tokens with no verified hybrid key, in a rotation that makes the
    /// vault hybrid. Nothing was built or sent.
    #[error("{}", tokens_not_ready(.0))]
    TokensNotReady(Vec<TokenId>),
    /// Tokens the owner never signed a record for: registered before
    /// records existed, or stripped of theirs. Nothing was built or sent.
    #[error("{}", unsigned_tokens(.0))]
    UnsignedTokens(Vec<TokenId>),
    /// Read tokens whose allow-list names a secret this vault does not
    /// hold, so it cannot be re-indexed for the new generation. Nothing was
    /// built or sent.
    #[error("{}", allow_list_not_carried(.0))]
    AllowListNotCarried(Vec<TokenId>),
    #[error(
        "the ciphertext holds a {found}, not a {expected}; the server may have swapped entries"
    )]
    KindMismatch {
        expected: &'static str,
        found: &'static str,
    },
    /// Something the server holds uses a value this build does not know (a
    /// token scope, a record kind). Nothing was built or sent.
    #[error("{0}; upgrade this client to do this")]
    UnsupportedByClient(String),
}
