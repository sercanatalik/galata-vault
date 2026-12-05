//! The enrolment exchange between `gv enroll` on an application host and the
//! hosted UI: what each side sends, and the two things both sides compute.
//!
//! A host makes a hybrid key pair (ML-KEM-768 with X25519, as a vault's
//! keys are) and sends the public half with a name. A person approves the
//! request in the hosted UI, which mints a token and encrypts it to that
//! public key. Only the host can open it, so the token never passes through
//! a page, a clipboard or a person, and a recording of the exchange opens
//! with neither key broken alone.
//!
//! This module is the wire only: no listener, no page and no file. `gv`
//! links it without linking anything of the hosted UI. It is not part of the
//! vault protocol, and `gv-server` knows nothing of it.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::keys::KemSecret;
use crate::proto::ids::{B64, KemPub};

/// The marker every body of the exchange carries. A body with another is
/// refused: the two sides are different releases. Version 1 was the same
/// exchange with an X25519 host key; it is not served.
pub const MARKER: &str = "gv-enroll v2";

/// The release in which the exchange became version 2.
pub const SINCE: &str = "0.7.0";

/// The three routes of the enrolment listener.
pub const REQUEST: &str = "/request";
pub const COLLECT: &str = "/collect";
pub const DONE: &str = "/done";

/// The largest body the enrolment listener reads. A request carries the
/// host's 1216-byte public key in base64, 1622 characters.
pub const MAX_BODY: usize = 4 * 1024;

/// What was wrong with a body, a key or a name. It never quotes a secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollError(String);

impl EnrollError {
    fn new(m: impl Into<String>) -> EnrollError {
        EnrollError(m.into())
    }
}

impl std::fmt::Display for EnrollError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for EnrollError {}

/// `POST /request`: a host asks for a token.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub v: String,
    /// The application's name, as the owner will see it.
    pub name: String,
    /// The host's hybrid public key: 1216 bytes, base64url.
    pub public: String,
    /// The id of the token this one replaces, from the host's token file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaces: Option<String>,
}

/// The answer to a request: how to ask for its outcome.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Requested {
    pub v: String,
    pub id: String,
    /// Proves, on collection, that the caller made the request. It keeps
    /// nothing secret: what is collected opens only with the private key.
    pub collect_secret: String,
    /// Seconds until the request lapses unanswered.
    pub expires_in: u64,
}

/// `POST /collect` and `POST /done`: the requester, by what it was given.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Claim {
    pub v: String,
    pub id: String,
    pub collect_secret: String,
}

/// Where a request stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    /// Nobody has answered yet: ask again.
    Waiting,
    /// Approved: `sealed` holds the grant, and this is the one time it is
    /// given out.
    Ready,
    /// Dismissed by a person.
    Refused,
    /// Ten minutes passed unanswered, or it was approved and not collected.
    Lapsed,
    /// The service does not know the request: it restarted, or the grant
    /// was already collected.
    Gone,
}

/// The answer to a collection.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Collected {
    pub v: String,
    pub outcome: Outcome,
    /// The grant, encrypted to the request's public key. With `ready` only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed: Option<String>,
}

/// What an approval grants: the token, and where to use it.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub v: String,
    pub token: String,
    /// The vault server's address.
    pub server: String,
    /// When the token expires, in seconds since the epoch.
    pub expires_at: i64,
}

impl Drop for Grant {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.token.zeroize();
    }
}

impl std::fmt::Debug for Grant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Grant")
            .field("server", &self.server)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// Refuse a body of another version, naming both.
pub fn check_marker(v: &str) -> Result<(), EnrollError> {
    if v == MARKER {
        Ok(())
    } else {
        Err(EnrollError::new(format!(
            "this is {MARKER}, and the other side sent another version: the two are different \
             releases. Version 2 began with {SINCE}; update the older side"
        )))
    }
}

/// An application's name: what the owner reads beside the code. Lowercase
/// letters, digits, `.`, `_` and `-`, starting with a letter or digit, at
/// most 63 characters, so it cannot imitate anything else on the page.
pub fn check_name(name: &str) -> Result<(), EnrollError> {
    let ok = !name.is_empty()
        && name.len() <= 63
        && name.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'));
    if ok {
        Ok(())
    } else {
        Err(EnrollError::new(
            "an application name is 1 to 63 of a-z, 0-9, '.', '_' and '-', starting with a letter or a digit",
        ))
    }
}

/// The host's key pair. The private half never leaves the process that
/// made it, and is never written.
pub struct HostKey(KemSecret);

impl HostKey {
    pub fn generate() -> HostKey {
        HostKey(KemSecret::from_bytes(crate::keys::random_seed()))
    }

    /// The public half, as it is sent: 1216 bytes in unpadded base64url.
    pub fn public(&self) -> String {
        let public = self.0.public().expect("a generated seed has a public key");
        B64::encode_str(public.as_bytes())
    }

    /// The code the host shows, for the owner to compare.
    pub fn code(&self) -> String {
        code(&self.public()).expect("a generated key is a public key")
    }

    /// Open a grant sealed to this key. A failure says only that it did not
    /// open, or was not a grant: never what it held.
    pub fn open(&self, sealed: &str) -> Result<Grant, EnrollError> {
        use base64::Engine;
        let not_ours = || EnrollError::new("what was collected does not open with this host's key");
        // A grant is small: anything larger is not one.
        if sealed.len() > 4 * MAX_BODY {
            return Err(EnrollError::new("what was collected is not a grant"));
        }
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(sealed.trim())
            .map_err(|_| EnrollError::new("what was collected is not a grant"))?;
        let plain = self.0.open(&bytes).map_err(|_| not_ours())?;
        if plain.len() > MAX_BODY {
            return Err(EnrollError::new("what was collected is not a grant"));
        }
        let grant: Grant = serde_json::from_slice(&plain)
            .map_err(|_| EnrollError::new("what was collected is not a grant"))?;
        check_marker(&grant.v)?;
        Ok(grant)
    }
}

impl std::fmt::Debug for HostKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostKey").finish_non_exhaustive()
    }
}

/// A host's public key as sent, checked: the right length, and a key age
/// accepts (a malformed ML-KEM key or a low-order X25519 part is refused).
fn recipient(public: &str) -> Result<KemPub, EnrollError> {
    let bad = || {
        EnrollError::new(format!(
            "the public key is not a hybrid (ML-KEM-768 with X25519) key; a host on a release \
             before {SINCE} sends another kind and must be updated"
        ))
    };
    let bytes = B64::decode_str(public).map_err(|_| bad())?;
    let key = KemPub::from_slice(&bytes).ok_or_else(bad)?;
    crate::keys::kem_recipient(&key).map_err(|_| bad())?;
    Ok(key)
}

/// The code of a public key: 40 bits of its hash, as two groups of four.
/// Both sides derive it, so it is never sent, and a request that shows the
/// owner's host's code was made with that host's key.
pub fn code(public: &str) -> Result<String, EnrollError> {
    // Over the key's bytes, not its spelling: one key, one code.
    let key = recipient(public)?;
    let mut h = Sha256::new();
    h.update(b"gv-enroll v2 code\n");
    h.update(key.as_bytes());
    let digest = h.finalize();
    // Crockford's base32: no I, L, O or U, so it reads aloud and across
    // two screens.
    const SAFE: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let bits = u64::from_be_bytes([
        0, 0, 0, digest[0], digest[1], digest[2], digest[3], digest[4],
    ]);
    let mut out = String::with_capacity(9);
    for i in 0..8 {
        if i == 4 {
            out.push('-');
        }
        let five = ((bits >> (35 - 5 * i)) & 31) as usize;
        out.push(SAFE[five] as char);
    }
    Ok(out)
}

/// Encrypt `grant` to `public`. Only the holder of the private half opens
/// it.
pub fn seal(public: &str, grant: &Grant) -> Result<String, EnrollError> {
    let to = recipient(public)?;
    let plain = Zeroizing::new(
        serde_json::to_vec(grant)
            .map_err(|_| EnrollError::new("the grant could not be written"))?,
    );
    use base64::Engine;
    let sealed = crate::keys::kem_seal(&to, &plain)
        .map_err(|_| EnrollError::new("the grant could not be encrypted"))?;
    Ok(base64::engine::general_purpose::STANDARD.encode(sealed))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixed() -> HostKey {
        HostKey(KemSecret::from_bytes(Zeroizing::new([7; 32])))
    }

    fn grant() -> Grant {
        Grant {
            v: MARKER.to_owned(),
            token: "gvt1_example".to_owned(),
            server: "https://vault.example".to_owned(),
            expires_at: 1_900_000_000,
        }
    }

    #[test]
    fn the_code_is_forty_bits_of_the_public_key() {
        let key = fixed();
        let code = key.code();
        // Fixed key, fixed code: a change here changes what two releases
        // show for one request.
        assert_eq!(code, super::code(&key.public()).unwrap());
        assert_eq!(code, "GDNR-YBRH");
        assert_eq!(code.len(), 9);
        assert_eq!(&code[4..5], "-");
        assert!(
            code.chars()
                .all(|c| c == '-' || (c.is_ascii_alphanumeric() && !"ILOU".contains(c))),
            "{code}"
        );
        // Another key, another code.
        let other = HostKey::generate();
        assert_ne!(other.code(), code);
        assert_eq!(key.public().len(), 1622);
        // What a version 1 host sent, an X25519 recipient, is not a key
        // here, and the refusal names the release to update to.
        let e = super::code("age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p")
            .unwrap_err();
        assert!(e.to_string().contains(SINCE), "{e}");
        assert!(super::code("").is_err());
        // The right length is not enough: a key age refuses is refused.
        assert!(super::code(&B64::encode_str(&[0xff; KemPub::LEN])).is_err());
    }

    #[test]
    fn a_grant_opens_only_with_the_key_it_was_sealed_to() {
        let key = fixed();
        let sealed = seal(&key.public(), &grant()).unwrap();
        assert!(!sealed.contains("gvt1_"), "the token is not in clear");
        let opened = key.open(&sealed).unwrap();
        assert_eq!(opened.token, "gvt1_example");
        assert_eq!(opened.server, "https://vault.example");
        assert_eq!(opened.expires_at, 1_900_000_000);

        let e = HostKey::generate().open(&sealed).unwrap_err();
        assert!(e.to_string().contains("does not open"), "{e}");
        assert!(key.open("not a grant").is_err());
        assert!(!format!("{:?}", grant()).contains("gvt1_"));
    }

    #[test]
    fn a_body_of_another_version_is_refused() {
        assert!(check_marker(MARKER).is_ok());
        let e = check_marker("gv-enroll v1").unwrap_err();
        assert!(
            e.to_string().contains(MARKER) && e.to_string().contains(SINCE),
            "{e}"
        );

        // A grant of another version does not become a token file.
        let key = fixed();
        let mut later = grant();
        later.v = "gv-enroll v3".to_owned();
        let sealed = seal(&key.public(), &later).unwrap();
        assert!(key.open(&sealed).is_err());

        // A body with a field this version does not know is refused whole.
        let body = format!(r#"{{"v":"{MARKER}","name":"a","public":"p","extra":1}}"#);
        assert!(serde_json::from_str::<Request>(&body).is_err());
        let body = format!(r#"{{"v":"{MARKER}","name":"a","public":"p"}}"#);
        assert!(serde_json::from_str::<Request>(&body).is_ok());
    }

    #[test]
    fn application_names_are_plain() {
        for good in ["datawatch", "a", "risk-api.v2", "0day_worker"] {
            assert!(check_name(good).is_ok(), "{good}");
        }
        let long = "a".repeat(64);
        for bad in [
            "",
            "Has Space",
            "UPPER",
            "-lead",
            "a/b",
            "<b>",
            long.as_str(),
        ] {
            assert!(check_name(bad).is_err(), "{bad:?}");
        }
    }
}
