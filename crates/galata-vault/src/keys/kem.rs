//! The hybrid recipient: ML-KEM-768 + X25519, exactly as age's
//! `mlkem768x25519` implements it.
//!
//! A hybrid secret is a 32-byte seed, like every other secret here, so the
//! bundles, tokens and node keys that carry one keep their layouts. Its
//! public half is 1216 bytes ([`KemPub`]). What is sealed to it is an age v1
//! file in the binary format with that one recipient: the same construction
//! for a secret value, a bundle, the children record and a child key.
//!
//! age builds its hybrid identity and recipient only from their Bech32
//! strings (`AGE-SECRET-KEY-PQ-1…`, `age1pq1…`), so this is the one place
//! those strings are made. The recipient string is far past the length the
//! `bech32` crate's own checksum type admits; [`Long`] is the same checksum
//! without that limit, which is how age itself encodes it. The tests check
//! the conversion against keys age generated.

use std::str::FromStr;

use crate::keys::KeyError;
use crate::proto::ids::KemPub;
use bech32::primitives::decode::CheckedHrpstring;
use bech32::{Checksum, Hrp};
use zeroize::Zeroizing;

const SECRET_HRP: Hrp = Hrp::parse_unchecked("age-secret-key-pq-");
const PUBLIC_HRP: Hrp = Hrp::parse_unchecked("age1pq");

/// Bech32's checksum, with no bound on the string's length.
enum Long {}

impl Checksum for Long {
    type MidstateRepr = u32;
    const CODE_LENGTH: usize = usize::MAX;
    const CHECKSUM_LENGTH: usize = 6;
    const GENERATOR_SH: [u32; 5] = <bech32::Bech32 as Checksum>::GENERATOR_SH;
    const TARGET_RESIDUE: u32 = <bech32::Bech32 as Checksum>::TARGET_RESIDUE;
}

/// A hybrid secret: the seed age expands into the ML-KEM-768 and X25519
/// keys.
#[derive(Clone)]
pub struct KemSecret(Zeroizing<[u8; 32]>);

impl std::fmt::Debug for KemSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KemSecret(<redacted>)")
    }
}

impl KemSecret {
    pub fn from_bytes(bytes: Zeroizing<[u8; 32]>) -> KemSecret {
        KemSecret(bytes)
    }

    /// The public half, computed by age.
    pub fn public(&self) -> Result<KemPub, KeyError> {
        kem_public(&self.0)
    }

    /// Open what was sealed to this key.
    pub(crate) fn open(&self, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        kem_open(&self.0, sealed)
    }
}

pub(crate) fn kem_identity(seed: &[u8; 32]) -> Result<age::pq::Identity, KeyError> {
    // Encoding refuses only a string over the checksum's length limit, and
    // this one has none. Any failure is a key that cannot be used.
    let encoded = Zeroizing::new(
        bech32::encode_upper::<Long>(SECRET_HRP, seed).map_err(|_| KeyError::Unseal)?,
    );
    age::pq::Identity::from_str(&encoded).map_err(|_| KeyError::Unseal)
}

/// The recipient for a hybrid public key. age refuses a key that is not a
/// well-formed ML-KEM-768 encapsulation key, and one whose X25519 part is a
/// low-order point.
pub(crate) fn kem_recipient(public: &KemPub) -> Result<age::pq::Recipient, KeyError> {
    let encoded = bech32::encode::<Long>(PUBLIC_HRP, public.as_bytes())
        .map_err(|_| KeyError::BadHybridKey)?;
    age::pq::Recipient::from_str(&encoded).map_err(|_| KeyError::BadHybridKey)
}

/// The hybrid public key of a 32-byte seed.
pub(crate) fn kem_public(seed: &[u8; 32]) -> Result<KemPub, KeyError> {
    let public = kem_identity(seed)?.to_public().to_string();
    let checked = CheckedHrpstring::new::<Long>(&public).map_err(|_| KeyError::BadHybridKey)?;
    let bytes: Vec<u8> = checked.byte_iter().collect();
    KemPub::from_slice(&bytes).ok_or(KeyError::BadHybridKey)
}

/// Seal `plaintext` to a hybrid key: an age v1 file, binary, one
/// `mlkem768x25519` recipient.
pub(crate) fn kem_seal(to: &KemPub, plaintext: &[u8]) -> Result<Vec<u8>, KeyError> {
    age::encrypt(&kem_recipient(to)?, plaintext).map_err(|_| KeyError::Encrypt("a hybrid seal"))
}

/// Open what [`kem_seal`] made. A file to any other recipient, an X25519
/// one included, does not open.
pub(crate) fn kem_open(seed: &[u8; 32], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    age::decrypt(&kem_identity(seed)?, sealed)
        .map(Zeroizing::new)
        .map_err(|_| KeyError::Unseal)
}

#[cfg(test)]
mod tests {
    use super::*;
    use age::secrecy::ExposeSecret;

    fn seed_of(identity: &age::pq::Identity) -> [u8; 32] {
        let s = identity.to_string();
        let checked = CheckedHrpstring::new::<Long>(s.expose_secret()).unwrap();
        let bytes: Vec<u8> = checked.byte_iter().collect();
        bytes.try_into().unwrap()
    }

    /// age's own keys survive the trip through raw bytes, unchanged.
    #[test]
    fn conversion_agrees_with_age_generated_keys() {
        for _ in 0..4 {
            let theirs = age::pq::Identity::generate();
            let seed = seed_of(&theirs);
            let ours = kem_identity(&seed).unwrap();
            assert_eq!(
                ours.to_string().expose_secret(),
                theirs.to_string().expose_secret()
            );
            let public = kem_public(&seed).unwrap();
            assert_eq!(public.as_bytes().len(), 1216);
            assert_eq!(
                kem_recipient(&public).unwrap().to_string(),
                theirs.to_public().to_string()
            );
        }
    }

    #[test]
    fn what_is_sealed_opens_only_with_its_key_and_is_an_age_file() {
        let seed = [7u8; 32];
        let public = kem_public(&seed).unwrap();
        let sealed = kem_seal(&public, b"keys").unwrap();
        assert!(sealed.starts_with(b"age-encryption.org/v1\n-> mlkem768x25519 "));
        assert_eq!(kem_open(&seed, &sealed).unwrap().as_slice(), b"keys");
        assert!(matches!(
            kem_open(&[8u8; 32], &sealed),
            Err(KeyError::Unseal)
        ));
        let mut cut = sealed.clone();
        cut.pop();
        assert!(matches!(kem_open(&seed, &cut), Err(KeyError::Unseal)));
    }

    /// A classical age file does not open with a hybrid key, even one made
    /// from the same 32 bytes.
    #[test]
    #[allow(deprecated, reason = "the classical recipient is the thing refused")]
    fn an_x25519_file_does_not_open_with_a_hybrid_key() {
        let seed = [9u8; 32];
        let classical = age::x25519::Identity::generate();
        let ct = age::encrypt(&classical.to_public(), b"v").unwrap();
        assert!(matches!(kem_open(&seed, &ct), Err(KeyError::Unseal)));
    }

    #[test]
    fn a_malformed_public_key_is_refused() {
        // Not an encapsulation key: every coefficient out of range.
        let junk = KemPub::from_slice(&[0xff; KemPub::LEN]).unwrap();
        assert!(matches!(kem_recipient(&junk), Err(KeyError::BadHybridKey)));
        // A valid ML-KEM half with a low-order X25519 point (all zeros).
        let mut bytes = *kem_public(&[1u8; 32]).unwrap().as_bytes();
        bytes[1184..].fill(0);
        let low_order = KemPub::from_slice(&bytes).unwrap();
        assert!(matches!(
            kem_recipient(&low_order),
            Err(KeyError::BadHybridKey)
        ));
        assert!(matches!(
            kem_seal(&low_order, b"x"),
            Err(KeyError::BadHybridKey)
        ));
    }
}
