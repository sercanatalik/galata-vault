//! Raw vault and config keys ⇄ age's identities and recipients.
//!
//! Bundles carry a vault or config secret as 32 raw bytes, and the API
//! carries the public keys the same way. age constructs its X25519
//! identity and recipient only from their bech32 strings
//! (`AGE-SECRET-KEY-1…`, `age1…`), so this is the one place those strings are
//! built. The tests check the conversion against keys age itself generated.
//!
//! age 0.13 marks its X25519 recipient deprecated: it does not hold against
//! an attacker who can break 256-bit curves. It stays here because a
//! classical generation is still read and written until its vault is
//! upgraded; nothing new is created with it. A hybrid generation's keys go
//! through `crate::keys::kem`, which does the same for age's
//! `mlkem768x25519` recipient.

use std::io::{Read, Write};
use std::iter;
use std::str::FromStr;

use crate::keys::{
    ConfigSecret, KeyError, VaultSecret, kem_identity, kem_recipient, random_config_secret,
    random_vault_secret,
};
use crate::proto::ids::{EncKey, Key32};
use bech32::{Bech32, Hrp};
use zeroize::Zeroizing;

use crate::seal::SealError;

// Evaluated at compile time: `parse_unchecked` is a `const fn`, so an
// invalid HRP here fails the build instead of a call at run time.
const SECRET_HRP: Hrp = Hrp::parse_unchecked("age-secret-key-");
const PUBLIC_HRP: Hrp = Hrp::parse_unchecked("age");

fn x25519_identity(secret: &[u8; 32]) -> Result<age::x25519::Identity, SealError> {
    // Encoding refuses only a string over bech32's length limit; 32 bytes
    // are far below it. Any failure is a key that cannot be used.
    let encoded = Zeroizing::new(
        bech32::encode_upper::<Bech32>(SECRET_HRP, secret).map_err(|_| SealError::Decrypt)?,
    );
    age::x25519::Identity::from_str(&encoded).map_err(|_| SealError::Decrypt)
}

/// The age identity for 32 secret bytes: X25519 for a classical secret, the
/// hybrid identity for a hybrid one. The two never open each other's files.
fn identity_of(secret: &[u8; 32], hybrid: bool) -> Result<Box<dyn age::Identity>, SealError> {
    Ok(if hybrid {
        Box::new(kem_identity(secret).map_err(|_| SealError::Decrypt)?)
    } else {
        Box::new(x25519_identity(secret)?)
    })
}

pub(crate) fn identity(secret: &VaultSecret) -> Result<Box<dyn age::Identity>, SealError> {
    identity_of(secret.as_bytes(), secret.is_hybrid())
}

pub(crate) fn config_identity(secret: &ConfigSecret) -> Result<Box<dyn age::Identity>, SealError> {
    identity_of(secret.as_bytes(), secret.is_hybrid())
}

#[allow(
    deprecated,
    reason = "classical generations are written until their vault is upgraded"
)]
fn x25519_recipient(public: &Key32) -> Result<age::x25519::Recipient, SealError> {
    let encoded =
        bech32::encode::<Bech32>(PUBLIC_HRP, &public.0).map_err(|_| SealError::BadPublicKey)?;
    age::x25519::Recipient::from_str(&encoded).map_err(|_| SealError::BadPublicKey)
}

/// The age recipient for a generation's public key.
pub(crate) fn recipient(public: &EncKey) -> Result<Box<dyn age::Recipient>, SealError> {
    Ok(match public {
        EncKey::X25519(k) => Box::new(x25519_recipient(k)?),
        EncKey::Hybrid(k) => Box::new(kem_recipient(k).map_err(|_| SealError::BadPublicKey)?),
    })
}

/// An age v1 file, binary, to exactly this one recipient.
pub(crate) fn age_encrypt(
    recipient: &dyn age::Recipient,
    plaintext: &[u8],
) -> Result<Vec<u8>, SealError> {
    let fail = |e: &dyn std::fmt::Display| SealError::Encrypt(e.to_string());
    let encryptor = age::Encryptor::with_recipients(iter::once(recipient)).map_err(|e| fail(&e))?;
    let mut ciphertext = Vec::with_capacity(plaintext.len() + 256);
    let mut writer = encryptor
        .wrap_output(&mut ciphertext)
        .map_err(|e| fail(&e))?;
    writer.write_all(plaintext).map_err(|e| fail(&e))?;
    writer.finish().map_err(|e| fail(&e))?;
    Ok(ciphertext)
}

/// Open a binary age v1 file with one identity.
pub(crate) fn age_decrypt(
    identity: &dyn age::Identity,
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, SealError> {
    let decryptor = age::Decryptor::new_buffered(ciphertext).map_err(|_| SealError::Decrypt)?;
    let mut reader = decryptor
        .decrypt(iter::once(identity))
        .map_err(|_| SealError::Decrypt)?;
    let mut plaintext = Zeroizing::new(Vec::new());
    reader
        .read_to_end(&mut plaintext)
        .map_err(|_| SealError::Decrypt)?;
    Ok(plaintext)
}

/// The public key of a vault secret, computed by age: X25519, or hybrid.
pub fn vault_public_key(secret: &VaultSecret) -> Result<EncKey, SealError> {
    Ok(secret.public())
}

/// The public key of a config secret, computed by age.
pub fn config_public_key(secret: &ConfigSecret) -> Result<EncKey, SealError> {
    Ok(secret.public())
}

fn key_error(e: KeyError) -> SealError {
    SealError::Encrypt(e.to_string())
}

/// A fresh classical keypair for a new vault generation's secrets.
pub fn new_vault_keypair() -> Result<(VaultSecret, EncKey), SealError> {
    let secret = random_vault_secret();
    let public = secret.public();
    Ok((secret, public))
}

/// A fresh classical keypair for a new vault generation's configs.
pub fn new_config_keypair() -> Result<(ConfigSecret, EncKey), SealError> {
    let secret = random_config_secret();
    let public = secret.public();
    Ok((secret, public))
}

/// A fresh hybrid keypair for a new vault generation's secrets.
pub fn new_hybrid_vault_keypair() -> Result<(VaultSecret, EncKey), SealError> {
    let secret = VaultSecret::hybrid(crate::keys::random_seed()).map_err(key_error)?;
    let public = secret.public();
    Ok((secret, public))
}

/// A fresh hybrid keypair for a new vault generation's configs.
pub fn new_hybrid_config_keypair() -> Result<(ConfigSecret, EncKey), SealError> {
    let secret = ConfigSecret::hybrid(crate::keys::random_seed()).map_err(key_error)?;
    let public = secret.public();
    Ok((secret, public))
}

#[cfg(test)]
mod tests {
    use super::*;
    use age::secrecy::ExposeSecret;

    /// age's own keys survive the trip through raw bytes, unchanged.
    #[test]
    #[allow(
        deprecated,
        reason = "the classical path is checked against age's own X25519 keys"
    )]
    fn conversion_agrees_with_age_generated_keys() {
        for _ in 0..16 {
            let theirs = age::x25519::Identity::generate();
            let theirs_str = theirs.to_string();
            let (_, raw) = bech32::decode(theirs_str.expose_secret()).unwrap();
            let secret = VaultSecret::from_bytes(Zeroizing::new(raw.try_into().unwrap()));

            let ours = x25519_identity(secret.as_bytes()).unwrap();
            assert_eq!(ours.to_string().expose_secret(), theirs_str.expose_secret());

            let (_, their_pub) = bech32::decode(&theirs.to_public().to_string()).unwrap();
            let EncKey::X25519(public) = vault_public_key(&secret).unwrap() else {
                panic!("a classical secret has an X25519 public key");
            };
            assert_eq!(public.0.to_vec(), their_pub);
            assert_eq!(
                x25519_recipient(&public).unwrap().to_string(),
                theirs.to_public().to_string()
            );
        }
    }

    fn keypairs_encrypt_and_decrypt(
        (secret, public): (VaultSecret, EncKey),
        (config, config_pub): (ConfigSecret, EncKey),
    ) {
        let ct = age_encrypt(&*recipient(&public).unwrap(), b"hello").unwrap();
        assert_eq!(
            *age_decrypt(&*identity(&secret).unwrap(), &ct).unwrap(),
            b"hello"
        );
        let ct = age_encrypt(&*recipient(&config_pub).unwrap(), b"hi").unwrap();
        assert_eq!(
            *age_decrypt(&*config_identity(&config).unwrap(), &ct).unwrap(),
            b"hi"
        );
        // The two keypairs are independent.
        assert!(age_decrypt(&*identity(&secret).unwrap(), &ct).is_err());
    }

    #[test]
    fn new_keypairs_encrypt_and_decrypt() {
        keypairs_encrypt_and_decrypt(new_vault_keypair().unwrap(), new_config_keypair().unwrap());
    }

    #[test]
    fn new_hybrid_keypairs_encrypt_and_decrypt() {
        let vault = new_hybrid_vault_keypair().unwrap();
        assert!(vault.1.is_hybrid() && vault.0.is_hybrid());
        keypairs_encrypt_and_decrypt(vault, new_hybrid_config_keypair().unwrap());
    }

    /// The same 32 bytes as a classical secret and as a hybrid seed are two
    /// keys: neither opens what was encrypted to the other.
    #[test]
    fn a_classical_and_a_hybrid_key_of_the_same_bytes_do_not_open_each_other() {
        let bytes = Zeroizing::new([5u8; 32]);
        let classical = VaultSecret::from_bytes(bytes.clone());
        let hybrid = VaultSecret::hybrid(bytes).unwrap();
        let to_classical = age_encrypt(&*recipient(&classical.public()).unwrap(), b"v").unwrap();
        let to_hybrid = age_encrypt(&*recipient(&hybrid.public()).unwrap(), b"v").unwrap();
        assert!(age_decrypt(&*identity(&hybrid).unwrap(), &to_classical).is_err());
        assert!(age_decrypt(&*identity(&classical).unwrap(), &to_hybrid).is_err());
        assert!(to_hybrid.starts_with(b"age-encryption.org/v1\n-> mlkem768x25519 "));
    }
}
