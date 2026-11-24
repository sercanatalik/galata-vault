//! The sealed key store: every owner key the host holds, in one file
//! encrypted under a passphrase.
//!
//! The file is an `age` passphrase (scrypt) encryption of a small text
//! document, one key per line. Nothing else on disk holds a key. Unsealing
//! decrypts it into an [`Unsealed`], which is the [`KeyStore`] the owner API
//! reads; dropping the [`Unsealed`] zeroizes every key, which is what sealing
//! means. The passphrase is never kept: an operation that changes the file
//! (adding or removing a key) is given it again, by the step-up.
//!
//! There is no reset. A lost passphrase loses this file, not the vaults: the
//! keys are still in the kits they came from.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use age::secrecy::SecretString;
use zeroize::Zeroizing;

use crate::cli::fsutil::write_private;
use crate::{KeyName, KeyStore, StoreError};

/// The sealed file, inside the data directory.
pub const FILE: &str = "keys.age";
/// The first line of the document inside the file.
const HEADER: &str = "gv-web sealed keys v1";
/// scrypt's work factor: N = 2^18 with r = 8, which is 256 MiB of memory and
/// about a second on current hardware. It is the cost of every guess, of
/// every unlock and of every step-up.
pub const WORK_FACTOR: u8 = 18;
/// A file sealed at a higher factor than this is refused, not attempted: it
/// was not written here, and decrypting it could take the host down.
const MAX_WORK_FACTOR: u8 = 22;
/// The shortest passphrase accepted when one is set.
pub const MIN_PASSPHRASE: usize = 12;

/// Why the store did not open.
#[derive(Debug)]
pub enum SealError {
    /// The passphrase did not decrypt the file.
    WrongPassphrase,
    /// No sealed store exists yet.
    Missing(PathBuf),
    /// The file could not be read, written or understood.
    Unusable(String),
}

impl std::fmt::Display for SealError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SealError::WrongPassphrase => f.write_str("that passphrase did not unseal the store"),
            SealError::Missing(p) => write!(
                f,
                "{} does not exist: run `gv-web init` on the host first",
                p.display()
            ),
            SealError::Unusable(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for SealError {}

/// The keys, in memory, while a session has them unsealed. Zeroized on drop.
#[derive(Default)]
pub struct Unsealed {
    entries: Mutex<BTreeMap<String, Zeroizing<String>>>,
}

impl std::fmt::Debug for Unsealed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Unsealed")
            .field("entries", &self.names())
            .finish()
    }
}

impl Unsealed {
    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Zeroizing<String>>> {
        // A poisoned lock still guards a consistent map: no method here
        // panics while holding it.
        self.entries.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The entry names held, sorted. Never the values.
    pub fn names(&self) -> Vec<String> {
        self.lock().keys().cloned().collect()
    }

    fn render(&self) -> Zeroizing<String> {
        let mut out = Zeroizing::new(String::from(HEADER));
        out.push('\n');
        for (name, value) in self.lock().iter() {
            out.push_str(name);
            out.push('\t');
            out.push_str(value);
            out.push('\n');
        }
        out
    }

    fn parse(text: &str) -> Result<Unsealed, SealError> {
        let mut lines = text.lines();
        if lines.next() != Some(HEADER) {
            return Err(SealError::Unusable(
                "the sealed store decrypted, but it is not a gv-web key file".into(),
            ));
        }
        let mut entries = BTreeMap::new();
        for line in lines.filter(|l| !l.is_empty()) {
            let (name, value) = line.split_once('\t').ok_or_else(|| {
                SealError::Unusable("the sealed store holds a line that is not an entry".into())
            })?;
            entries.insert(name.to_owned(), Zeroizing::new(value.to_owned()));
        }
        Ok(Unsealed {
            entries: Mutex::new(entries),
        })
    }
}

impl KeyStore for Unsealed {
    fn get(&self, key: &KeyName) -> Result<Option<Zeroizing<String>>, StoreError> {
        Ok(self.lock().get(&key.entry()).cloned())
    }

    fn set(&self, key: &KeyName, value: &str) -> Result<(), StoreError> {
        if value.contains(['\n', '\t']) {
            return Err(StoreError::new(format!("{key}: not a key string")));
        }
        self.lock()
            .insert(key.entry(), Zeroizing::new(value.to_owned()));
        Ok(())
    }

    fn delete(&self, key: &KeyName) -> Result<(), StoreError> {
        self.lock().remove(&key.entry());
        Ok(())
    }
}

/// Where the sealed file is, and how hard it is to guess at.
#[derive(Debug, Clone)]
pub struct SealedStore {
    path: PathBuf,
    work_factor: u8,
}

impl SealedStore {
    /// The store in `data_dir`, at the standard work factor.
    pub fn new(data_dir: &Path) -> SealedStore {
        SealedStore::with_work_factor(data_dir, WORK_FACTOR)
    }

    /// As [`SealedStore::new`], at another work factor. Tests lower it; a
    /// host too small for the standard one could too, knowingly.
    pub fn with_work_factor(data_dir: &Path, work_factor: u8) -> SealedStore {
        SealedStore {
            path: data_dir.join(FILE),
            work_factor,
        }
    }

    /// The file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether `gv-web init` has run here.
    pub fn exists(&self) -> bool {
        self.path.exists()
    }

    /// Write an empty store under `passphrase`. Refuses to replace one.
    pub fn create(&self, passphrase: &str) -> Result<(), SealError> {
        if self.exists() {
            return Err(SealError::Unusable(format!(
                "{} already exists, and holds keys: it is not overwritten. To start over, \
                 delete it yourself; the keys are still in the kits they came from",
                self.path.display()
            )));
        }
        self.seal(&Unsealed::default(), passphrase)
    }

    /// Decrypt the store with `passphrase`.
    pub fn unseal(&self, passphrase: &str) -> Result<Unsealed, SealError> {
        let sealed = match std::fs::read(&self.path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(SealError::Missing(self.path.clone()));
            }
            Err(e) => {
                return Err(SealError::Unusable(format!(
                    "cannot read {}: {e}",
                    self.path.display()
                )));
            }
        };
        let mut identity = age::scrypt::Identity::new(SecretString::from(passphrase.to_owned()));
        identity.set_max_work_factor(MAX_WORK_FACTOR);
        let plain = match age::decrypt(&identity, &sealed) {
            Ok(p) => Zeroizing::new(p),
            Err(age::DecryptError::DecryptionFailed | age::DecryptError::NoMatchingKeys) => {
                return Err(SealError::WrongPassphrase);
            }
            Err(e) => {
                return Err(SealError::Unusable(format!(
                    "{} cannot be decrypted: {e}",
                    self.path.display()
                )));
            }
        };
        let text = std::str::from_utf8(&plain).map_err(|_| {
            SealError::Unusable("the sealed store decrypted, but it is not text".into())
        })?;
        Unsealed::parse(text)
    }

    /// Encrypt `keys` under `passphrase` and replace the file, through a
    /// 0600 temporary file and a rename.
    pub fn seal(&self, keys: &Unsealed, passphrase: &str) -> Result<(), SealError> {
        let mut recipient = age::scrypt::Recipient::new(SecretString::from(passphrase.to_owned()));
        recipient.set_work_factor(self.work_factor);
        let plain = keys.render();
        let sealed = age::encrypt(&recipient, plain.as_bytes())
            .map_err(|e| SealError::Unusable(format!("sealing the keys failed: {e}")))?;
        write_private(&self.path, &sealed)
            .map_err(|e| SealError::Unusable(format!("writing {}: {e:#}", self.path.display())))
    }

    /// Re-encrypt the store under `new`, after `current` has opened it.
    pub fn change_passphrase(&self, current: &str, new: &str) -> Result<(), SealError> {
        let keys = self.unseal(current)?;
        self.seal(&keys, new)
    }
}

/// How long one passphrase check takes on this host at `work_factor`: a
/// throwaway value is sealed and opened again. It is what every unlock,
/// every step-up and every guess will cost, and it fails where the host
/// cannot spare the memory, which is better learnt from `gv-web check` than
/// from the first unlock.
pub fn measure(work_factor: u8) -> Result<std::time::Duration, String> {
    let passphrase = || SecretString::from("gv-web check".to_owned());
    let mut recipient = age::scrypt::Recipient::new(passphrase());
    recipient.set_work_factor(work_factor);
    let sealed = age::encrypt(&recipient, b"probe").map_err(|e| e.to_string())?;
    let mut identity = age::scrypt::Identity::new(passphrase());
    identity.set_max_work_factor(MAX_WORK_FACTOR);
    let started = std::time::Instant::now();
    age::decrypt(&identity, &sealed).map_err(|e| e.to_string())?;
    Ok(started.elapsed())
}

/// Refuse a passphrase too short to be worth a scrypt.
pub fn check_new_passphrase(passphrase: &str) -> Result<(), String> {
    if passphrase.chars().count() < MIN_PASSPHRASE {
        return Err(format!(
            "a passphrase is at least {MIN_PASSPHRASE} characters: it is all that stands between \
             a copy of this host's disk and the keys"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::path::EnvPath;

    /// A work factor a test can afford.
    pub const TEST_FACTOR: u8 = 4;

    fn node(path: &str) -> KeyName {
        KeyName::Node(path.parse::<EnvPath>().unwrap())
    }

    #[test]
    fn age_passphrase_encryption_at_a_chosen_work_factor() {
        // Task 3.1: the age in Cargo.lock exposes scrypt recipients, and
        // their work factor can be set.
        let mut r = age::scrypt::Recipient::new(SecretString::from("pass".to_owned()));
        r.set_work_factor(TEST_FACTOR);
        let ct = age::encrypt(&r, b"hello").unwrap();
        let id = age::scrypt::Identity::new(SecretString::from("pass".to_owned()));
        assert_eq!(age::decrypt(&id, &ct).unwrap(), b"hello");
        let wrong = age::scrypt::Identity::new(SecretString::from("nope".to_owned()));
        assert!(matches!(
            age::decrypt(&wrong, &ct),
            Err(age::DecryptError::DecryptionFailed)
        ));
    }

    #[test]
    fn round_trip_wrong_passphrase_and_nothing_in_clear() {
        let dir = tempfile::tempdir().unwrap();
        let store = SealedStore::with_work_factor(dir.path(), TEST_FACTOR);
        assert!(matches!(store.unseal("x"), Err(SealError::Missing(_))));
        store.create("correct horse battery").unwrap();
        assert!(store.create("again").is_err(), "an existing store is kept");

        let keys = store.unseal("correct horse battery").unwrap();
        assert!(keys.names().is_empty());
        let secret = "gvk1_this-is-a-node-key-0123456789abcdef";
        keys.set(&node("acme"), secret).unwrap();
        keys.set(&node("acme/dev"), "gvk1_another").unwrap();
        store.seal(&keys, "correct horse battery").unwrap();
        drop(keys);

        // Nothing in the data directory holds a key, or a name, in clear.
        for entry in std::fs::read_dir(dir.path()).unwrap() {
            let bytes = std::fs::read(entry.unwrap().path()).unwrap();
            let text = String::from_utf8_lossy(&bytes);
            assert!(!text.contains(secret) && !text.contains("gvk1_"));
            assert!(!text.contains("acme"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(store.path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        assert!(matches!(
            store.unseal("correct horse batterx"),
            Err(SealError::WrongPassphrase)
        ));
        let keys = store.unseal("correct horse battery").unwrap();
        assert_eq!(keys.names(), ["node:acme", "node:acme/dev"]);
        assert_eq!(keys.get(&node("acme")).unwrap().unwrap().as_str(), secret);

        keys.delete(&node("acme/dev")).unwrap();
        store.seal(&keys, "correct horse battery").unwrap();
        assert_eq!(
            store.unseal("correct horse battery").unwrap().names(),
            ["node:acme"]
        );
    }

    #[test]
    fn changing_the_passphrase_retires_the_old_one() {
        let dir = tempfile::tempdir().unwrap();
        let store = SealedStore::with_work_factor(dir.path(), TEST_FACTOR);
        store.create("the first passphrase").unwrap();
        let keys = store.unseal("the first passphrase").unwrap();
        keys.set(&node("acme"), "gvk1_k").unwrap();
        store.seal(&keys, "the first passphrase").unwrap();

        assert!(matches!(
            store.change_passphrase("not it", "the second passphrase"),
            Err(SealError::WrongPassphrase)
        ));
        store.unseal("the first passphrase").unwrap();
        store
            .change_passphrase("the first passphrase", "the second passphrase")
            .unwrap();
        assert!(matches!(
            store.unseal("the first passphrase"),
            Err(SealError::WrongPassphrase)
        ));
        assert_eq!(
            store.unseal("the second passphrase").unwrap().names(),
            ["node:acme"]
        );
    }

    #[test]
    fn a_file_that_is_not_ours_is_refused_without_its_contents() {
        let dir = tempfile::tempdir().unwrap();
        let store = SealedStore::with_work_factor(dir.path(), TEST_FACTOR);
        std::fs::write(store.path(), b"not an age file, with a secret in it").unwrap();
        let err = store.unseal("whatever").unwrap_err().to_string();
        assert!(!err.contains("secret in it"), "{err}");
        assert!(measure(TEST_FACTOR).unwrap() < std::time::Duration::from_secs(5));
        assert!(check_new_passphrase("short").is_err());
        assert!(check_new_passphrase("long enough now").is_ok());
    }
}
