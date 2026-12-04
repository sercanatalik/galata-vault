//! The step-up: what a critical operation waits for.
//!
//! `gv ui` asks its terminal, which a page cannot answer. A hosted UI has no
//! terminal, so it asks for the passphrase again, and it keeps the operation
//! itself on this side: a request opens a [`Pending`] holding the parsed
//! parameters, the page is shown those parameters, and the confirmation
//! carries an id and an answer, nothing else. Whatever else a confirming
//! request says is never read, so what is performed is what was shown.
//!
//! The check is behind [`StepUp`] so that a passkey can become a second
//! implementation. With a passphrase, a script running in the page can read
//! it as it is typed; that is this version's accepted weakness.

use std::time::{Duration, Instant};

use serde::Deserialize;

use super::sealed::{SealError, SealedStore, Unsealed};
use super::throttle::{Refused, Throttle, now_ms};
use crate::owner::Kit;
use crate::proto::api::Scope;
use crate::proto::ids::TokenId;
use crate::proto::path::EnvPath;

/// A critical operation, with its parameters as they will be used.
pub enum Op {
    Mint {
        env: EnvPath,
        scope: Scope,
        ttl: u64,
        only: Vec<String>,
    },
    Revoke {
        env: EnvPath,
        id: TokenId,
        rotate: bool,
    },
    Rotate {
        env: EnvPath,
    },
    DeleteEnv {
        env: EnvPath,
        recursive: bool,
    },
    AddKey {
        kit: Kit,
    },
    RemoveKey {
        path: EnvPath,
    },
    /// Generate a project's key and recovery kit, and hold them for the
    /// hand-over. Nothing is created by this.
    BeginProject {
        name: String,
        server: String,
    },
    /// Create the project whose kit was handed over as `creation`.
    CreateProject {
        creation: u64,
    },
    /// Mint a token for the enrolment request `request`, and seal it to
    /// `public`: the key the request carried when it was restated.
    Enroll {
        request: String,
        name: String,
        address: String,
        public: String,
        env: EnvPath,
        scope: Scope,
        ttl: u64,
        only: Vec<String>,
        /// The token this one replaces, once its host reports.
        replaces: Option<TokenId>,
    },
}

/// An operation waiting for its step-up.
pub struct Pending {
    pub id: u64,
    pub op: Op,
    /// One line naming the operation, for the dialog and the activity log.
    pub title: String,
    /// The parameters, restated for the person confirming.
    pub lines: Vec<String>,
    pub asked: Instant,
}

/// At most one [`Pending`] at a time.
#[derive(Default)]
pub struct Pendings {
    current: Option<Pending>,
    last_id: u64,
}

impl Pendings {
    /// Hold `op` until it is confirmed. Refused while another is held.
    pub fn open(&mut self, op: Op, title: String, lines: Vec<String>) -> Option<&Pending> {
        if self.current.is_some() {
            return None;
        }
        self.last_id += 1;
        self.current = Some(Pending {
            id: self.last_id,
            op,
            title,
            lines,
            asked: Instant::now(),
        });
        self.current.as_ref()
    }

    pub fn is_pending(&self) -> bool {
        self.current.is_some()
    }

    /// The held operation, if `id` is its id.
    pub fn get(&self, id: u64) -> Option<&Pending> {
        self.current.as_ref().filter(|p| p.id == id)
    }

    /// The held operation's id, if `is` says it is the one meant.
    pub fn get_op(&self, is: impl FnOnce(&Op) -> bool) -> Option<u64> {
        self.current.as_ref().filter(|p| is(&p.op)).map(|p| p.id)
    }

    /// Take the held operation to perform it, if `id` is its id.
    pub fn take(&mut self, id: u64) -> Option<Pending> {
        self.current.take_if(|p| p.id == id)
    }

    /// Drop the held operation if it has waited longer than `lapse`.
    pub fn lapsed(&mut self, lapse: Duration) -> Option<Pending> {
        self.current.take_if(|p| p.asked.elapsed() > lapse)
    }

    /// Drop whatever is held: the session ended.
    pub fn clear(&mut self) -> Option<Pending> {
        self.current.take()
    }
}

/// A confirming request: which step-up, and the answer. It has no field for
/// an operation or a parameter, and unknown fields are ignored, so nothing a
/// page adds here can change what is performed.
#[derive(Deserialize)]
pub struct Confirm {
    pub id: u64,
    pub passphrase: String,
}

/// Why a passphrase was not accepted.
#[derive(Debug)]
pub enum Attempt {
    /// Not evaluated: a wait is in force.
    Wait(Duration),
    /// Evaluated, and wrong. The wait before the next attempt, if any.
    Wrong(Option<Duration>),
    /// The store could not be read, or the attempt could not be counted.
    Broken(String),
}

/// One throttled passphrase check against the sealed store, which is what
/// both unlock and step-up are.
pub fn check_passphrase(
    sealed: &SealedStore,
    throttle: &mut Throttle,
    passphrase: &str,
) -> Result<Unsealed, Attempt> {
    match throttle.begin(now_ms()) {
        Ok(()) => {}
        Err(Refused::Wait(left)) => return Err(Attempt::Wait(left)),
        Err(Refused::Unrecorded(m)) => {
            return Err(Attempt::Broken(format!(
                "the attempt could not be counted, so it was not made: {m}"
            )));
        }
    }
    match sealed.unseal(passphrase) {
        Ok(keys) => {
            throttle.succeeded();
            Ok(keys)
        }
        Err(SealError::WrongPassphrase) => {
            throttle.failed(now_ms());
            Err(Attempt::Wrong(throttle.wait(now_ms())))
        }
        Err(e) => {
            throttle.failed(now_ms());
            Err(Attempt::Broken(e.to_string()))
        }
    }
}

/// What confirms a critical operation.
pub trait StepUp {
    /// What the dialog asks for.
    fn asks_for(&self) -> &'static str;
    /// Check `answer`.
    fn verify(&mut self, answer: &str) -> Result<(), Attempt>;
}

/// The passphrase again: a decryption of the sealed file, at scrypt's cost,
/// counted by the same throttle as unlock.
pub struct PassphraseStepUp<'a> {
    pub sealed: &'a SealedStore,
    pub throttle: &'a mut Throttle,
}

impl StepUp for PassphraseStepUp<'_> {
    fn asks_for(&self) -> &'static str {
        "passphrase"
    }

    fn verify(&mut self, answer: &str) -> Result<(), Attempt> {
        // The keys this decrypts are dropped, and zeroized, at once: the
        // session already holds its own.
        check_passphrase(self.sealed, self.throttle, answer).map(drop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Always(bool);

    impl StepUp for Always {
        fn asks_for(&self) -> &'static str {
            "nothing"
        }
        fn verify(&mut self, _: &str) -> Result<(), Attempt> {
            if self.0 {
                Ok(())
            } else {
                Err(Attempt::Wrong(None))
            }
        }
    }

    fn mint(env: &str, scope: Scope) -> Op {
        Op::Mint {
            env: env.parse().unwrap(),
            scope,
            ttl: 86_400,
            only: vec!["DATABASE_URL".into()],
        }
    }

    #[test]
    fn confirmation_performs_the_stored_operation_whatever_the_request_carries() {
        let mut pendings = Pendings::default();
        let id = pendings
            .open(mint("acme/dev", Scope::Read), "mint".into(), vec![])
            .unwrap()
            .id;

        // The page (or a script in it) confirms with other parameters.
        let confirm: Confirm = serde_json::from_str(&format!(
            r#"{{"id":{id},"passphrase":"p","env":"acme/prod","scope":"admin","ttl":"3650d","only":"","op":"rotate"}}"#
        ))
        .unwrap();
        Always(true).verify(&confirm.passphrase).unwrap();
        let performed = pendings.take(confirm.id).unwrap();
        match performed.op {
            Op::Mint {
                env,
                scope,
                ttl,
                only,
            } => {
                assert_eq!(env.to_string(), "acme/dev");
                assert_eq!(scope, Scope::Read);
                assert_eq!(ttl, 86_400);
                assert_eq!(only, ["DATABASE_URL"]);
            }
            _ => panic!("another operation was performed"),
        }
        // Answered once: the same id confirms nothing again.
        assert!(pendings.take(id).is_none());
    }

    #[test]
    fn one_at_a_time_and_only_by_its_own_id() {
        let mut pendings = Pendings::default();
        let first = pendings
            .open(mint("acme/dev", Scope::Read), "first".into(), vec![])
            .unwrap()
            .id;
        assert!(
            pendings
                .open(mint("acme/prod", Scope::Admin), "second".into(), vec![])
                .is_none(),
            "a second request while one is pending is refused"
        );
        assert_eq!(pendings.get(first).unwrap().title, "first");
        assert!(pendings.get(first + 1).is_none());
        assert!(pendings.take(first + 1).is_none());
        assert!(pendings.is_pending());

        // A failed step-up leaves the operation unperformed and still held.
        assert!(Always(false).verify("wrong").is_err());
        assert!(pendings.is_pending());

        assert!(pendings.lapsed(Duration::from_secs(60)).is_none());
        std::thread::sleep(Duration::from_millis(5));
        assert_eq!(pendings.lapsed(Duration::from_millis(1)).unwrap().id, first);
        assert!(!pendings.is_pending());
        let next = pendings
            .open(mint("acme/dev", Scope::Meta), "next".into(), vec![])
            .unwrap()
            .id;
        assert!(next > first, "an id is never reused");
        assert!(pendings.clear().is_some());
    }

    #[test]
    fn the_passphrase_step_up_is_throttled_with_unlock() {
        let dir = tempfile::tempdir().unwrap();
        let sealed = SealedStore::with_work_factor(dir.path(), 4);
        sealed.create("the right passphrase").unwrap();
        // Long enough that a slow disk cannot use the wait up between the
        // failure being written down and the wait being read back: at 40 ms
        // a loaded CI runner did.
        let unit = Duration::from_millis(500);
        let mut throttle = Throttle::load(dir.path(), unit);

        let mut step = PassphraseStepUp {
            sealed: &sealed,
            throttle: &mut throttle,
        };
        assert_eq!(step.asks_for(), "passphrase");
        assert!(matches!(step.verify("wrong"), Err(Attempt::Wrong(Some(_)))));
        // Inside the wait even the right passphrase is not evaluated.
        assert!(matches!(
            step.verify("the right passphrase"),
            Err(Attempt::Wait(_))
        ));
        std::thread::sleep(unit + Duration::from_millis(100));
        step.verify("the right passphrase").unwrap();
        assert_eq!(throttle.failures(), 0);
        // Unlock uses the same counter.
        assert!(check_passphrase(&sealed, &mut throttle, "wrong").is_err());
        assert_eq!(throttle.failures(), 1);
    }
}
