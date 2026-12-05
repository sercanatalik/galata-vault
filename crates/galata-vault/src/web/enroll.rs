//! Enrolment requests waiting for a person: held in memory, within limits,
//! and gone when the service stops. Nothing here holds a key, and nothing
//! here holds a token in clear: an approved request carries its grant
//! already encrypted to the host that asked.

use std::time::{Duration, Instant};

use crate::browser::http::{random_hex, same};
use crate::enroll::{Claim, Collected, MARKER, Outcome, Request, Requested};

/// How many requests may wait, and for how long.
#[derive(Debug, Clone, Copy)]
pub struct DeskLimits {
    /// Waiting or approved-and-uncollected requests, in all.
    pub total: usize,
    /// The same, from one address.
    pub per_address: usize,
    /// An unanswered request lapses after this.
    pub lapse: Duration,
    /// An approved request not collected within this has its token revoked.
    pub collect: Duration,
    /// How long the outcome of a finished request is remembered, so the
    /// host that asked hears "refused" or "lapsed" and not "unknown".
    pub remember: Duration,
}

impl Default for DeskLimits {
    fn default() -> DeskLimits {
        DeskLimits {
            total: 16,
            per_address: 4,
            lapse: Duration::from_secs(600),
            collect: Duration::from_secs(120),
            remember: Duration::from_secs(120),
        }
    }
}

/// What an approval granted, without the token: enough to list the
/// application, and to revoke.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Granted {
    /// The login that approved, and so owns the application.
    pub login: String,
    pub name: String,
    pub address: String,
    pub env: String,
    pub token_id: String,
    pub scope: String,
    pub only: Vec<String>,
    pub expires_at: i64,
    /// The token this one replaces, when the owner approved it as a
    /// replacement.
    pub replaces: Option<String>,
}

enum Stage {
    Waiting,
    /// Approved: the grant, sealed to the request's key, for one collection.
    Ready {
        sealed: String,
        granted: Granted,
        at: Instant,
    },
    /// Collected, and the host has not yet said the token is in place. The
    /// sealed grant is kept only so the collection can be undone if its
    /// answer never left: it is not given out again.
    Collected {
        sealed: String,
        granted: Granted,
    },
    /// Finished: what the host is told if it asks again.
    Over {
        outcome: Outcome,
        at: Instant,
    },
}

struct Entry {
    id: String,
    name: String,
    public: String,
    code: String,
    address: String,
    secret: String,
    replaces: Option<String>,
    made: Instant,
    stage: Stage,
}

impl Entry {
    /// Counts toward the limits: someone still has to act on it.
    fn open(&self) -> bool {
        matches!(self.stage, Stage::Waiting | Stage::Ready { .. })
    }
}

/// A waiting request, as the Apps page lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Waiting {
    pub id: String,
    pub name: String,
    pub address: String,
    pub code: String,
    pub public: String,
    pub replaces: Option<String>,
    pub age: Duration,
    /// Another waiting request shows the same code: neither is approvable,
    /// because the code no longer says which host is which.
    pub conflict: bool,
}

/// Why a request was not taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    /// Not a request of this version, or not a usable name or key.
    Bad(String),
    /// The limits are reached.
    Full(&'static str),
}

/// What became of a request, for the caller to act on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// Nobody answered in time.
    Lapsed { name: String, address: String },
    /// Approved and never collected: its token is to be revoked.
    Uncollected(Granted),
    /// Collected, and the host never said the token was in place.
    Unreported(Granted),
}

pub struct Desk {
    limits: DeskLimits,
    entries: Vec<Entry>,
}

impl Desk {
    pub fn new(limits: DeskLimits) -> Desk {
        Desk {
            limits,
            entries: Vec::new(),
        }
    }

    /// Take a request from `address`, or say why not.
    pub fn request(&mut self, body: &Request, address: &str) -> Result<Requested, Refused> {
        crate::enroll::check_marker(&body.v).map_err(|e| Refused::Bad(e.to_string()))?;
        crate::enroll::check_name(&body.name).map_err(|e| Refused::Bad(e.to_string()))?;
        let code = crate::enroll::code(&body.public).map_err(|e| Refused::Bad(e.to_string()))?;
        if let Some(id) = &body.replaces
            && !(id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(Refused::Bad(
                "a token id is 32 hexadecimal characters".into(),
            ));
        }
        let open = self.entries.iter().filter(|e| e.open());
        if open.clone().count() >= self.limits.total {
            return Err(Refused::Full("too many requests are waiting"));
        }
        if open.filter(|e| e.address == address).count() >= self.limits.per_address {
            return Err(Refused::Full(
                "too many requests are waiting from this address",
            ));
        }
        let entry = Entry {
            id: random_hex(8),
            name: body.name.clone(),
            public: body.public.clone(),
            code,
            address: address.to_owned(),
            secret: random_hex(32),
            replaces: body.replaces.clone(),
            made: Instant::now(),
            stage: Stage::Waiting,
        };
        let answer = Requested {
            v: MARKER.to_owned(),
            id: entry.id.clone(),
            collect_secret: entry.secret.clone(),
            expires_in: self.limits.lapse.as_secs(),
        };
        self.entries.push(entry);
        Ok(answer)
    }

    /// The requests a person has yet to answer, oldest first.
    pub fn waiting(&self) -> Vec<Waiting> {
        let waiting = |e: &&Entry| matches!(e.stage, Stage::Waiting);
        self.entries
            .iter()
            .filter(waiting)
            .map(|e| Waiting {
                id: e.id.clone(),
                name: e.name.clone(),
                address: e.address.clone(),
                code: e.code.clone(),
                public: e.public.clone(),
                replaces: e.replaces.clone(),
                age: e.made.elapsed(),
                conflict: self
                    .entries
                    .iter()
                    .filter(waiting)
                    .any(|o| o.id != e.id && o.code == e.code),
            })
            .collect()
    }

    /// The waiting request `id`, if it may be approved.
    pub fn approvable(&self, id: &str) -> Result<Waiting, String> {
        let Some(w) = self.waiting().into_iter().find(|w| w.id == id) else {
            return Err(
                "that request is no longer waiting: it lapsed, was dismissed or was answered"
                    .to_owned(),
            );
        };
        if w.conflict {
            return Err(format!(
                "two waiting requests show the code {}, so the code does not say which host is which. dismiss both and ask again from the host",
                w.code
            ));
        }
        Ok(w)
    }

    /// A person refused `id`. Its host is told so.
    pub fn dismiss(&mut self, id: &str) -> Option<Waiting> {
        let w = self.waiting().into_iter().find(|w| w.id == id)?;
        self.over(id, Outcome::Refused);
        Some(w)
    }

    /// `id` was approved: hold its sealed grant for one collection.
    pub fn ready(&mut self, id: &str, sealed: String, granted: Granted) -> bool {
        match self
            .entries
            .iter_mut()
            .find(|e| e.id == id && matches!(e.stage, Stage::Waiting))
        {
            Some(e) => {
                e.stage = Stage::Ready {
                    sealed,
                    granted,
                    at: Instant::now(),
                };
                true
            }
            None => false,
        }
    }

    fn over(&mut self, id: &str, outcome: Outcome) {
        if let Some(e) = self.entries.iter_mut().find(|e| e.id == id) {
            e.stage = Stage::Over {
                outcome,
                at: Instant::now(),
            };
        }
    }

    fn claimed(&mut self, claim: &Claim) -> Option<&mut Entry> {
        if claim.v != MARKER {
            return None;
        }
        self.entries
            .iter_mut()
            .find(|e| e.id == claim.id && same(&e.secret, &claim.collect_secret))
    }

    /// The requester asks for the outcome. An approved grant is given out
    /// here, once; what it granted is returned beside it, to be recorded.
    /// A caller without the request's secret learns nothing, and changes
    /// nothing.
    pub fn collect(&mut self, claim: &Claim) -> (Collected, Option<Granted>) {
        let answer = |outcome, sealed| Collected {
            v: MARKER.to_owned(),
            outcome,
            sealed,
        };
        let Some(e) = self.claimed(claim) else {
            return (answer(Outcome::Gone, None), None);
        };
        match std::mem::replace(&mut e.stage, Stage::Waiting) {
            Stage::Waiting => (answer(Outcome::Waiting, None), None),
            Stage::Ready {
                sealed, granted, ..
            } => {
                e.stage = Stage::Collected {
                    sealed: sealed.clone(),
                    granted: granted.clone(),
                };
                // Counted from now: how long the host has to report.
                e.made = Instant::now();
                (answer(Outcome::Ready, Some(sealed)), Some(granted))
            }
            // Given out once: a second collection gets nothing.
            stage @ Stage::Collected { .. } => {
                e.stage = stage;
                (answer(Outcome::Gone, None), None)
            }
            Stage::Over { outcome, at } => {
                e.stage = Stage::Over { outcome, at };
                (answer(outcome, None), None)
            }
        }
    }

    /// The answer to the collection of `id` could not be delivered: the
    /// requester hung up before it was sent. Nobody received the grant, so
    /// it waits again, as if it had not been asked for.
    pub fn undo_collect(&mut self, id: &str) -> bool {
        let Some(e) = self.entries.iter_mut().find(|e| e.id == id) else {
            return false;
        };
        match std::mem::replace(&mut e.stage, Stage::Waiting) {
            Stage::Collected { sealed, granted } => {
                e.stage = Stage::Ready {
                    sealed,
                    granted,
                    at: Instant::now(),
                };
                true
            }
            other => {
                e.stage = other;
                false
            }
        }
    }

    /// The requester says the token is in place. The first time, what was
    /// granted is returned, so a replaced token can be revoked.
    pub fn done(&mut self, claim: &Claim) -> Option<Granted> {
        let e = self.claimed(claim)?;
        let Stage::Collected { granted, .. } = &e.stage else {
            return None;
        };
        let granted = granted.clone();
        let id = e.id.clone();
        self.entries.retain(|e| e.id != id);
        Some(granted)
    }

    /// The grants `login` approved that no host has collected yet, taken
    /// off the desk: the login is about to seal, and nobody could revoke
    /// them afterwards.
    pub fn take_uncollected(&mut self, login: &str) -> Vec<Granted> {
        let mut out = Vec::new();
        for e in &mut self.entries {
            if let Stage::Ready { granted, .. } = &e.stage
                && granted.login == login
            {
                out.push(granted.clone());
                e.stage = Stage::Over {
                    outcome: Outcome::Lapsed,
                    at: Instant::now(),
                };
            }
        }
        out
    }

    /// Move time on: what lapsed, and what is owed a revocation.
    pub fn tick(&mut self) -> Vec<Event> {
        let l = self.limits;
        let mut events = Vec::new();
        for e in &mut self.entries {
            let lapsed = Stage::Over {
                outcome: Outcome::Lapsed,
                at: Instant::now(),
            };
            match &e.stage {
                Stage::Waiting if e.made.elapsed() > l.lapse => {
                    events.push(Event::Lapsed {
                        name: e.name.clone(),
                        address: e.address.clone(),
                    });
                    e.stage = lapsed;
                }
                Stage::Ready { granted, at, .. } if at.elapsed() > l.collect => {
                    events.push(Event::Uncollected(granted.clone()));
                    e.stage = lapsed;
                }
                Stage::Collected { granted, .. } if e.made.elapsed() > l.collect => {
                    events.push(Event::Unreported(granted.clone()));
                    e.stage = Stage::Over {
                        outcome: Outcome::Gone,
                        at: Instant::now(),
                    };
                }
                _ => {}
            }
        }
        self.entries
            .retain(|e| !matches!(&e.stage, Stage::Over { at, .. } if at.elapsed() > l.remember));
        events
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enroll::HostKey;

    fn ask(name: &str, key: &HostKey) -> Request {
        Request {
            v: MARKER.to_owned(),
            name: name.to_owned(),
            public: key.public(),
            replaces: None,
        }
    }

    fn claim(r: &Requested) -> Claim {
        Claim {
            v: MARKER.to_owned(),
            id: r.id.clone(),
            collect_secret: r.collect_secret.clone(),
        }
    }

    fn granted(login: &str) -> Granted {
        Granted {
            login: login.to_owned(),
            name: "app".into(),
            address: "100.64.0.9".into(),
            env: "acme/prod".into(),
            token_id: "ab".repeat(16),
            scope: "read".into(),
            only: vec![],
            expires_at: 0,
            replaces: None,
        }
    }

    fn quick() -> DeskLimits {
        DeskLimits {
            lapse: Duration::from_millis(40),
            collect: Duration::from_millis(40),
            remember: Duration::from_millis(200),
            ..DeskLimits::default()
        }
    }

    #[test]
    fn requests_are_limited_in_all_and_per_address() {
        let mut desk = Desk::new(DeskLimits::default());
        let key = HostKey::generate();
        for i in 0..4 {
            desk.request(&ask(&format!("a{i}"), &HostKey::generate()), "100.64.0.1")
                .unwrap();
        }
        assert_eq!(
            desk.request(&ask("a4", &key), "100.64.0.1").unwrap_err(),
            Refused::Full("too many requests are waiting from this address")
        );
        // Another address is unaffected, until the total is reached.
        for i in 0..12 {
            let address = format!("100.64.1.{}", i / 4);
            desk.request(&ask(&format!("b{i}"), &HostKey::generate()), &address)
                .unwrap();
        }
        assert_eq!(
            desk.request(&ask("c", &key), "100.64.9.9").unwrap_err(),
            Refused::Full("too many requests are waiting")
        );
        assert_eq!(desk.waiting().len(), 16, "the waiting ones are unaffected");

        // A dismissed request makes room.
        let first = desk.waiting()[0].id.clone();
        assert!(desk.dismiss(&first).is_some());
        desk.request(&ask("c", &key), "100.64.9.9").unwrap();
    }

    #[test]
    fn what_is_not_a_request_is_refused() {
        let mut desk = Desk::new(DeskLimits::default());
        let key = HostKey::generate();
        let mut other = ask("app", &key);
        // A host on a release before the hybrid exchange: refused, and
        // told which release to update to.
        other.v = "gv-enroll v1".into();
        match desk.request(&other, "a") {
            Err(Refused::Bad(why)) => assert!(why.contains(crate::enroll::SINCE), "{why}"),
            _ => panic!("a version 1 request was accepted"),
        }
        assert!(matches!(
            desk.request(&ask("Not A Name", &key), "a"),
            Err(Refused::Bad(_))
        ));
        let mut bad_key = ask("app", &key);
        bad_key.public = "age1nope".into();
        assert!(matches!(desk.request(&bad_key, "a"), Err(Refused::Bad(_))));
        let mut bad_id = ask("app", &key);
        bad_id.replaces = Some("xyz".into());
        assert!(matches!(desk.request(&bad_id, "a"), Err(Refused::Bad(_))));
        assert!(desk.waiting().is_empty());
    }

    #[test]
    fn an_unanswered_request_lapses_and_its_host_is_told() {
        let mut desk = Desk::new(quick());
        let r = desk
            .request(&ask("app", &HostKey::generate()), "a")
            .unwrap();
        assert_eq!(desk.collect(&claim(&r)).0.outcome, Outcome::Waiting);
        std::thread::sleep(Duration::from_millis(60));
        assert_eq!(
            desk.tick(),
            [Event::Lapsed {
                name: "app".into(),
                address: "a".into()
            }]
        );
        assert!(desk.waiting().is_empty());
        assert!(desk.approvable(&r.id).is_err());
        assert_eq!(desk.collect(&claim(&r)).0.outcome, Outcome::Lapsed);
        // And later it is forgotten: the host is told to ask again.
        std::thread::sleep(Duration::from_millis(220));
        assert!(desk.tick().is_empty());
        assert_eq!(desk.collect(&claim(&r)).0.outcome, Outcome::Gone);
    }

    #[test]
    fn two_requests_with_one_code_are_both_blocked() {
        let mut desk = Desk::new(DeskLimits::default());
        let key = HostKey::generate();
        let a = desk.request(&ask("app", &key), "a").unwrap();
        let b = desk.request(&ask("imposter", &key), "b").unwrap();
        let c = desk
            .request(&ask("other", &HostKey::generate()), "c")
            .unwrap();
        let waiting = desk.waiting();
        assert!(waiting[0].conflict && waiting[1].conflict && !waiting[2].conflict);
        for id in [&a.id, &b.id] {
            let e = desk.approvable(id).unwrap_err();
            assert!(e.contains(&key.code()), "{e}");
        }
        assert!(desk.approvable(&c.id).is_ok());
        // With one dismissed, the other is the only one showing that code.
        desk.dismiss(&b.id);
        assert!(desk.approvable(&a.id).is_ok());
        assert_eq!(desk.collect(&claim(&b)).0.outcome, Outcome::Refused);
    }

    #[test]
    fn a_grant_is_collected_once_by_the_requester() {
        let mut desk = Desk::new(DeskLimits::default());
        let r = desk
            .request(&ask("app", &HostKey::generate()), "a")
            .unwrap();
        assert!(desk.ready(&r.id, "sealed".into(), granted("owner")));
        assert!(!desk.ready(&r.id, "again".into(), granted("owner")));
        assert!(
            desk.waiting().is_empty(),
            "an approved request is not waiting"
        );

        // Someone who did not make the request gets nothing and changes
        // nothing.
        let mut thief = claim(&r);
        thief.collect_secret = "0".repeat(64);
        let (answer, what) = desk.collect(&thief);
        assert_eq!(
            (answer.outcome, answer.sealed, what),
            (Outcome::Gone, None, None)
        );
        assert!(desk.done(&thief).is_none());

        let (answer, what) = desk.collect(&claim(&r));
        assert_eq!(answer.outcome, Outcome::Ready);
        assert_eq!(answer.sealed.as_deref(), Some("sealed"));
        assert_eq!(what, Some(granted("owner")));
        let (again, what) = desk.collect(&claim(&r));
        assert_eq!(
            (again.outcome, again.sealed, what),
            (Outcome::Gone, None, None)
        );

        assert_eq!(desk.done(&claim(&r)), Some(granted("owner")));
        assert_eq!(desk.done(&claim(&r)), None, "reported once");
    }

    #[test]
    fn a_collection_whose_answer_never_left_is_undone() {
        let mut desk = Desk::new(DeskLimits::default());
        let r = desk
            .request(&ask("app", &HostKey::generate()), "a")
            .unwrap();
        // Nothing to undo before it is collected.
        assert!(!desk.undo_collect(&r.id));
        desk.ready(&r.id, "sealed".into(), granted("owner"));
        assert!(!desk.undo_collect(&r.id));

        // Collected, and the requester had hung up: the grant waits again
        // and is given out, once, to the next collection.
        assert_eq!(desk.collect(&claim(&r)).0.outcome, Outcome::Ready);
        assert!(desk.undo_collect(&r.id));
        let (answer, what) = desk.collect(&claim(&r));
        assert_eq!(answer.outcome, Outcome::Ready);
        assert_eq!(answer.sealed.as_deref(), Some("sealed"));
        assert_eq!(what, Some(granted("owner")));
        assert_eq!(desk.collect(&claim(&r)).0.outcome, Outcome::Gone);

        // Once reported there is nothing left to undo.
        assert!(desk.done(&claim(&r)).is_some());
        assert!(!desk.undo_collect(&r.id));
    }

    #[test]
    fn an_uncollected_or_unreported_grant_is_reported_for_revocation() {
        let mut desk = Desk::new(quick());
        let a = desk.request(&ask("a", &HostKey::generate()), "a").unwrap();
        let b = desk.request(&ask("b", &HostKey::generate()), "b").unwrap();
        desk.ready(&a.id, "sealed".into(), granted("owner"));
        desk.ready(&b.id, "sealed".into(), granted("second"));
        assert_eq!(desk.collect(&claim(&b)).0.outcome, Outcome::Ready);
        std::thread::sleep(Duration::from_millis(60));
        assert_eq!(
            desk.tick(),
            [
                Event::Uncollected(granted("owner")),
                Event::Unreported(granted("second"))
            ]
        );
        assert_eq!(desk.collect(&claim(&a)).0.outcome, Outcome::Lapsed);
        assert!(desk.tick().is_empty(), "each is reported once");

        // A login about to seal takes its own uncollected grants with it.
        let c = desk.request(&ask("c", &HostKey::generate()), "c").unwrap();
        let d = desk.request(&ask("d", &HostKey::generate()), "d").unwrap();
        desk.ready(&c.id, "sealed".into(), granted("owner"));
        desk.ready(&d.id, "sealed".into(), granted("second"));
        assert_eq!(desk.take_uncollected("owner"), [granted("owner")]);
        assert_eq!(desk.collect(&claim(&c)).0.outcome, Outcome::Lapsed);
        assert_eq!(desk.collect(&claim(&d)).0.outcome, Outcome::Ready);
    }
}
