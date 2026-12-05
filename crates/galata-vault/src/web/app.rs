//! The thread that holds the keys, and everything it serves.
//!
//! One thread owns it all, as in `gv ui`: each login's sealed store and
//! throttle, its session with its owner API and unsealed keys, the pending
//! step-up and a minted token awaiting collection. Requests arrive complete
//! from the front (`super::front`) and are answered one at a time, so two
//! logins' requests are serialised, never concurrent.
//!
//! Every login has a keyring of its own ([`Ring`]), in a directory of its
//! own, and a request reaches only the keyring of the login it came from:
//! the login selects the ring before anything else is looked at.
//!
//! Every request passes, in this order: the exact host, the Tailscale
//! identity, the method, and for a POST the page's own origin and header.
//! Only then is anything routed, and only `/`, `/unlock`, `/keyring/create`
//! and the assets are served without a session.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use anyhow::{Context as _, bail};
use maud::Markup;
use serde::Deserialize;
use serde_json::json;
use zeroize::{Zeroize, Zeroizing};

use super::Timings;
use super::activity::{Activity, Kind, Record};
use super::apps::Apps;
use super::config::{LoginDir, WebConfig};
use super::enroll::{Desk, Event, Granted, Refused};
use super::front::{Door, Job};
use super::pages::{self as hosted, ConfigView, HeldKey};
use super::sealed::{SealedStore, Unsealed, check_new_passphrase};
use super::stepup::{
    Attempt, Confirm, Op, PassphraseStepUp, Pendings, StepUp as _, check_passphrase,
};
use super::throttle::{Throttle, now_ms, words};
use crate::browser::http::{self, Req, Resp};
use crate::browser::pages::{self, Cmp, CmpRow, Frame, Shell};
use crate::cli::branding::Branding;
use crate::cli::context::describe;
use crate::cli::secrets::{conflict_text, refuse_reserved};
use crate::cli::util::{fmt_time, now, parse_ttl};
use crate::owner::{Environment, HeldInit, Kit, KitKind, Owner};
use crate::proto::api::Scope;
use crate::proto::ids::TokenId;
use crate::proto::path::{EnvPath, Segment};
use crate::{
    ConfigFormat, Error, Expect, FileStateStore, KeyName, KeyStore, NewConfig, StateStore,
};

/// The session cookie. It is sent as `__Host-gvweb`.
const COOKIE: &str = "gvweb";
const COOKIE_SENT: &str = "__Host-gvweb";
/// The binary's name, in the pages.
const BIN: &str = "gv-web";
/// Audit rows shown from before the stored head.
const AUDIT_EARLIER: usize = 200;
/// Activity records shown.
const ACTIVITY_SHOWN: usize = 300;

/// Who a request came from, as `tailscale serve` says.
#[derive(Clone, PartialEq, Eq)]
struct Who {
    login: String,
    device: String,
}

/// A header value fit for a log line and a page: printable ASCII, bounded.
fn clean(value: Option<&str>) -> String {
    let s: String = value
        .unwrap_or("")
        .chars()
        .filter(|c| c.is_ascii_graphic())
        .take(128)
        .collect();
    if s.is_empty() { "-".to_owned() } else { s }
}

impl Who {
    fn of(req: &Req) -> Who {
        Who {
            login: clean(req.login.as_deref()),
            device: clean(req.peer.as_deref()),
        }
    }
}

/// A minted token, until the page collects it, acknowledges it, or it
/// lapses. Collected once.
struct Handover {
    id: u64,
    env: EnvPath,
    token: Zeroizing<String>,
    token_id: String,
    scope: Scope,
    minted: Instant,
}

/// A project being created: its key and its recovery kit, generated after a
/// step-up and held until the kit has been handed over and confirmed
/// stored. Nothing is on the server or in the keyring until then, and
/// dropping this leaves no trace: the key and the kit zeroize.
struct Creating {
    id: u64,
    held: HeldInit,
    /// The kit was handed to the browser. It is handed over once, and the
    /// project cannot be created before it has been.
    taken: bool,
    began: Instant,
}

/// One browser, between an unseal and the next seal. Dropping it is the
/// seal: the owner and the unsealed keys go, and the keys are zeroized.
struct Session {
    cookie: String,
    who: Who,
    last_active: Instant,
    owner: Owner,
    keys: Arc<Unsealed>,
    state: Arc<FileStateStore>,
    pendings: Pendings,
    handover: Option<Handover>,
    creating: Option<Creating>,
}

/// One login's keyring on this host: where it is sealed, how its wrong
/// passphrases are counted, what was done with it, and its session while it
/// is unsealed.
struct Ring {
    sealed: SealedStore,
    throttle: Throttle,
    activity: Activity,
    dir: PathBuf,
    session: Option<Session>,
}

impl Ring {
    fn open(dir: &Path, work_factor: u8, t: &Timings) -> Ring {
        Ring {
            sealed: SealedStore::with_work_factor(dir, work_factor),
            throttle: Throttle::load(dir, t.throttle_unit),
            activity: Activity::open(dir),
            dir: dir.to_path_buf(),
            session: None,
        }
    }

    /// Seal: end the session and drop the keys from memory. What the session
    /// was waiting for goes with it.
    fn seal(&mut self, why: &str) {
        let Some(mut s) = self.session.take() else {
            return;
        };
        let _ = s.owner.save();
        if let Some(p) = s.pendings.clear() {
            note(
                &self.activity,
                &s.who,
                Kind::StepUp,
                "step-up",
                &p.title,
                "cancelled: sealed",
            );
        }
        if let Some(h) = s.handover.take() {
            note(
                &self.activity,
                &s.who,
                Kind::Change,
                "token",
                &format!("{} {}", h.env, short(&h.token_id)),
                "not collected: sealed; it stays registered until it expires or is revoked",
            );
        }
        if let Some(c) = s.creating.take() {
            note(
                &self.activity,
                &s.who,
                Kind::Change,
                "project-create",
                &c.held.path().to_string(),
                "abandoned: sealed; nothing was created, and its kit opens nothing",
            );
        }
        note(&self.activity, &s.who, Kind::Session, "seal", "", why);
        // The owner, then the last reference to the keys: zeroized here.
        drop(s);
    }

    /// Seconds until this ring's session seals if it stays idle.
    fn seals_in(&self, idle: Duration) -> u64 {
        self.session.as_ref().map_or(0, |s| {
            idle.saturating_sub(s.last_active.elapsed()).as_secs()
        })
    }
}

/// Append one record to `activity`. A record that cannot be written is
/// dropped here; what must not happen unrecorded uses [`Ctx::must_log`].
fn note(activity: &Activity, who: &Who, kind: Kind, action: &str, target: &str, result: &str) {
    let _ = activity.append(&Record {
        ts: now(),
        login: who.login.clone(),
        device: who.device.clone(),
        kind,
        action: action.to_owned(),
        target: target.to_owned(),
        result: result.to_owned(),
    });
}

pub struct App {
    config: WebConfig,
    host: String,
    data_dir: PathBuf,
    work_factor: u8,
    /// The keyrings opened since the service started, by login. Only an
    /// allow-listed login ever has an entry.
    rings: BTreeMap<String, Ring>,
    /// Refused identities: they have no keyring to be recorded in.
    refusals: Activity,
    /// Enrolment requests waiting for a person. They belong to no login
    /// until one approves.
    desk: Desk,
    /// The `Host` of an enrolment request; `None` while enrolment is off.
    enroll_host: Option<String>,
    t: Timings,
    jobs: Receiver<Job>,
    stop: Arc<AtomicBool>,
}

/// An environment's live values by name, decrypted, with their versions.
type Plaintexts = BTreeMap<String, (u64, Zeroizing<Vec<u8>>)>;

fn parse_env(s: &str) -> anyhow::Result<EnvPath> {
    s.parse()
        .map_err(|e| anyhow::anyhow!("{s:?} is not an environment path: {e}"))
}

fn short(id: &str) -> &str {
    &id[..id.len().min(8)]
}

fn render(e: &anyhow::Error) -> String {
    crate::cli::render_error(e, &Branding::GV)
}

/// A number a form sends as text, or JSON sends as a number; absent or
/// empty is none.
fn lenient_u64<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Either {
        Number(u64),
        Text(String),
        None,
    }
    match Either::deserialize(d)? {
        Either::Number(n) => Ok(Some(n)),
        Either::Text(s) if s.trim().is_empty() => Ok(None),
        Either::Text(s) => s.trim().parse().map(Some).map_err(serde::de::Error::custom),
        Either::None => Ok(None),
    }
}

#[derive(Deserialize)]
struct Named {
    env: String,
    name: String,
    #[serde(default)]
    version: Option<u64>,
}

#[derive(Deserialize)]
struct SetBody {
    env: String,
    name: String,
    value: String,
    /// The version this write replaces; absent to create.
    #[serde(default, deserialize_with = "lenient_u64")]
    expected: Option<u64>,
}

#[derive(Deserialize)]
struct DeleteBody {
    env: String,
    name: String,
    expected: u64,
}

#[derive(Deserialize)]
struct RestoreBody {
    env: String,
    name: String,
    version: u64,
    #[serde(default)]
    expected: Option<u64>,
}

#[derive(Deserialize)]
struct ConfigBody {
    env: String,
    name: String,
    format: String,
    body: String,
    /// The version that was read; absent to create.
    #[serde(default, deserialize_with = "lenient_u64")]
    expected: Option<u64>,
}

#[derive(Deserialize)]
struct PathBody {
    path: String,
    #[serde(default)]
    recursive: bool,
}

#[derive(Deserialize)]
struct MintBody {
    env: String,
    scope: String,
    #[serde(default)]
    ttl: Option<String>,
    /// Names the token is limited to, separated by commas or spaces.
    #[serde(default)]
    only: Option<String>,
}

#[derive(Deserialize)]
struct RevokeBody {
    env: String,
    id: String,
}

#[derive(Deserialize)]
struct EnvBody {
    env: String,
}

#[derive(Deserialize)]
struct KitBody {
    kit: String,
}

#[derive(Deserialize)]
struct ApproveBody {
    request: String,
    env: String,
    scope: String,
    #[serde(default)]
    ttl: Option<String>,
    #[serde(default)]
    only: Option<String>,
    /// Present when the owner approves it as a replacement.
    #[serde(default)]
    replace: Option<String>,
}

#[derive(Deserialize)]
struct RequestBody {
    request: String,
}

#[derive(Deserialize)]
struct NameBody {
    name: String,
}

#[derive(Deserialize)]
struct IdBody {
    id: u64,
}

#[derive(Deserialize)]
struct PassphraseBody {
    passphrase: String,
}

#[derive(Deserialize)]
struct CreateBody {
    passphrase: String,
    again: String,
}

#[derive(Deserialize)]
struct ChangeBody {
    current: String,
    new: String,
    again: String,
}

/// The answer to a passphrase that was not accepted. It never says how the
/// passphrase was wrong; 401 is kept for "no session", so the page can tell
/// the two apart.
fn refused(a: &Attempt) -> Resp {
    match a {
        Attempt::Wait(left) => Resp::json(
            429,
            json!({
                "error": "wait",
                "message": format!(
                    "wrong passphrases were entered: the next attempt is evaluated in {}",
                    words(*left)
                ),
                "wait_ms": left.as_millis() as u64,
            }),
        ),
        Attempt::Wrong(next) => Resp::json(
            403,
            json!({
                "error": "wrong_passphrase",
                "message": match next {
                    Some(w) => format!(
                        "that passphrase was not accepted; the next attempt is evaluated in {}",
                        words(*w)
                    ),
                    None => "that passphrase was not accepted".to_owned(),
                },
                "wait_ms": next.map_or(0, |w| w.as_millis() as u64),
            }),
        ),
        Attempt::Broken(m) => Resp::error(500, "sealed_store", m),
    }
}

fn attempt_result(a: &Attempt) -> &'static str {
    match a {
        Attempt::Wait(_) => "refused: a wait is in force",
        Attempt::Wrong(_) => "refused",
        Attempt::Broken(_) => "failed: the sealed store could not be read",
    }
}

impl App {
    pub fn new(
        config: WebConfig,
        work_factor: u8,
        t: Timings,
        jobs: Receiver<Job>,
        stop: Arc<AtomicBool>,
    ) -> App {
        let data_dir = config.data_dir.clone();
        App {
            host: config.host(),
            enroll_host: config.enroll_host(),
            desk: Desk::new(t.desk),
            refusals: Activity::at(data_dir.join(super::activity::REFUSALS)),
            rings: BTreeMap::new(),
            data_dir,
            work_factor,
            config,
            t,
            jobs,
            stop,
        }
    }

    /// Serve until told to stop, then seal.
    pub fn run(mut self) {
        while !self.stop.load(Ordering::SeqCst) {
            self.tick();
            match self.jobs.recv_timeout(Duration::from_millis(50)) {
                Ok(job) => {
                    match job.door {
                        Door::Ui => {
                            let _ = job.reply.send(self.route(&job.req));
                        }
                        Door::Enroll => {
                            let (resp, handed) = self.enroll_route(&job.req);
                            let sent = job.reply.send(resp).is_ok();
                            // A grant is given out once, so it matters
                            // whether the answer left. A requester that
                            // hung up while it waited for this thread got
                            // nothing: the grant waits for it again.
                            match handed {
                                Some((_, g)) if sent => self.collected(&g),
                                Some((id, _)) => {
                                    self.desk.undo_collect(&id);
                                }
                                None => {}
                            }
                        }
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }
        let logins: Vec<String> = self.rings.keys().cloned().collect();
        for login in logins {
            self.seal_login(&login, "the service stopped");
        }
    }

    /// Seal `login`'s session. A token it approved for a host that has not
    /// collected it is revoked first: nobody could afterwards.
    fn seal_login(&mut self, login: &str, why: &str) {
        if self.rings.get(login).is_some_and(|r| r.session.is_some()) {
            for g in self.desk.take_uncollected(login) {
                self.settle_uncollected(&g);
            }
        }
        if let Some(ring) = self.rings.get_mut(login) {
            ring.seal(why);
        }
    }

    /// An approved token no host collected: revoke it, without rotating,
    /// since nobody read it. If it cannot be revoked it is listed as an
    /// application with that problem, so a person can.
    fn settle_uncollected(&mut self, g: &Granted) {
        let Some(ring) = self.rings.get_mut(&g.login) else {
            return;
        };
        let who = Who {
            login: g.login.clone(),
            device: g.address.clone(),
        };
        let target = format!("{} {} {}", g.name, g.env, short(&g.token_id));
        match revoke_quietly(ring, &g.env, &g.token_id) {
            Ok(()) => note(
                &ring.activity,
                &who,
                Kind::Change,
                "enrol-uncollected",
                &target,
                "revoked without rotating: its host never collected it",
            ),
            Err(why) => {
                let problem =
                    format!("approved, never collected, and not revoked ({why}): revoke it here");
                let _ = Apps::open(&ring.dir).add(g, now(), Some(problem));
                note(
                    &ring.activity,
                    &who,
                    Kind::Change,
                    "enrol-uncollected",
                    &target,
                    "NOT revoked: it stays registered until it expires or is revoked",
                );
            }
        }
    }

    // -------------------------------------------------------- enrolment

    /// The enrolment listener. It serves three routes to application
    /// hosts and nothing else: no page, no vault data, no session, and it
    /// reads no identity. Everything else is an empty refusal.
    ///
    /// Beside the answer: the request and grant a collection just handed
    /// over, for the caller to record once the answer has left.
    fn enroll_route(&mut self, req: &Req) -> (Resp, Option<(String, Granted)>) {
        let mut handed = None;
        let resp = self.enroll_answer(req, &mut handed);
        (resp, handed)
    }

    fn enroll_answer(&mut self, req: &Req, handed: &mut Option<(String, Granted)>) -> Resp {
        let Some(host) = &self.enroll_host else {
            return Resp::empty(404);
        };
        // Its own name, or a loopback literal: a process on this host could
        // send any name anyway, and no page on another name resolves to a
        // loopback literal.
        let named = req.host.as_deref().unwrap_or("");
        let local = ["127.0.0.1:", "localhost:", "[::1]:"]
            .iter()
            .any(|l| named.starts_with(l));
        if !(named == host || local) {
            return Resp::empty(421);
        }
        if req.method != "POST" {
            return Resp::empty(404);
        }
        let address = clean(req.peer.as_deref());
        let host_only = Who {
            login: "-".to_owned(),
            device: address.clone(),
        };
        let bad = |m: &str| Resp::error(400, "bad_request", m);
        match req.path.as_str() {
            crate::enroll::REQUEST => {
                let Ok(body) = req.json::<crate::enroll::Request>() else {
                    return bad("not an enrolment request");
                };
                let (resp, result) = match self.desk.request(&body, &address) {
                    Ok(r) => (Resp::json(200, json!(r)), "waiting".to_owned()),
                    Err(Refused::Bad(m)) => (bad(&m), "refused: not a request".to_owned()),
                    Err(Refused::Full(m)) => {
                        (Resp::error(429, "too_many", m), format!("refused: {m}"))
                    }
                };
                // Every arrival is recorded on the host: whoever can reach
                // this port can ask.
                note(
                    &self.refusals,
                    &host_only,
                    Kind::Session,
                    "enrol-request",
                    &clean(Some(&body.name)),
                    &result,
                );
                resp
            }
            crate::enroll::COLLECT => {
                let Ok(claim) = req.json::<crate::enroll::Claim>() else {
                    return bad("not an enrolment claim");
                };
                let (answer, granted) = self.desk.collect(&claim);
                *handed = granted.map(|g| (claim.id.clone(), g));
                Resp::json(200, json!(answer))
            }
            crate::enroll::DONE => {
                let Ok(claim) = req.json::<crate::enroll::Claim>() else {
                    return bad("not an enrolment claim");
                };
                if let Some(g) = self.desk.done(&claim) {
                    self.reported(&g);
                }
                Resp::json(200, json!({ "v": crate::enroll::MARKER, "ok": true }))
            }
            _ => Resp::empty(404),
        }
    }

    /// Where `login`'s applications are kept.
    fn apps_of(&self, login: &str) -> Apps {
        match self.rings.get(login) {
            Some(ring) => Apps::open(&ring.dir),
            None => Apps::open(&LoginDir::path_for(&self.data_dir, login)),
        }
    }

    fn note_for(&self, g: &Granted, action: &str, result: &str) {
        if let Some(ring) = self.rings.get(&g.login) {
            let who = Who {
                login: g.login.clone(),
                device: g.address.clone(),
            };
            let target = format!("{} {} {}", g.name, g.env, short(&g.token_id));
            note(&ring.activity, &who, Kind::Change, action, &target, result);
        }
    }

    /// A host collected its grant: the application exists from here on.
    fn collected(&mut self, g: &Granted) {
        let result = match self.apps_of(&g.login).add(g, now(), None) {
            Ok(()) => "collected by its host".to_owned(),
            Err(e) => format!("collected by its host; NOT listed: {e}"),
        };
        self.note_for(g, "enrol-collect", &result);
    }

    /// A host reported its token in place: a token it replaced is revoked
    /// now, without rotating, because the host that held it is the host
    /// that holds its replacement.
    fn reported(&mut self, g: &Granted) {
        let apps = self.apps_of(&g.login);
        let _ = apps.reported(&g.token_id);
        let Some(old) = &g.replaces else {
            self.note_for(g, "enrol-done", "its host reported the token in place");
            return;
        };
        let revoked = match self.rings.get_mut(&g.login) {
            Some(ring) => revoke_quietly(ring, &g.env, old),
            None => Err("the keyring is sealed".to_owned()),
        };
        match revoked {
            Ok(()) => {
                let _ = apps.old_token(&g.token_id, None);
                self.note_for(
                    g,
                    "enrol-replace",
                    &format!("revoked the replaced token {} without rotating", short(old)),
                );
            }
            Err(why) => {
                let _ = apps.old_token(
                    &g.token_id,
                    Some(format!(
                        "revocation failed ({why}): token {old} is still valid; revoke it on the tokens page of {}",
                        g.env
                    )),
                );
                self.note_for(
                    g,
                    "enrol-replace",
                    &format!("the replaced token {} was NOT revoked", short(old)),
                );
            }
        }
    }

    /// Each session by its own clock: one login's idle seal, lapsed step-up
    /// or uncollected token says nothing about another's.
    fn tick(&mut self) {
        let (idle, lapse, keep) = (self.t.idle, self.t.stepup_lapse, self.t.handover_lapse);
        let kit_lapse = self.t.kit_lapse;
        let idle_logins: Vec<String> = self
            .rings
            .iter()
            .filter(|(_, r)| {
                r.session
                    .as_ref()
                    .is_some_and(|s| s.last_active.elapsed() > idle)
            })
            .map(|(login, _)| login.clone())
            .collect();
        for login in idle_logins {
            self.seal_login(&login, "idle");
        }
        for event in self.desk.tick() {
            match event {
                Event::Lapsed { name, address } => note(
                    &self.refusals,
                    &Who {
                        login: "-".to_owned(),
                        device: address,
                    },
                    Kind::Session,
                    "enrol-request",
                    &name,
                    "lapsed: nobody answered",
                ),
                Event::Uncollected(g) => self.settle_uncollected(&g),
                Event::Unreported(g) => self.note_for(
                    &g,
                    "enrol-done",
                    "collected, and its host did not report the token in place",
                ),
            }
        }
        for ring in self.rings.values_mut() {
            let Some(s) = ring.session.as_mut() else {
                continue;
            };
            let lapsed = s.pendings.lapsed(lapse);
            let dropped = s.handover.take_if(|h| h.minted.elapsed() > keep);
            if let Some(c) = s.creating.take_if(|c| c.began.elapsed() > kit_lapse) {
                // A step-up to create it may be waiting: it has nothing left
                // to create.
                let waiting = s
                    .pendings
                    .get_op(|op| matches!(op, Op::CreateProject { creation } if *creation == c.id));
                if let Some(id) = waiting {
                    s.pendings.take(id);
                }
                note(
                    &ring.activity,
                    &s.who,
                    Kind::Change,
                    "project-create",
                    &c.held.path().to_string(),
                    "lapsed: nothing was created, and its kit opens nothing",
                );
            }
            if let Some(p) = lapsed {
                note(
                    &ring.activity,
                    &s.who,
                    Kind::StepUp,
                    "step-up",
                    &p.title,
                    "lapsed",
                );
            }
            if let Some(h) = dropped {
                note(
                    &ring.activity,
                    &s.who,
                    Kind::Change,
                    "token",
                    &format!("{} {}", h.env, short(&h.token_id)),
                    "not collected: lapsed; it stays registered until it expires or is revoked",
                );
            }
        }
    }

    /// Whether `login` has a keyring, opening it if it does. A directory
    /// that is not this login's, or that others can read, is an error and
    /// is not opened.
    fn has_ring(&mut self, login: &str) -> Result<bool, String> {
        if let Some(ring) = self.rings.get(login) {
            if ring.session.is_some() || ring.sealed.exists() {
                return Ok(true);
            }
            // Removed on the host since it was opened.
            self.rings.remove(login);
        }
        let Some(dir) = LoginDir::find(&self.data_dir, login)? else {
            return Ok(false);
        };
        let ring = Ring::open(dir.path(), self.work_factor, &self.t);
        if !ring.sealed.exists() {
            return Ok(false);
        }
        self.rings.insert(login.to_owned(), ring);
        Ok(true)
    }

    // ---------------------------------------------------------- routing

    pub fn route(&mut self, req: &Req) -> Resp {
        // Before anything else: a page on another name that resolves here.
        if req.host.as_deref() != Some(self.host.as_str()) {
            return Resp::empty(421);
        }
        // Then who. Only `tailscale serve` can reach this listener from the
        // network, and it sets this header for a user and for nobody else.
        let who = Who::of(req);
        if !req.login.as_deref().is_some_and(|l| self.config.allows(l)) {
            // The path is the requester's own text: bounded and printable.
            note(
                &self.refusals,
                &who,
                Kind::Session,
                "refused-identity",
                &clean(Some(&req.path)),
                "refused",
            );
            return Resp::empty(403);
        }
        let (get, post) = (req.method == "GET", req.method == "POST");
        if !(get || post) {
            return Resp::empty(405);
        }
        if post && !(req.origin.as_deref() == Some(self.config.origin.as_str()) && req.gv_ui) {
            return Resp::error(
                403,
                "forbidden",
                "a change needs this page's origin and its X-GV-UI header",
            );
        }
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", p) if p.starts_with("/assets/") => {
                return super::asset(&p["/assets/".len()..]);
            }
            // Browsers ask for this on their own; answering it keeps a
            // refusal out of every console.
            ("GET", "/favicon.ico") => {
                return Resp::bytes(200, "image/svg+xml", super::FAVICON.as_bytes().to_vec());
            }
            _ => {}
        }
        // From here on, everything is this login's own keyring or nothing.
        let api = req.path.starts_with("/api/");
        match self.has_ring(&who.login) {
            Ok(true) => {}
            Ok(false) => {
                return if post && req.path == "/keyring/create" {
                    self.create_keyring(req, &who)
                } else if api || post {
                    Resp::error(
                        401,
                        "locked",
                        "this login has no keyring yet: create one first",
                    )
                } else {
                    let page = hosted::create_keyring(BIN, &who.login, &who.device);
                    Resp::html(if req.path == "/" { 200 } else { 401 }, page)
                };
            }
            Err(m) => {
                return if api || post {
                    Resp::error(500, "keyring", &m)
                } else {
                    Resp::html(
                        500,
                        hosted::broken_keyring(BIN, &who.login, &who.device, &m),
                    )
                };
            }
        }
        if post && req.path == "/keyring/create" {
            return Resp::error(
                409,
                "keyring_exists",
                "this login already has a keyring, and it is not replaced: it may hold keys",
            );
        }
        if post && req.path == "/unlock" {
            return self.unlock(req, &who);
        }
        let idle = self.t.idle;
        let Some(ring) = self.rings.get_mut(&who.login) else {
            return Resp::error(401, "locked", "sealed: unseal with the passphrase");
        };
        let cookie = req.cookie(COOKIE_SENT).unwrap_or("");
        let live = ring
            .session
            .as_ref()
            .is_some_and(|s| http::same(&s.cookie, cookie) && s.who.login == who.login);
        if req.path == "/" && get {
            return if live {
                Resp::redirect("/projects")
            } else {
                Resp::html(200, sealed_page(ring, &who))
            };
        }
        if !live {
            return if api {
                Resp::error(401, "locked", "sealed: unseal with the passphrase")
            } else {
                Resp::html(401, sealed_page(ring, &who))
            };
        }
        if req.path == "/api/ping" {
            // Liveness is not activity: it does not put off the idle seal.
            return Resp::json(200, json!({ "ok": true, "seals_in": ring.seals_in(idle) }));
        }
        if let Some(s) = ring.session.as_mut() {
            s.last_active = Instant::now();
        }
        if post && req.path == "/api/lock" {
            self.seal_login(&who.login, "locked from the page");
            return Resp::json(200, json!({ "ok": true })).clear_host_cookie(COOKIE);
        }
        let Some(ring) = self.rings.get_mut(&who.login) else {
            return Resp::error(401, "locked", "sealed: unseal with the passphrase");
        };
        let seals_in = ring.seals_in(idle);
        let Some(s) = ring.session.as_mut() else {
            return Resp::error(401, "locked", "sealed: unseal with the passphrase");
        };
        let mut ctx = Ctx {
            s,
            activity: &ring.activity,
            refusals: &self.refusals,
            sealed: &ring.sealed,
            throttle: &mut ring.throttle,
            apps: Apps::open(&ring.dir),
            desk: &mut self.desk,
            config: &self.config,
            t: &self.t,
            seals_in,
        };
        let result = if get { ctx.get(req) } else { ctx.post(req) };
        let _ = ctx.s.owner.save();
        match result {
            Ok(r) => r,
            Err(e) => {
                let message = render(&e);
                if api {
                    Resp::error(400, "refused", &message)
                } else {
                    Resp::html(400, pages::problem(&ctx.frame(None), &message))
                }
            }
        }
    }

    /// A keyring for a login that has none, under the passphrase it gives
    /// twice. Only its own login reaches this, so only its own login can
    /// claim it; an existing keyring never gets here.
    fn create_keyring(&mut self, req: &Req, who: &Who) -> Resp {
        let Ok(body) = req.json::<CreateBody>() else {
            return Resp::error(400, "bad_request", "no passphrase");
        };
        let (first, again) = (Zeroizing::new(body.passphrase), Zeroizing::new(body.again));
        if *first != *again {
            return Resp::error(
                400,
                "mismatch",
                "the two passphrases differ; nothing was written",
            );
        }
        if let Err(m) = check_new_passphrase(&first) {
            return Resp::error(400, "too_short", &m);
        }
        let dir = match LoginDir::create(&self.data_dir, &who.login) {
            Ok(d) => d,
            Err(m) => return Resp::error(500, "keyring", &m),
        };
        let mut ring = Ring::open(dir.path(), self.work_factor, &self.t);
        if let Err(e) = ring.sealed.create(&first) {
            return Resp::error(500, "keyring", &e.to_string());
        }
        note(
            &ring.activity,
            who,
            Kind::Session,
            "keyring-create",
            "",
            "ok",
        );
        // The store was written empty a moment ago: the session holds what
        // it holds, without a second scrypt.
        let resp = start_session(&mut ring, &self.config, who, Unsealed::default());
        self.rings.insert(who.login.clone(), ring);
        resp
    }

    /// The passphrase, for a session. A new session ends this login's one
    /// before, and no other login's.
    fn unlock(&mut self, req: &Req, who: &Who) -> Resp {
        let Some(ring) = self.rings.get_mut(&who.login) else {
            return Resp::error(401, "locked", "this login has no keyring yet");
        };
        let Ok(body) = req.json::<PassphraseBody>() else {
            return Resp::error(400, "bad_request", "no passphrase");
        };
        let passphrase = Zeroizing::new(body.passphrase);
        let keys = match check_passphrase(&ring.sealed, &mut ring.throttle, &passphrase) {
            Ok(k) => k,
            Err(a) => {
                note(
                    &ring.activity,
                    who,
                    Kind::Session,
                    "unseal",
                    "",
                    attempt_result(&a),
                );
                return refused(&a);
            }
        };
        start_session(ring, &self.config, who, keys)
    }
}

/// `/` for a login whose keyring is sealed.
fn sealed_page(ring: &Ring, who: &Who) -> Markup {
    let wait = ring.throttle.wait(now_ms()).map(words);
    hosted::unlock(BIN, &who.login, &who.device, wait.as_deref())
}

/// Open the owner API over `keys` and start `ring`'s session, ending the one
/// it had.
fn start_session(ring: &mut Ring, config: &WebConfig, who: &Who, keys: Unsealed) -> Resp {
    let keys = Arc::new(keys);
    let state = Arc::new(FileStateStore::new(&ring.dir));
    let store: Arc<dyn KeyStore> = keys.clone();
    let dial = config.clone();
    let opened = Owner::open(store, state.clone()).map(|o| {
        // The configured server keeps its name and, when it is on this
        // host, is dialled over loopback. What it answers is verified
        // as any server's is.
        o.with_connector(move |server| {
            crate::client::ClientBuilder::new(dial.dial(server))
                .build()
                .map_err(Error::build)
        })
    });
    let owner = match opened {
        Ok(o) => o,
        Err(e) => {
            note(&ring.activity, who, Kind::Session, "unseal", "", "failed");
            return Resp::error(500, "state", &describe(&e, &Branding::GV));
        }
    };
    ring.seal("another browser unsealed");
    let cookie = http::random_hex(32);
    ring.session = Some(Session {
        cookie: cookie.clone(),
        who: who.clone(),
        last_active: Instant::now(),
        owner,
        keys,
        state,
        pendings: Pendings::default(),
        handover: None,
        creating: None,
    });
    note(&ring.activity, who, Kind::Session, "unseal", "", "ok");
    Resp::json(200, json!({ "ok": true })).host_cookie(COOKIE, &cookie)
}

/// What a request with a session works with: the session, and the parts of
/// the app around it.
struct Ctx<'a> {
    s: &'a mut Session,
    activity: &'a Activity,
    /// The host's record of refused identities, shown to every session.
    refusals: &'a Activity,
    sealed: &'a SealedStore,
    throttle: &'a mut Throttle,
    /// This login's enrolled applications.
    apps: Apps,
    /// The enrolment requests waiting for a person.
    desk: &'a mut Desk,
    config: &'a WebConfig,
    t: &'a Timings,
    seals_in: u64,
}

/// What a performed operation says, and what it left to collect: a minted
/// token, or a new project's recovery kit.
struct Done {
    message: String,
    token: Option<u64>,
    kit: Option<u64>,
}

impl Done {
    fn said(message: String) -> Done {
        Done {
            message,
            token: None,
            kit: None,
        }
    }
}

impl Ctx<'_> {
    fn record(&self, kind: Kind, action: &str, target: &str, result: &str) -> Result<(), String> {
        self.activity.append(&Record {
            ts: now(),
            login: self.s.who.login.clone(),
            device: self.s.who.device.clone(),
            kind,
            action: action.to_owned(),
            target: target.to_owned(),
            result: result.to_owned(),
        })
    }

    fn log(&self, kind: Kind, action: &str, target: &str, result: &str) {
        let _ = self.record(kind, action, target, result);
    }

    /// As [`Ctx::log`], for something that must not happen unrecorded: a
    /// value or a config body reaching the page.
    fn must_log(&self, action: &str, target: &str) -> anyhow::Result<()> {
        self.record(Kind::Reveal, action, target, "ok")
            .map_err(|e| anyhow::anyhow!("not shown, because it could not be recorded: {e}"))
    }

    fn frame(&self, active: Option<&EnvPath>) -> Frame {
        Frame {
            bin: BIN,
            rail: pages::rail_from(self.s.owner.state()),
            active: active.map(ToString::to_string),
            shell: Shell::Hosted {
                login: self.s.who.login.clone(),
                device: self.s.who.device.clone(),
                seals_in: self.seals_in,
            },
        }
    }

    fn open(&mut self, env: &EnvPath) -> anyhow::Result<Environment> {
        Ok(self.s.owner.environment(env)?)
    }

    fn close(&mut self, vault: Environment) {
        self.s.owner.remember(&vault);
    }

    fn get(&mut self, req: &Req) -> anyhow::Result<Resp> {
        let path = req.path.as_str();
        match path {
            "/projects" => return Ok(Resp::html(200, self.projects_page()?)),
            "/keys" => return Ok(Resp::html(200, self.keys_page())),
            "/apps" => return Ok(Resp::html(200, self.apps_page()?)),
            "/activity" => return Ok(Resp::html(200, self.activity_page(None))),
            _ => {}
        }
        if let Some(filter) = path.strip_prefix("/activity/") {
            if filter != hosted::REFUSALS && Kind::from_filter(filter).is_none() {
                return Ok(Resp::html(404, pages::not_found(&self.frame(None))));
            }
            return Ok(Resp::html(200, self.activity_page(Some(filter))));
        }
        if let Some(rest) = path.strip_prefix("/e/") {
            let Some((env, tab)) = rest.rsplit_once('/') else {
                return Ok(Resp::redirect(&format!("/e/{rest}/secrets")));
            };
            let env = parse_env(env)?;
            let page = match tab {
                "secrets" => self.secrets_page(&env, req)?,
                "configs" => self.configs_page(&env, req)?,
                "tokens" => self.tokens_page(&env)?,
                "audit" => self.audit_page(&env)?,
                "compare" => self.compare_page(&env, req)?,
                _ => return Ok(Resp::html(404, pages::not_found(&self.frame(None)))),
            };
            return Ok(Resp::html(200, page));
        }
        Ok(Resp::html(404, pages::not_found(&self.frame(None))))
    }

    fn post(&mut self, req: &Req) -> anyhow::Result<Resp> {
        match req.path.as_str() {
            "/api/reveal" => self.value(req, "reveal"),
            "/api/copy" => self.value(req, "copy"),
            "/api/set" => {
                let mut b: SetBody = req.json()?;
                let result = self.write(&b.env, &b.name, b.value.as_bytes(), b.expected, "write");
                b.value.zeroize();
                result
            }
            "/api/delete" => self.delete(req),
            "/api/restore" => self.restore(req),
            "/api/env/add" => {
                let b: PathBody = req.json()?;
                let path = parse_env(&b.path)?;
                self.s.owner.env_add(&path)?;
                self.log(Kind::Change, "env-add", &path.to_string(), "ok");
                Ok(Resp::json(200, json!({ "created": path.to_string() })))
            }
            "/api/config/save" => self.config_save(req),
            "/api/mint"
            | "/api/revoke"
            | "/api/rotate"
            | "/api/env/delete"
            | "/api/key/add"
            | "/api/key/remove"
            | "/api/project/create"
            | "/api/project/stored"
            | "/api/enroll/approve" => self.ask(req),
            "/api/enroll/dismiss" => self.enroll_dismiss(req),
            "/api/project/kit" => self.kit_take(req),
            "/api/project/cancel" => self.project_cancel(req),
            "/api/stepup/confirm" => self.confirm(req),
            "/api/stepup/cancel" => {
                let b: IdBody = req.json()?;
                if let Some(p) = self.s.pendings.take(b.id) {
                    self.log(Kind::StepUp, "step-up", &p.title, "cancelled");
                }
                Ok(Resp::json(200, json!({ "ok": true })))
            }
            "/api/passphrase" => self.change_passphrase(req),
            "/api/token/take" => self.token_take(req),
            "/api/token/done" => self.token_done(req),
            // There is deliberately nothing here that writes a token to a
            // file or a clipboard on the host, exports the key or a kit of
            // anything that exists, or re-roots a subtree. A project's kit
            // leaves once, before the project exists (`kit_take`).
            _ => Ok(Resp::error(404, "not_found", "no such action")),
        }
    }

    // ---------------------------------------------------------- pages

    fn projects_page(&mut self) -> anyhow::Result<Markup> {
        let projects: Vec<EnvPath> = self
            .s
            .owner
            .state()
            .projects
            .keys()
            .filter_map(|k| k.parse().ok())
            .collect();
        let mut warnings = Vec::new();
        for p in &projects {
            if let Err(e) = self.s.owner.refresh(p) {
                warnings.push(format!(
                    "{p}: showing the cached tree: {}",
                    describe(&e, &Branding::GV)
                ));
            }
        }
        let pending = self.s.creating.as_ref().map(|c| pages::PendingProject {
            id: c.id,
            name: c.held.path().to_string(),
            taken: c.taken,
            lapses_in: self.t.kit_lapse.saturating_sub(c.began.elapsed()).as_secs(),
        });
        Ok(pages::projects(
            &self.frame(None),
            &warnings,
            pending.as_ref(),
        ))
    }

    fn secrets_page(&mut self, env: &EnvPath, req: &Req) -> anyhow::Result<Markup> {
        let vault = self.open(env)?;
        let items = vault.list_all()?;
        let history = match req.q("name") {
            Some(n) => Some((n.to_owned(), vault.history(n)?)),
            None => None,
        };
        let status = vault.status_at_open().clone();
        self.close(vault);
        Ok(pages::secrets(
            &self.frame(Some(env)),
            &env.to_string(),
            &items,
            req.q("all").is_some(),
            history.as_ref().map(|(n, v)| (n.as_str(), v.as_slice())),
            Some(&status),
            None,
            self.t.reveal.as_secs(),
        ))
    }

    fn configs_page(&mut self, env: &EnvPath, req: &Req) -> anyhow::Result<Markup> {
        let vault = self.open(env)?;
        let entries = vault.list_configs()?;
        // A document's format is inside its envelope, so the list decrypts
        // each one to name it. Only the format leaves this function.
        let mut items = Vec::with_capacity(entries.len());
        for e in entries {
            let format = vault.config(&e.name).ok().map(|d| d.format().as_str());
            items.push((e, format));
        }
        let opened = match req.q("name") {
            Some(n) => Some(vault.config(n)?),
            None => None,
        };
        let status = vault.status_at_open().clone();
        self.close(vault);
        let frame = self.frame(Some(env));
        let Some(doc) = opened else {
            return Ok(hosted::configs(
                &frame,
                &env.to_string(),
                &items,
                None,
                Some(&status),
            ));
        };
        self.must_log(
            "config-open",
            &format!("{env} {} v{}", doc.name(), doc.version()),
        )?;
        let mut body = String::from_utf8_lossy(doc.expose()).into_owned();
        let page = hosted::configs(
            &frame,
            &env.to_string(),
            &items,
            Some(&ConfigView {
                name: doc.name(),
                version: doc.version(),
                format: doc.format().as_str(),
                body: &body,
            }),
            Some(&status),
        );
        body.zeroize();
        Ok(page)
    }

    fn tokens_page(&mut self, env: &EnvPath) -> anyhow::Result<Markup> {
        let vault = self.open(env)?;
        let rows = vault.tokens()?;
        let status = vault.status_at_open().clone();
        self.close(vault);
        Ok(pages::tokens(
            &self.frame(Some(env)),
            &env.to_string(),
            &rows,
            Some(&status),
        ))
    }

    /// The audit chain, verified against the head this host stored last
    /// time. A chain that drops, reorders or rewinds past that head is an
    /// error here, and the page says so instead of showing rows.
    fn audit_page(&mut self, env: &EnvPath) -> anyhow::Result<Markup> {
        let vault = self.open(env)?;
        let known = self.s.owner.state().audit.get(&vault.vault_id()).copied();
        let report = self.s.owner.audit(&vault, AUDIT_EARLIER);
        let status = vault.status_at_open().clone();
        self.close(vault);
        let frame = self.frame(Some(env));
        Ok(match report {
            Ok(r) => pages::audit(&frame, &env.to_string(), Ok(&r), known, Some(&status)),
            Err(e) => pages::audit(
                &frame,
                &env.to_string(),
                Err(describe(&e, &Branding::GV)),
                known,
                Some(&status),
            ),
        })
    }

    fn compare_page(&mut self, env: &EnvPath, req: &Req) -> anyhow::Result<Markup> {
        let here = env.to_string();
        let others: Vec<String> = self
            .s
            .owner
            .state()
            .projects
            .values()
            .flat_map(|p| p.tree.keys().cloned())
            .filter(|p| p != &here)
            .collect();
        let result = match req.q("with").filter(|w| !w.is_empty()) {
            Some(w) => {
                let other = parse_env(w)?;
                let rows = self.compare(env, &other)?;
                Some((other.to_string(), rows))
            }
            None => None,
        };
        Ok(pages::compare(
            &self.frame(Some(env)),
            &here,
            &others,
            result.as_ref().map(|(w, r)| (w.as_str(), r.as_slice())),
        ))
    }

    fn read_all(&mut self, env: &EnvPath) -> anyhow::Result<Plaintexts> {
        let vault = self.open(env)?;
        let set = vault.readable(None)?;
        Ok(set
            .iter()
            .map(|s| {
                (
                    s.name().to_owned(),
                    (s.version(), Zeroizing::new(s.expose().to_vec())),
                )
            })
            .collect())
    }

    /// Two independent reads; the page gets only same or different.
    fn compare(&mut self, a: &EnvPath, b: &EnvPath) -> anyhow::Result<Vec<CmpRow>> {
        let left = self.read_all(a)?;
        let right = self.read_all(b)?;
        let names: BTreeSet<&String> = left.keys().chain(right.keys()).collect();
        let rows = names
            .into_iter()
            .map(|n| {
                let (l, r) = (left.get(n), right.get(n));
                CmpRow {
                    name: n.clone(),
                    a: l.map(|x| x.0),
                    b: r.map(|x| x.0),
                    cmp: match (l, r) {
                        (Some(x), Some(y)) if x.1[..] == y.1[..] => Cmp::Same,
                        (Some(_), Some(_)) => Cmp::Differ,
                        (Some(_), None) => Cmp::OnlyA,
                        _ => Cmp::OnlyB,
                    },
                }
            })
            .collect();
        self.log(Kind::Reveal, "compare", &format!("{a} with {b}"), "ok");
        Ok(rows)
    }

    fn held(&self) -> Vec<HeldKey> {
        let mut out = Vec::new();
        for (name, p) in &self.s.owner.state().projects {
            for h in &p.held {
                let below = format!("{h}/");
                out.push(HeldKey {
                    path: h.clone(),
                    project: h == name,
                    reaches: p
                        .tree
                        .keys()
                        .filter(|k| *k == h || k.starts_with(&below))
                        .cloned()
                        .collect(),
                });
            }
        }
        out
    }

    /// Enrolment requests waiting for anyone, and this login's own
    /// applications. A token revoked elsewhere is said to be gone.
    fn apps_page(&mut self) -> anyhow::Result<Markup> {
        let apps = self.apps.list().map_err(anyhow::Error::msg)?;
        // Which of them the server still registers, one listing per
        // environment. An environment that cannot be asked says nothing.
        let mut registered: BTreeMap<String, Option<BTreeSet<String>>> = BTreeMap::new();
        for a in &apps {
            if registered.contains_key(&a.env) {
                continue;
            }
            let ids = parse_env(&a.env).ok().and_then(|env| {
                let vault = self.open(&env).ok()?;
                let ids = vault
                    .tokens()
                    .ok()
                    .map(|ts| ts.iter().map(|t| t.id.to_hex()).collect());
                self.close(vault);
                ids
            });
            registered.insert(a.env.clone(), ids);
        }
        let rows: Vec<hosted::AppRow> = apps
            .into_iter()
            .map(|app| {
                let gone = registered
                    .get(&app.env)
                    .and_then(|ids| ids.as_ref())
                    .is_some_and(|ids| !ids.contains(&app.token_id));
                hosted::AppRow { app, gone }
            })
            .collect();
        let envs: Vec<String> = self
            .frame(None)
            .rail
            .iter()
            .flat_map(|p| {
                p.root
                    .iter()
                    .map(|r| r.path.clone())
                    .chain(p.envs.iter().map(|e| e.path.clone()))
                    .collect::<Vec<_>>()
            })
            .collect();
        Ok(hosted::apps(
            &self.frame(None),
            self.config.enroll_origin.as_deref(),
            &self.desk.waiting(),
            &rows,
            &envs,
            now(),
        ))
    }

    /// Refuse a waiting request. Its host is told so.
    fn enroll_dismiss(&mut self, req: &Req) -> anyhow::Result<Resp> {
        let b: RequestBody = req.json()?;
        if let Some(w) = self.desk.dismiss(&b.request) {
            self.log(
                Kind::Change,
                "enrol-dismiss",
                &format!("{} from {} ({})", w.name, w.address, w.code),
                "dismissed: its host is told it was refused",
            );
        }
        Ok(Resp::json(200, json!({ "ok": true })))
    }

    fn keys_page(&self) -> Markup {
        hosted::keys(&self.frame(None), &self.held(), &self.config.server)
    }

    fn activity_page(&self, filter: Option<&str>) -> Markup {
        // Refused identities belong to no login: they are the host's own
        // record, and every session may read it.
        let records = if filter == Some(hosted::REFUSALS) {
            self.refusals.recent(ACTIVITY_SHOWN, None)
        } else {
            self.activity
                .recent(ACTIVITY_SHOWN, filter.and_then(Kind::from_filter))
        };
        hosted::activity(&self.frame(None), &records, filter)
    }

    // ---------------------------------------------------------- secrets

    /// One value, for one request: a reveal, or a copy the browser makes.
    /// Either way it reaches the page, and either way it is recorded first.
    fn value(&mut self, req: &Req, action: &str) -> anyhow::Result<Resp> {
        let b: Named = req.json()?;
        let env = parse_env(&b.env)?;
        let vault = self.open(&env)?;
        let value = match b.version {
            Some(v) => vault.secret_version(&b.name, v)?,
            None => vault.secret(&b.name)?,
        };
        self.close(vault);
        self.must_log(action, &format!("{env} {} v{}", b.name, value.version()))?;
        let mut text = String::from_utf8_lossy(value.expose()).into_owned();
        let resp = Resp::json(
            200,
            json!({ "value": text, "version": value.version(), "hide_after": self.t.reveal.as_secs() }),
        );
        text.zeroize();
        Ok(resp)
    }

    fn write(
        &mut self,
        env: &str,
        name: &str,
        value: &[u8],
        expected: Option<u64>,
        action: &str,
    ) -> anyhow::Result<Resp> {
        refuse_reserved(&Branding::GV, name)?;
        if value.is_empty() {
            bail!("the value for {name} is empty");
        }
        let env = parse_env(env)?;
        let vault = self.open(&env)?;
        let expect = match expected {
            Some(v) => Expect::Version(v),
            None => Expect::Absent,
        };
        let result = vault.set_secret_expecting(name, value, expect);
        self.close(vault);
        match result {
            Ok(v) => {
                self.log(Kind::Change, action, &format!("{env} {name} v{v}"), "ok");
                // The version, never the value: nothing is echoed back.
                Ok(Resp::json(200, json!({ "version": v })))
            }
            Err(Error::Conflict {
                name: n,
                expected,
                current,
                ..
            }) => Ok(Resp::error(
                409,
                "conflict",
                &format!(
                    "{env}: {}; nothing was overwritten",
                    conflict_text(&n, &expected, current)
                ),
            )),
            Err(e) => Err(e.into()),
        }
    }

    fn delete(&mut self, req: &Req) -> anyhow::Result<Resp> {
        let b: DeleteBody = req.json()?;
        refuse_reserved(&Branding::GV, &b.name)?;
        let env = parse_env(&b.env)?;
        let vault = self.open(&env)?;
        let result = vault.delete_secret(&b.name, Some(b.expected));
        self.close(vault);
        match result {
            Ok(v) => {
                self.log(
                    Kind::Change,
                    "delete",
                    &format!("{env} {} v{v}", b.name),
                    "ok",
                );
                Ok(Resp::json(200, json!({ "version": v })))
            }
            Err(Error::Conflict {
                name: n,
                expected,
                current,
                ..
            }) => Ok(Resp::error(
                409,
                "conflict",
                &format!(
                    "{env}: {}; nothing was deleted",
                    conflict_text(&n, &expected, current)
                ),
            )),
            Err(e) => Err(e.into()),
        }
    }

    fn restore(&mut self, req: &Req) -> anyhow::Result<Resp> {
        let b: RestoreBody = req.json()?;
        let env = parse_env(&b.env)?;
        let vault = self.open(&env)?;
        let value = vault.secret_version(&b.name, b.version)?;
        self.close(vault);
        self.write(&b.env, &b.name, value.expose(), b.expected, "restore")
    }

    /// Save a config document as a new version. The SDK checks the body
    /// (UTF-8, a parse for `toml` and `json`, no credential literal) before
    /// any request, and the version that was read is the precondition, so a
    /// stale edit is refused.
    fn config_save(&mut self, req: &Req) -> anyhow::Result<Resp> {
        let b: ConfigBody = req.json()?;
        let body = Zeroizing::new(b.body.into_bytes());
        refuse_reserved(&Branding::GV, &b.name)?;
        let format =
            ConfigFormat::parse(&b.format).context("a format is toml, json, yaml or text")?;
        if body.is_empty() {
            bail!("the body of config {} is empty", b.name);
        }
        let env = parse_env(&b.env)?;
        let vault = self.open(&env)?;
        let config = NewConfig::new(format, body.to_vec());
        let config = match b.expected {
            Some(v) => config.expect_version(v),
            None => config.expect_absent(),
        };
        let result = vault.set_config(&b.name, config);
        self.close(vault);
        match result {
            Ok(v) => {
                self.log(
                    Kind::Change,
                    "config-save",
                    &format!("{env} {} v{v}", b.name),
                    "ok",
                );
                Ok(Resp::json(200, json!({ "version": v })))
            }
            Err(Error::Conflict {
                name: n,
                expected,
                current,
                ..
            }) => Ok(Resp::error(
                409,
                "conflict",
                &format!(
                    "{env}: {}; nothing was overwritten",
                    conflict_text(&n, &expected, current)
                ),
            )),
            Err(e) => Err(anyhow::Error::from(e).context(format!("config {}", b.name))),
        }
    }

    // ---------------------------------------------------------- step-up

    /// Hold a critical operation, parsed, and say what it is. Nothing is
    /// done here: only [`Ctx::confirm`] performs one.
    fn ask(&mut self, req: &Req) -> anyhow::Result<Resp> {
        if self.s.pendings.is_pending() {
            return Ok(Resp::error(
                409,
                "stepup_pending",
                "another operation is waiting for its passphrase; answer or cancel it first",
            ));
        }
        let (op, title, lines) = match req.path.as_str() {
            "/api/mint" => {
                let b: MintBody = req.json()?;
                let env = parse_env(&b.env)?;
                self.s.owner.require_known(&env)?;
                let scope = Scope::parse(&b.scope)
                    .context("a scope is meta, append, read, admin, config or config-write")?;
                let ttl = b.ttl.as_deref().map(parse_ttl).transpose()?.unwrap_or(0);
                let only = names(b.only.as_deref());
                let lines = vec![
                    format!("environment   {env}"),
                    format!(
                        "scope         {scope} · decrypts {}",
                        pages::decrypts(scope)
                    ),
                    format!(
                        "limited to    {}",
                        if only.is_empty() {
                            "nothing: every name the scope reaches".to_owned()
                        } else {
                            only.join(", ")
                        }
                    ),
                    format!(
                        "expires       {}",
                        if ttl == 0 {
                            "the server's default".to_owned()
                        } else {
                            format!("in {}", pages::span(ttl as i64))
                        }
                    ),
                ];
                (
                    Op::Mint {
                        env: env.clone(),
                        scope,
                        ttl,
                        only,
                    },
                    format!("mint a {scope} token for {env}"),
                    lines,
                )
            }
            "/api/revoke" => {
                let b: RevokeBody = req.json()?;
                let env = parse_env(&b.env)?;
                let id = TokenId::from_hex(&b.id)
                    .map_err(|_| anyhow::anyhow!("a token id is 32 hexadecimal characters"))?;
                let vault = self.open(&env)?;
                let scope = vault
                    .tokens()?
                    .into_iter()
                    .find(|t| t.id == id)
                    .map(|t| t.scope)
                    .with_context(|| format!("{env} has no token {}", short(&b.id)))?;
                self.close(vault);
                // Every scope but meta holds a key that decrypts or signs, so
                // revoking it without rotating would leave that key working.
                let rotate = scope != Scope::Meta;
                let mut lines = vec![
                    format!("environment   {env}"),
                    format!("token         {} · {scope}", short(&b.id)),
                ];
                lines.push(if rotate {
                    format!(
                        "and rotate    {env} moves to a new generation: the token's keys open and sign nothing afterwards"
                    )
                } else {
                    "no rotation   a meta token holds no key that decrypts or signs".to_owned()
                });
                (
                    Op::Revoke {
                        env: env.clone(),
                        id,
                        rotate,
                    },
                    format!("revoke {scope} token {} in {env}", short(&b.id)),
                    lines,
                )
            }
            "/api/rotate" => {
                let b: EnvBody = req.json()?;
                let env = parse_env(&b.env)?;
                self.s.owner.require_known(&env)?;
                let lines = vec![
                    format!("environment   {env}"),
                    "effect        re-encrypt it under fresh keys, and reseal every token"
                        .to_owned(),
                ];
                (
                    Op::Rotate { env: env.clone() },
                    format!("rotate {env}"),
                    lines,
                )
            }
            "/api/env/delete" => {
                let b: PathBody = req.json()?;
                let env = parse_env(&b.path)?;
                self.s.owner.require_known(&env)?;
                let below = self.s.owner.state().project(&env)?.descendants(&env);
                if !below.is_empty() && !b.recursive {
                    let names: Vec<String> = below.iter().map(ToString::to_string).collect();
                    bail!(
                        "{env} has environments below it ({}); delete those first",
                        names.join(", ")
                    );
                }
                let lines = vec![
                    format!("environment   {env}"),
                    "effect        its vault is deleted: every secret, config and token in it is gone"
                        .to_owned(),
                ];
                (
                    Op::DeleteEnv {
                        env: env.clone(),
                        recursive: b.recursive,
                    },
                    format!("delete {env}"),
                    lines,
                )
            }
            "/api/project/create" => {
                let b: NameBody = req.json()?;
                // Checked before any step-up, and before any key exists:
                // the name, and that this keyring does not hold it.
                let name = Segment::new(b.name.trim())
                    .map_err(|e| anyhow::anyhow!("{:?} is not a project name: {e}", b.name))?
                    .to_string();
                if self.s.owner.state().projects.contains_key(&name) {
                    bail!("your keyring already holds a project named {name}");
                }
                if let Some(c) = &self.s.creating {
                    bail!(
                        "the project {} is waiting for its kit to be stored; finish or cancel it first",
                        c.held.path()
                    );
                }
                let server = self.config.server.clone();
                let lines = vec![
                    format!("project       {name}"),
                    format!("server        {server}"),
                    "effect        a new key is generated on this host and its recovery kit is offered to this browser, once".to_owned(),
                    "not yet       nothing is created on the server, or added to your keyring, until you confirm the kit is stored".to_owned(),
                ];
                (
                    Op::BeginProject {
                        name: name.clone(),
                        server,
                    },
                    format!("generate the key and recovery kit of the project {name}"),
                    lines,
                )
            }
            "/api/project/stored" => {
                let b: IdBody = req.json()?;
                let Some(c) = self.s.creating.as_ref().filter(|c| c.id == b.id) else {
                    bail!(
                        "that project is no longer waiting: it lapsed, was cancelled or was already created. nothing was created"
                    );
                };
                if !c.taken {
                    bail!(
                        "the recovery kit of {} has not been downloaded, and it is the only copy of the project's key: download it first. nothing was created",
                        c.held.path()
                    );
                }
                let name = c.held.path().to_string();
                let lines = vec![
                    format!("project       {name}"),
                    format!("server        {}", c.held.server()),
                    "kit           downloaded by this browser; it is the only copy of the project's key".to_owned(),
                    "effect        the project's vault is created on the server, and its key is added to your keyring".to_owned(),
                ];
                (
                    Op::CreateProject { creation: b.id },
                    format!("create the project {name}"),
                    lines,
                )
            }
            "/api/enroll/approve" => {
                let b: ApproveBody = req.json()?;
                let w = self
                    .desk
                    .approvable(&b.request)
                    .map_err(anyhow::Error::msg)?;
                let env = parse_env(&b.env)?;
                self.s.owner.require_known(&env)?;
                let scope = Scope::parse(&b.scope)
                    .context("a scope is meta, append, read, admin, config or config-write")?;
                let ttl = b.ttl.as_deref().map(parse_ttl).transpose()?.unwrap_or(0);
                let only = names(b.only.as_deref());
                // A replacement is the owner's choice, and only of the
                // token the host says it holds, in this environment.
                let replaces = match (&w.replaces, b.replace.as_deref()) {
                    (Some(old), Some(_)) => {
                        let id = TokenId::from_hex(old).map_err(|_| {
                            anyhow::anyhow!("a token id is 32 hexadecimal characters")
                        })?;
                        let vault = self.open(&env)?;
                        let known = vault.tokens()?.iter().any(|t| t.id == id);
                        self.close(vault);
                        if !known {
                            bail!(
                                "the token that host holds ({}) is not one of {env}'s: approve it without replacing, or choose the environment it was minted in",
                                short(old)
                            );
                        }
                        Some(id)
                    }
                    (None, Some(_)) => bail!(
                        "that host did not say which token it holds, so there is nothing to replace"
                    ),
                    _ => None,
                };
                let mut lines = vec![
                    format!("application   {}", w.name),
                    format!("from          {}", w.address),
                    format!("code          {}   compare it with the one the host shows", w.code),
                    format!("environment   {env}"),
                    format!("scope         {scope} · decrypts {}", pages::decrypts(scope)),
                    format!(
                        "limited to    {}",
                        if only.is_empty() {
                            "nothing: every name the scope reaches".to_owned()
                        } else {
                            only.join(", ")
                        }
                    ),
                    format!(
                        "expires       {}",
                        if ttl == 0 {
                            "the server's default".to_owned()
                        } else {
                            format!("in {}", b.ttl.as_deref().unwrap_or(""))
                        }
                    ),
                    "delivery      encrypted to that host's key; shown in no page. revoked if not collected in two minutes".to_owned(),
                ];
                if let Some(old) = &replaces {
                    lines.push(format!(
                        "replaces      token {} is revoked without rotating, once the host reports the new one in place",
                        short(&old.to_hex())
                    ));
                }
                (
                    Op::Enroll {
                        request: w.id.clone(),
                        name: w.name.clone(),
                        address: w.address.clone(),
                        public: w.public.clone(),
                        env: env.clone(),
                        scope,
                        ttl,
                        only,
                        replaces,
                    },
                    format!(
                        "enrol {} ({}) with a {scope} token for {env}",
                        w.name, w.code
                    ),
                    lines,
                )
            }
            "/api/key/add" => {
                let b: KitBody = req.json()?;
                let text = Zeroizing::new(b.kit);
                // The answer never quotes the file: it may be someone's
                // private key, pasted into the wrong box.
                let kit = Kit::parse(&text).map_err(|_| {
                    anyhow::anyhow!(
                        "that file is not a recovery or delegation kit; nothing was stored"
                    )
                })?;
                if kit.server() != self.config.server {
                    bail!(
                        "that kit is for the server {}, and this UI is for {}; nothing was stored",
                        kit.server(),
                        self.config.server
                    );
                }
                let path = kit.path().clone();
                let project = kit.kind() == KitKind::Recovery;
                let lines = vec![
                    format!("path          {path}"),
                    format!(
                        "kind          {}",
                        if project {
                            "recovery kit: the project's own key"
                        } else {
                            "delegation kit: this subtree only"
                        }
                    ),
                    format!(
                        "effect        this host will own {} while it is unsealed",
                        if project {
                            format!("the whole project {path}, now and later")
                        } else {
                            format!("{path} and everything below it")
                        }
                    ),
                ];
                let title = format!("add the key for {path}");
                (Op::AddKey { kit }, title, lines)
            }
            _ => {
                let b: PathBody = req.json()?;
                let path = parse_env(&b.path)?;
                if !self.held().iter().any(|k| k.path == path.to_string()) {
                    bail!("this host holds no key for {path}");
                }
                let lines = vec![
                    format!("path          {path}"),
                    "effect        the key leaves this host's sealed store; nothing on the server changes, and the kit it came from still works".to_owned(),
                ];
                (
                    Op::RemoveKey { path: path.clone() },
                    format!("remove the key for {path}"),
                    lines,
                )
            }
        };
        let lapses_in = self.t.stepup_lapse.as_secs();
        let asks_for = PassphraseStepUp {
            sealed: self.sealed,
            throttle: self.throttle,
        }
        .asks_for();
        let Some(p) = self.s.pendings.open(op, title, lines) else {
            bail!("another operation is waiting for its passphrase");
        };
        let body = json!({
            "stepup": p.id,
            "title": p.title,
            "lines": p.lines,
            "asks_for": asks_for,
            "lapses_in": lapses_in,
        });
        let title = p.title.clone();
        self.log(Kind::StepUp, "step-up", &title, "asked");
        Ok(Resp::json(202, body))
    }

    /// The step-up's answer. On a right passphrase, the held operation is
    /// performed: the one that was shown, from this side's record of it.
    fn confirm(&mut self, req: &Req) -> anyhow::Result<Resp> {
        let c: Confirm = req.json()?;
        let passphrase = Zeroizing::new(c.passphrase);
        let Some(title) = self.s.pendings.get(c.id).map(|p| p.title.clone()) else {
            return Ok(Resp::error(
                410,
                "no_stepup",
                "that operation lapsed, was cancelled or was already answered; nothing was changed",
            ));
        };
        let mut step = PassphraseStepUp {
            sealed: self.sealed,
            throttle: self.throttle,
        };
        if let Err(a) = step.verify(&passphrase) {
            self.log(Kind::StepUp, "step-up", &title, attempt_result(&a));
            return Ok(refused(&a));
        }
        let Some(p) = self.s.pendings.take(c.id) else {
            bail!("that operation is no longer waiting");
        };
        self.log(Kind::StepUp, "step-up", &title, "passed");
        match self.perform(p.op, &passphrase) {
            Ok(done) => {
                self.log(Kind::Change, action_of(&title), &title, "ok");
                Ok(Resp::json(
                    200,
                    json!({
                        "state": "done",
                        "message": done.message,
                        "token": done.token,
                        "kit": done.kit,
                    }),
                ))
            }
            Err(e) => {
                let message = render(&e);
                self.log(Kind::Change, action_of(&title), &title, "failed");
                Ok(Resp::error(400, "failed", &message))
            }
        }
    }

    fn perform(&mut self, op: Op, passphrase: &str) -> anyhow::Result<Done> {
        Ok(match op {
            Op::Mint {
                env,
                scope,
                ttl,
                only,
            } => {
                let vault = self.open(&env)?;
                let token = vault.mint(scope, ttl, &only)?;
                self.close(vault);
                let token_id = token.id().to_string();
                let id = now_ms();
                let message = format!(
                    "minted {scope} token {} for {env}, expiring {}",
                    short(&token_id),
                    fmt_time(token.expires_at())
                );
                self.s.handover = Some(Handover {
                    id,
                    env,
                    token: Zeroizing::new(token.expose().to_owned()),
                    token_id,
                    scope,
                    minted: Instant::now(),
                });
                Done {
                    message,
                    token: Some(id),
                    kit: None,
                }
            }
            Op::Revoke { env, id, rotate } => {
                let vault = self.open(&env)?;
                let hex = id.to_hex();
                let message = match vault.revoke(&id, rotate)?.rotated_to {
                    Some(generation) => format!(
                        "revoked token {} and rotated {env} to generation {generation}; change any value you think its holder read",
                        short(&hex)
                    ),
                    None => format!("revoked token {} in {env}", short(&hex)),
                };
                // If it was an enrolled application's, it is one no more.
                let _ = self.apps.remove(&hex);
                Done::said(message)
            }
            Op::Rotate { env } => {
                let rotated = self
                    .open(&env)?
                    .rotate_with(crate::owner::Unsigned::Refuse)?;
                Done::said(pages::rotated_message(&env.to_string(), &rotated))
            }
            Op::DeleteEnv { env, recursive } => {
                let removal = self.s.owner.env_remove(&env, recursive)?;
                let gone: Vec<String> = removal.deleted.iter().map(ToString::to_string).collect();
                Done::said(format!("deleted {}", gone.join(", ")))
            }
            Op::AddKey { kit } => {
                let path = kit.path().clone();
                let found = self.s.owner.import(&kit)?;
                if let Err(e) = self.sealed.seal(&self.s.keys, passphrase) {
                    // Not on disk, so not in memory either: the two agree.
                    let _ = self.forget_key(&path);
                    bail!("the key was not added: {e}");
                }
                Done::said(format!(
                    "added the key for {path}: {} environments reached",
                    found.found.len().max(1)
                ))
            }
            Op::RemoveKey { path } => {
                self.forget_key(&path)?;
                self.sealed
                    .seal(&self.s.keys, passphrase)
                    .map_err(|e| anyhow::anyhow!("the key was not removed from disk: {e}"))?;
                Done::said(format!(
                    "removed the key for {path} from this host; the server's vaults are unchanged"
                ))
            }
            Op::Enroll {
                request,
                name,
                address,
                public,
                env,
                scope,
                ttl,
                only,
                replaces,
            } => {
                // Still waiting, still unambiguous, and still the key that
                // was restated.
                let w = self.desk.approvable(&request).map_err(anyhow::Error::msg)?;
                if w.public != public {
                    bail!("that request changed since it was restated; nothing was minted");
                }
                let vault = self.open(&env)?;
                let token = vault.mint(scope, ttl, &only)?;
                let token_id = token.id();
                let grant = crate::enroll::Grant {
                    v: crate::enroll::MARKER.to_owned(),
                    token: token.expose().to_owned(),
                    server: self.config.server.clone(),
                    expires_at: token.expires_at(),
                };
                let granted = Granted {
                    login: self.s.who.login.clone(),
                    name: name.clone(),
                    address,
                    env: env.to_string(),
                    token_id: token_id.to_hex(),
                    scope: scope.to_string(),
                    only,
                    expires_at: token.expires_at(),
                    replaces: replaces.map(|id| id.to_hex()),
                };
                // The token exists from here in two places: the server's
                // register, and a ciphertext only that host opens.
                let held = crate::enroll::seal(&public, &grant)
                    .map_err(|e| e.to_string())
                    .and_then(|sealed| {
                        if self.desk.ready(&request, sealed, granted) {
                            Ok(())
                        } else {
                            Err("the request is no longer waiting".to_owned())
                        }
                    });
                drop(grant);
                drop(token);
                if let Err(why) = held {
                    // Nobody can collect it: it must not stay registered.
                    let undone = vault.revoke(&token_id, false);
                    self.close(vault);
                    undone.map_err(|e| {
                        anyhow::anyhow!(
                            "{why}, and the token minted for it ({}) could not be revoked: {}. revoke it on the tokens page of {env}",
                            short(&token_id.to_hex()),
                            describe(&e, &Branding::GV)
                        )
                    })?;
                    bail!("{why}; the token minted for it was revoked");
                }
                self.close(vault);
                Done::said(format!(
                    "approved {name}: a {scope} token for {env} is waiting for its host, encrypted to its key. it is revoked if not collected in two minutes"
                ))
            }
            Op::BeginProject { name, server } => {
                if self.s.creating.is_some() {
                    bail!("another project is waiting for its kit to be stored");
                }
                // The key and its kit exist from here, in this session's
                // memory only. No request is made and nothing is stored.
                let held = self.s.owner.begin_init(&name, &server)?.hold();
                let id = now_ms();
                self.s.creating = Some(Creating {
                    id,
                    held,
                    taken: false,
                    began: Instant::now(),
                });
                Done {
                    message: format!(
                        "the recovery kit of {name} is ready: download it, store it, then confirm"
                    ),
                    token: None,
                    kit: Some(id),
                }
            }
            Op::CreateProject { creation } => {
                let Some(c) = self.s.creating.take_if(|c| c.id == creation && c.taken) else {
                    bail!("that project is no longer waiting; nothing was created");
                };
                let path = c.held.path().clone();
                // What the downloaded kit is worth once the vault exists
                // and its key did not reach the keyring.
                let kit_only = |why: String| {
                    anyhow::anyhow!(
                        "the vault of {path} exists on the server, and its key is not in your keyring: {why}. the kit you downloaded is the only copy of its key. add that kit on the keys page to finish"
                    )
                };
                match self.s.owner.finish_init(c.held) {
                    Ok(_) => {}
                    Err(e) if e.vault_created() => {
                        let _ = self.forget_key(&path);
                        return Err(kit_only(describe(e.error(), &Branding::GV)));
                    }
                    Err(e) => {
                        bail!(
                            "{path} was not created, and its kit opens nothing: {}",
                            describe(e.error(), &Branding::GV)
                        );
                    }
                }
                if let Err(e) = self.sealed.seal(&self.s.keys, passphrase) {
                    // Not on disk, so not in memory either: the two agree.
                    let _ = self.forget_key(&path);
                    return Err(kit_only(e.to_string()));
                }
                Done::said(format!(
                    "created the project {path}; its key is in your keyring, and its recovery kit is the copy you stored"
                ))
            }
        })
    }

    /// The new project's recovery kit, once, as a file for the browser to
    /// save. It is the one time a kit leaves this host, and it is for a
    /// project that does not exist yet: nothing is on the server and
    /// nothing is in the keyring until the kit is confirmed stored.
    fn kit_take(&mut self, req: &Req) -> anyhow::Result<Resp> {
        let b: IdBody = req.json()?;
        let Some(c) = self.s.creating.as_mut().filter(|c| c.id == b.id) else {
            return Ok(Resp::error(
                410,
                "kit_gone",
                "that project is no longer waiting: it lapsed, was cancelled or was created. nothing more is handed over",
            ));
        };
        if c.taken {
            return Ok(Resp::error(
                410,
                "kit_taken",
                "this kit was already handed over, and it is handed over once. if it was not saved, cancel and create the project again: nothing has been created",
            ));
        }
        let name = c.held.path().to_string();
        let file = c.held.recovery_kit().file_name();
        let text = c.held.recovery_kit().render()?;
        // Recorded first: a kit that cannot be recorded does not leave.
        self.activity
            .append(&Record {
                ts: now(),
                login: self.s.who.login.clone(),
                device: self.s.who.device.clone(),
                kind: Kind::Change,
                action: "project-kit".to_owned(),
                target: name,
                result: "handed over".to_owned(),
            })
            .map_err(|e| {
                anyhow::anyhow!("not handed over, because it could not be recorded: {e}")
            })?;
        if let Some(c) = self.s.creating.as_mut() {
            c.taken = true;
        }
        let mut resp = Resp::bytes(200, "application/octet-stream", text.as_bytes().to_vec());
        resp.extra.push((
            "Content-Disposition",
            format!("attachment; filename=\"{file}\""),
        ));
        Ok(resp)
    }

    /// Drop a project that is waiting for its kit to be stored. Nothing was
    /// created, so nothing is undone; a kit already downloaded opens
    /// nothing.
    fn project_cancel(&mut self, req: &Req) -> anyhow::Result<Resp> {
        let b: IdBody = req.json()?;
        if let Some(c) = self.s.creating.take_if(|c| c.id == b.id) {
            let waiting = self
                .s
                .pendings
                .get_op(|op| matches!(op, Op::CreateProject { creation } if *creation == c.id));
            if let Some(id) = waiting {
                self.s.pendings.take(id);
            }
            self.log(
                Kind::Change,
                "project-create",
                &c.held.path().to_string(),
                "cancelled: nothing was created, and its kit opens nothing",
            );
        }
        Ok(Resp::json(200, json!({ "ok": true })))
    }

    /// Drop a held key from memory and from the owner's state: its project
    /// leaves the UI once no key for it is left. No request is made, so
    /// nothing on the server changes.
    fn forget_key(&mut self, path: &EnvPath) -> anyhow::Result<()> {
        self.s.owner.save()?;
        self.s
            .keys
            .delete(&KeyName::Node(path.clone()))
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let mut state = self.s.state.load().map_err(|e| anyhow::anyhow!("{e}"))?;
        let name = path.project_name().to_string();
        let gone = path.to_string();
        if let Some(p) = state.projects.get_mut(&name) {
            p.held.retain(|h| h != &gone);
            let held = p.held.clone();
            p.tree.retain(|k, _| {
                held.iter()
                    .any(|h| k == h || k.starts_with(&format!("{h}/")))
            });
            if p.held.is_empty() {
                state.projects.remove(&name);
            }
        }
        self.s
            .state
            .save(&state)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        self.s.owner.reload()?;
        Ok(())
    }

    /// A new passphrase, given the current one. The current one is checked
    /// like any other attempt, and counts toward the throttle.
    fn change_passphrase(&mut self, req: &Req) -> anyhow::Result<Resp> {
        let b: ChangeBody = req.json()?;
        let (current, new, again) = (
            Zeroizing::new(b.current),
            Zeroizing::new(b.new),
            Zeroizing::new(b.again),
        );
        if *new != *again {
            bail!("the two new passphrases differ; nothing was changed");
        }
        check_new_passphrase(&new).map_err(anyhow::Error::msg)?;
        let mut step = PassphraseStepUp {
            sealed: self.sealed,
            throttle: self.throttle,
        };
        if let Err(a) = step.verify(&current) {
            self.log(
                Kind::StepUp,
                "step-up",
                "change the passphrase",
                attempt_result(&a),
            );
            return Ok(refused(&a));
        }
        self.log(Kind::StepUp, "step-up", "change the passphrase", "passed");
        self.sealed
            .seal(&self.s.keys, &new)
            .map_err(|e| anyhow::anyhow!("the passphrase was not changed: {e}"))?;
        self.log(Kind::Change, "passphrase-change", "", "ok");
        Ok(Resp::json(
            200,
            json!({ "ok": true, "message": "the passphrase was changed: only the new one unseals this host now" }),
        ))
    }

    // ---------------------------------------------------------- token

    /// The minted token, once. It goes to the page, which is the only way
    /// to the person; a second request finds nothing.
    fn token_take(&mut self, req: &Req) -> anyhow::Result<Resp> {
        let b: IdBody = req.json()?;
        let Some(h) = self.s.handover.take_if(|h| h.id == b.id) else {
            return Ok(Resp::error(
                410,
                "token_gone",
                "this token was already handed over, or it lapsed. it stays registered until it expires or is revoked; mint another, and revoke this one if nobody has it",
            ));
        };
        let target = format!("{} {} {}", h.env, h.scope, short(&h.token_id));
        self.log(Kind::Change, "token", &target, "collected");
        let file = format!(
            "{}-{}-{}.token",
            h.env.to_string().replace('/', "-"),
            h.scope,
            short(&h.token_id)
        );
        Ok(Resp::json(
            200,
            json!({ "token": h.token.as_str(), "token_id": h.token_id, "file": file }),
        ))
    }

    /// The dialog was closed. A token nobody asked to see is dropped here,
    /// having never left this process.
    fn token_done(&mut self, req: &Req) -> anyhow::Result<Resp> {
        let b: IdBody = req.json()?;
        if let Some(h) = self.s.handover.take_if(|h| h.id == b.id) {
            self.log(
                Kind::Change,
                "token",
                &format!("{} {} {}", h.env, h.scope, short(&h.token_id)),
                "not collected: discarded; it stays registered until it expires or is revoked",
            );
        }
        Ok(Resp::json(200, json!({ "ok": true })))
    }
}

/// Names from a form field, separated by commas, spaces or lines.
fn names(field: Option<&str>) -> Vec<String> {
    field
        .unwrap_or("")
        .split([',', ' ', '\n'])
        .filter(|n| !n.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Revoke `token_id` in `env` through `ring`'s session, without rotating.
/// For a token nobody read, or one whose holder holds its replacement.
fn revoke_quietly(ring: &mut Ring, env: &str, token_id: &str) -> Result<(), String> {
    let Some(s) = ring.session.as_mut() else {
        return Err("the keyring is sealed".to_owned());
    };
    let env: EnvPath = env.parse().map_err(|_| "not an environment".to_owned())?;
    let id = TokenId::from_hex(token_id).map_err(|_| "not a token id".to_owned())?;
    let vault = s
        .owner
        .environment(&env)
        .map_err(|e| describe(&e, &Branding::GV))?;
    let revoked = vault
        .revoke(&id, false)
        .map(|_| ())
        .map_err(|e| describe(&e, &Branding::GV));
    s.owner.remember(&vault);
    let _ = s.owner.save();
    revoked
}

/// The activity log's action for a step-up's title: its first word or two.
fn action_of(title: &str) -> &'static str {
    match title.split_whitespace().next() {
        Some("mint") => "mint",
        Some("revoke") => "revoke",
        Some("rotate") => "rotate",
        Some("delete") => "env-delete",
        Some("add") => "key-add",
        Some("enrol") => "enrol-approve",
        Some("generate") => "project-kit",
        Some("create") => "project-create",
        Some("remove") => "key-remove",
        _ => "critical",
    }
}
