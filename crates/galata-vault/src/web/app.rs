//! The thread that holds the keys, and everything it serves.
//!
//! One thread owns it all, as in `gv ui`: the sealed store and its throttle,
//! the session with its owner API and unsealed keys, the pending step-up and
//! a minted token awaiting collection. Requests arrive complete from the
//! front (`super::front`) and are answered one at a time.
//!
//! Every request passes, in this order: the exact host, the Tailscale
//! identity, the method, and for a POST the page's own origin and header.
//! Only then is anything routed, and only `/`, `/unlock` and the assets are
//! served without a session.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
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
use super::config::WebConfig;
use super::front::Job;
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
use crate::owner::{Environment, Kit, KitKind, Owner};
use crate::proto::api::Scope;
use crate::proto::ids::TokenId;
use crate::proto::path::EnvPath;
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
}

pub struct App {
    config: WebConfig,
    host: String,
    data_dir: PathBuf,
    sealed: SealedStore,
    throttle: Throttle,
    activity: Activity,
    session: Option<Session>,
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
struct IdBody {
    id: u64,
}

#[derive(Deserialize)]
struct PassphraseBody {
    passphrase: String,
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
        sealed: SealedStore,
        t: Timings,
        jobs: Receiver<Job>,
        stop: Arc<AtomicBool>,
    ) -> App {
        let data_dir = config.data_dir.clone();
        App {
            host: config.host(),
            throttle: Throttle::load(&data_dir, t.throttle_unit),
            activity: Activity::open(&data_dir),
            data_dir,
            config,
            sealed,
            session: None,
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
                    let resp = self.route(&job.req);
                    let _ = job.reply.send(resp);
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }
        self.seal("the service stopped");
    }

    fn log(&self, who: &Who, kind: Kind, action: &str, target: &str, result: &str) {
        let _ = self.activity.append(&Record {
            ts: now(),
            login: who.login.clone(),
            device: who.device.clone(),
            kind,
            action: action.to_owned(),
            target: target.to_owned(),
            result: result.to_owned(),
        });
    }

    /// Seal: end the session and drop the keys from memory. What the session
    /// was waiting for goes with it.
    fn seal(&mut self, why: &str) {
        let Some(mut s) = self.session.take() else {
            return;
        };
        let _ = s.owner.save();
        if let Some(p) = s.pendings.clear() {
            self.log(
                &s.who,
                Kind::StepUp,
                "step-up",
                &p.title,
                "cancelled: sealed",
            );
        }
        if let Some(h) = s.handover.take() {
            self.log(
                &s.who,
                Kind::Change,
                "token",
                &format!("{} {}", h.env, short(&h.token_id)),
                "not collected: sealed; it stays registered until it expires or is revoked",
            );
        }
        self.log(&s.who, Kind::Session, "seal", "", why);
        // The owner, then the last reference to the keys: zeroized here.
        drop(s);
    }

    fn tick(&mut self) {
        if self
            .session
            .as_ref()
            .is_some_and(|s| s.last_active.elapsed() > self.t.idle)
        {
            self.seal("idle");
        }
        let (lapse, keep) = (self.t.stepup_lapse, self.t.handover_lapse);
        let Some(s) = self.session.as_mut() else {
            return;
        };
        let lapsed = s.pendings.lapsed(lapse);
        let dropped = s.handover.take_if(|h| h.minted.elapsed() > keep);
        let who = s.who.clone();
        if let Some(p) = lapsed {
            self.log(&who, Kind::StepUp, "step-up", &p.title, "lapsed");
        }
        if let Some(h) = dropped {
            self.log(
                &who,
                Kind::Change,
                "token",
                &format!("{} {}", h.env, short(&h.token_id)),
                "not collected: lapsed; it stays registered until it expires or is revoked",
            );
        }
    }

    fn seals_in(&self) -> u64 {
        self.session.as_ref().map_or(0, |s| {
            self.t
                .idle
                .saturating_sub(s.last_active.elapsed())
                .as_secs()
        })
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
            self.log(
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
            ("POST", "/unlock") => return self.unlock(req, &who),
            _ => {}
        }
        let cookie = req.cookie(COOKIE_SENT).unwrap_or("");
        let live = self
            .session
            .as_ref()
            .is_some_and(|s| http::same(&s.cookie, cookie) && s.who.login == who.login);
        if req.path == "/" && get {
            return if live {
                Resp::redirect("/projects")
            } else {
                Resp::html(200, self.sealed_page(&who))
            };
        }
        if !live {
            return if req.path.starts_with("/api/") {
                Resp::error(401, "locked", "sealed: unseal with the passphrase")
            } else {
                Resp::html(401, self.sealed_page(&who))
            };
        }
        if req.path == "/api/ping" {
            // Liveness is not activity: it does not put off the idle seal.
            return Resp::json(200, json!({ "ok": true, "seals_in": self.seals_in() }));
        }
        if let Some(s) = self.session.as_mut() {
            s.last_active = Instant::now();
        }
        if post && req.path == "/api/lock" {
            self.seal("locked from the page");
            return Resp::json(200, json!({ "ok": true })).clear_host_cookie(COOKIE);
        }
        let seals_in = self.seals_in();
        let Some(s) = self.session.as_mut() else {
            return Resp::error(401, "locked", "sealed: unseal with the passphrase");
        };
        let mut ctx = Ctx {
            s,
            activity: &self.activity,
            sealed: &self.sealed,
            throttle: &mut self.throttle,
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
                if req.path.starts_with("/api/") {
                    Resp::error(400, "refused", &message)
                } else {
                    Resp::html(400, pages::problem(&ctx.frame(None), &message))
                }
            }
        }
    }

    fn sealed_page(&self, who: &Who) -> Markup {
        if !self.sealed.exists() {
            return hosted::uninitialised(BIN, &who.login, &who.device);
        }
        let wait = self.throttle.wait(now_ms()).map(words);
        hosted::unlock(BIN, &who.login, &who.device, wait.as_deref())
    }

    /// The passphrase, for a session. A new session ends the one before.
    fn unlock(&mut self, req: &Req, who: &Who) -> Resp {
        if !self.sealed.exists() {
            return Resp::error(
                409,
                "uninitialised",
                "this host has no sealed key store: run `gv-web init` on the host",
            );
        }
        let Ok(body) = req.json::<PassphraseBody>() else {
            return Resp::error(400, "bad_request", "no passphrase");
        };
        let passphrase = Zeroizing::new(body.passphrase);
        let keys = match check_passphrase(&self.sealed, &mut self.throttle, &passphrase) {
            Ok(k) => Arc::new(k),
            Err(a) => {
                self.log(who, Kind::Session, "unseal", "", attempt_result(&a));
                return refused(&a);
            }
        };
        let state = Arc::new(FileStateStore::new(&self.data_dir));
        let store: Arc<dyn KeyStore> = keys.clone();
        let dial = self.config.clone();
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
                self.log(who, Kind::Session, "unseal", "", "failed");
                return Resp::error(500, "state", &describe(&e, &Branding::GV));
            }
        };
        self.seal("another browser unsealed");
        let cookie = http::random_hex(32);
        self.session = Some(Session {
            cookie: cookie.clone(),
            who: who.clone(),
            last_active: Instant::now(),
            owner,
            keys,
            state,
            pendings: Pendings::default(),
            handover: None,
        });
        self.log(who, Kind::Session, "unseal", "", "ok");
        Resp::json(200, json!({ "ok": true })).host_cookie(COOKIE, &cookie)
    }
}

/// What a request with a session works with: the session, and the parts of
/// the app around it.
struct Ctx<'a> {
    s: &'a mut Session,
    activity: &'a Activity,
    sealed: &'a SealedStore,
    throttle: &'a mut Throttle,
    config: &'a WebConfig,
    t: &'a Timings,
    seals_in: u64,
}

/// What a performed operation says, and the token it left to collect.
struct Done {
    message: String,
    token: Option<u64>,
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
            "/activity" => return Ok(Resp::html(200, self.activity_page(None))),
            _ => {}
        }
        if let Some(filter) = path.strip_prefix("/activity/") {
            if Kind::from_filter(filter).is_none() {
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
            "/api/mint" | "/api/revoke" | "/api/rotate" | "/api/env/delete" | "/api/key/add"
            | "/api/key/remove" => self.ask(req),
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
            // file or a clipboard on the host, exports a key or a kit,
            // creates a project, or re-roots a subtree.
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
        Ok(pages::projects(&self.frame(None), &warnings))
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

    fn keys_page(&self) -> Markup {
        hosted::keys(&self.frame(None), &self.held(), &self.config.server)
    }

    fn activity_page(&self, filter: Option<&str>) -> Markup {
        let records = self
            .activity
            .recent(ACTIVITY_SHOWN, filter.and_then(Kind::from_filter));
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
                let only: Vec<String> = b
                    .only
                    .as_deref()
                    .unwrap_or("")
                    .split([',', ' ', '\n'])
                    .filter(|n| !n.is_empty())
                    .map(str::to_owned)
                    .collect();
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
                    json!({ "state": "done", "message": done.message, "token": done.token }),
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
                Done {
                    message,
                    token: None,
                }
            }
            Op::Rotate { env } => {
                let generation = self.open(&env)?.rotate()?;
                Done {
                    message: format!("rotated {env} to generation {generation}"),
                    token: None,
                }
            }
            Op::DeleteEnv { env, recursive } => {
                let removal = self.s.owner.env_remove(&env, recursive)?;
                let gone: Vec<String> = removal.deleted.iter().map(ToString::to_string).collect();
                Done {
                    message: format!("deleted {}", gone.join(", ")),
                    token: None,
                }
            }
            Op::AddKey { kit } => {
                let path = kit.path().clone();
                let found = self.s.owner.import(&kit)?;
                if let Err(e) = self.sealed.seal(&self.s.keys, passphrase) {
                    // Not on disk, so not in memory either: the two agree.
                    let _ = self.forget_key(&path);
                    bail!("the key was not added: {e}");
                }
                Done {
                    message: format!(
                        "added the key for {path}: {} environments reached",
                        found.found.len().max(1)
                    ),
                    token: None,
                }
            }
            Op::RemoveKey { path } => {
                self.forget_key(&path)?;
                self.sealed
                    .seal(&self.s.keys, passphrase)
                    .map_err(|e| anyhow::anyhow!("the key was not removed from disk: {e}"))?;
                Done {
                    message: format!(
                        "removed the key for {path} from this host; the server's vaults are unchanged"
                    ),
                    token: None,
                }
            }
        })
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

/// The activity log's action for a step-up's title: its first word or two.
fn action_of(title: &str) -> &'static str {
    match title.split_whitespace().next() {
        Some("mint") => "mint",
        Some("revoke") => "revoke",
        Some("rotate") => "rotate",
        Some("delete") => "env-delete",
        Some("add") => "key-add",
        Some("remove") => "key-remove",
        _ => "critical",
    }
}
