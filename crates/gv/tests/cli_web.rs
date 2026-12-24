//! `gv-web` in-process against a real `gv-server` on loopback, driven over
//! HTTP as a browser behind `tailscale serve` would drive it: every request
//! carries the configured host and the identity headers the proxy adds.
//!
//! Projects and kits are made with the real `gv` binary (a temporary GV_HOME
//! and the file credential store); the hosted UI gets its keys only from a
//! kit, as on a real host. The sealed store uses a low scrypt work factor
//! and the throttle a short unit, so the suite does not wait on either.

#![cfg(feature = "web")]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::time::{Duration, Instant};

use galata_vault::backend::{SqliteStore, StoreConfig};
use galata_vault::enroll::{self as wire, HostKey};
use galata_vault::server::journal::FileJournal;
use galata_vault::server::{AppState, ServerConfig, SystemClock, router};
use galata_vault::web::config::{LoginDir, WebConfig};
use galata_vault::web::{DeskLimits, Limits, Timings, WebHandle, WebOptions};
use gv_adversary::{Adversary, Matcher};
use serde_json::{Value, json};

#[path = "cli_common/mod.rs"]
mod common;

const HOST: &str = "vault.test-tailnet.ts.net:8443";
const ORIGIN: &str = "https://vault.test-tailnet.ts.net:8443";
/// Where application hosts enrol: a port of its own.
const ENROL_HOST: &str = "vault.test-tailnet.ts.net:8444";
const ENROL_ORIGIN: &str = "https://vault.test-tailnet.ts.net:8444";
/// An application host's tailnet address.
const APP_HOST: &str = "100.64.0.40";
const OWNER: &str = "owner@example.com";
/// A second login on the allow-list, with a keyring of its own once it
/// makes one.
const SECOND: &str = "second@example.com";
const SECOND_DEVICE: &str = "100.64.0.21";
const SECOND_PASSPHRASE: &str = "another quite long passphrase";
const DEVICE: &str = "100.64.0.7";
const PASSPHRASE: &str = "correct horse battery staple";
/// scrypt's work factor here: 2^4, so a guess costs a millisecond.
const FACTOR: u8 = 4;

struct Server {
    url: String,
    _dir: tempfile::TempDir,
}

impl Server {
    fn start() -> Server {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("vault.db");
        let store = Arc::new(SqliteStore::open(StoreConfig::new(&db)).unwrap());
        let config = ServerConfig::for_database(&db);
        let journal = Arc::new(FileJournal::open(dir.path().join("journal")).unwrap());
        let app = router(AppState::new(store, journal, config, Arc::new(SystemClock)).unwrap());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                axum::serve(
                    listener,
                    app.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .await
                .unwrap();
            });
        });
        Server {
            url: format!("http://{addr}"),
            _dir: dir,
        }
    }
}

/// The owner's laptop: `gv`, a home, and the kits it writes.
struct Gv {
    home: tempfile::TempDir,
    work: tempfile::TempDir,
    server: String,
}

impl Gv {
    fn new(server: &str) -> Gv {
        Gv {
            home: tempfile::tempdir().unwrap(),
            work: tempfile::tempdir().unwrap(),
            server: server.to_owned(),
        }
    }

    fn run(&self, args: &[&str], stdin: &[u8]) -> Output {
        common::gv(self.home.path(), self.work.path(), args, stdin, &[])
    }

    fn ok(&self, args: &[&str], stdin: &[u8]) -> String {
        let out = self.run(args, stdin);
        assert!(
            out.status.success(),
            "gv {args:?} failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    /// Create `project`, and return its recovery kit's text.
    fn init(&self, project: &str) -> String {
        let kit = self.work.path().join(format!("{project}.gvkit"));
        self.ok(
            &[
                "init",
                project,
                "--server",
                &self.server,
                "--kit",
                kit.to_str().unwrap(),
            ],
            b"saved\n",
        );
        std::fs::read_to_string(kit).unwrap()
    }

    /// A delegation kit for `path`, as text.
    fn kit(&self, path: &str) -> String {
        let out = self
            .work
            .path()
            .join(format!("{}.gvkit", path.replace('/', "-")));
        self.ok(
            &[
                "key",
                "export",
                path,
                "--out",
                out.to_str().unwrap(),
                "--yes",
            ],
            b"",
        );
        std::fs::read_to_string(out).unwrap()
    }

    fn set(&self, env: &str, name: &str, value: &str) {
        self.ok(&["set", name, "--env", env], value.as_bytes());
    }

    fn get(&self, env: &str, name: &str) -> String {
        self.ok(&["get", name, "--env", env], b"")
    }

    fn generation(&self, env: &str) -> u32 {
        let out = self.ok(&["status", "--env", env], b"");
        let line = out.lines().find(|l| l.starts_with("generation")).unwrap();
        line.split_whitespace().last().unwrap().parse().unwrap()
    }
}

fn quick() -> Timings {
    Timings {
        idle: Duration::from_secs(60),
        stepup_lapse: Duration::from_secs(30),
        handover_lapse: Duration::from_secs(30),
        kit_lapse: Duration::from_secs(30),
        reveal: Duration::from_secs(10),
        throttle_unit: Duration::from_millis(30),
        limits: Limits::default(),
        desk: DeskLimits {
            lapse: Duration::from_secs(30),
            collect: Duration::from_secs(30),
            remember: Duration::from_secs(30),
            ..DeskLimits::default()
        },
    }
}

/// Run `open`, which takes a data directory's lock, again while that lock is
/// only briefly held. A `gv` this test binary spawns from another thread
/// carries a copy of every descriptor between fork and exec, the lock's
/// included, so a gv-web restarted in that window finds its own directory
/// "already open". A directory that stays held still fails, after 2 s.
fn while_lock_lingers<T>(mut open: impl FnMut() -> anyhow::Result<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match open() {
            Err(e)
                if e.to_string().contains("already open in another gv-web")
                    && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(20));
            }
            r => return r.unwrap(),
        }
    }
}

/// The host: a data directory and a running `gv-web`.
struct Web {
    handle: Option<WebHandle>,
    base: String,
    data: PathBuf,
    server: String,
    timings: Timings,
    /// The enrolment listener, once started: kept across a restart, as a
    /// configured port is.
    enrol_port: Option<u16>,
    /// Whether enrolment is configured at all.
    enrol: bool,
    /// The scrypt work factor of keyrings this service writes.
    factor: u8,
    _dir: tempfile::TempDir,
}

impl Web {
    fn config(data: &Path, server: &str) -> WebConfig {
        Web::config_with(data, server, Some(0))
    }

    /// With enrolment on `enrol`'s port, or off.
    fn config_with(data: &Path, server: &str, enrol: Option<u16>) -> WebConfig {
        let enrolment = match enrol {
            Some(port) => format!(
                "enroll_origin = \"{ENROL_ORIGIN}\"\nenroll_listen = \"127.0.0.1:{port}\"\n"
            ),
            None => String::new(),
        };
        WebConfig::parse(
            &format!(
                "listen = \"127.0.0.1:0\"\norigin = \"{ORIGIN}\"\nallow = [\"{OWNER}\", \"{SECOND}\"]\n\
                 data_dir = \"{}\"\nserver = \"{server}\"\n{enrolment}",
                data.display()
            ),
            Path::new("web.toml"),
        )
        .unwrap()
    }

    /// A host with the owner's keyring and no enrolment configured.
    fn without_enrolment(server: &str, timings: Timings) -> Web {
        let mut web = Web::bare(server, timings);
        web.stop();
        web.enrol = false;
        web.init(PASSPHRASE);
        web.start();
        web
    }

    /// The enrolment listener, as a process on its host reaches it.
    fn enrol_addr(&self) -> String {
        format!("127.0.0.1:{}", self.enrol_port.unwrap())
    }

    /// An application host asking this service.
    fn app_host(&self) -> AppHost {
        AppHost {
            base: format!("http://{}", self.enrol_addr()),
            address: APP_HOST.to_owned(),
        }
    }

    /// A host on which no login has a keyring yet.
    fn bare(server: &str, timings: Timings) -> Web {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let mut web = Web {
            handle: None,
            base: String::new(),
            data,
            server: server.to_owned(),
            timings,
            enrol_port: None,
            enrol: true,
            factor: FACTOR,
            _dir: dir,
        };
        web.start();
        web
    }

    /// A host on which the owner has a keyring.
    fn new(server: &str, timings: Timings) -> Web {
        let mut web = Web::bare(server, timings);
        web.stop();
        web.init(PASSPHRASE);
        web.start();
        web
    }

    fn init(&self, passphrase: &'static str) {
        while_lock_lingers(|| {
            galata_vault::web::init(
                &Web::config(&self.data, &self.server),
                OWNER,
                true,
                FACTOR,
                &mut |_| Ok(passphrase.to_owned()),
            )
        });
    }

    fn start(&mut self) {
        let enrol = self.enrol.then(|| self.enrol_port.unwrap_or(0));
        let handle = while_lock_lingers(|| {
            galata_vault::web::start(WebOptions {
                config: Web::config_with(&self.data, &self.server, enrol),
                timings: self.timings,
                work_factor: self.factor,
            })
        });
        assert!(handle.addr.ip().is_loopback());
        assert_eq!(handle.enroll_addr.is_some(), self.enrol);
        self.enrol_port = handle.enroll_addr.map(|a| {
            assert!(a.ip().is_loopback());
            a.port()
        });
        self.base = format!("http://{}", handle.addr);
        self.handle = Some(handle);
    }

    fn stop(&mut self) {
        if let Some(mut h) = self.handle.take() {
            h.stop();
        }
    }

    fn addr(&self) -> String {
        self.base.trim_start_matches("http://").to_owned()
    }

    /// `login`'s directory on the host.
    fn ring(&self, login: &str) -> PathBuf {
        LoginDir::path_for(&self.data, login)
    }

    /// The owner's activity log.
    fn activity(&self) -> String {
        self.activity_of(OWNER)
    }

    fn activity_of(&self, login: &str) -> String {
        std::fs::read_to_string(self.ring(login).join("activity.log")).unwrap_or_default()
    }

    /// The owner's activity records, oldest first.
    fn records(&self) -> Vec<Value> {
        self.records_of(OWNER)
    }

    fn records_of(&self, login: &str) -> Vec<Value> {
        self.activity_of(login)
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    /// The host's record of refused identities, oldest first.
    fn refusals(&self) -> Vec<Value> {
        std::fs::read_to_string(self.data.join("refusals.log"))
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    fn browser(&self) -> Browser {
        self.browser_as(OWNER, DEVICE)
    }

    fn browser_as(&self, login: &str, device: &str) -> Browser {
        Browser {
            base: self.base.clone(),
            login: Some(login.to_owned()),
            device: device.to_owned(),
            cookie: None,
            seen: Vec::new(),
        }
    }

    /// The second login, with a keyring it created in its browser and an
    /// unsealed session.
    fn second(&self) -> Browser {
        let mut b = self.browser_as(SECOND, SECOND_DEVICE);
        let r = b.create(SECOND_PASSPHRASE, SECOND_PASSPHRASE);
        assert_eq!(r.status, 200, "{}", r.body);
        b
    }

    /// A browser with an unsealed session.
    fn unsealed(&self) -> Browser {
        let mut b = self.browser();
        let r = b.unlock(PASSPHRASE);
        assert_eq!(r.status, 200, "{}", r.body);
        b
    }
}

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_redirects(0)
        .build()
        .into()
}

struct Reply {
    status: u16,
    headers: ureq::http::HeaderMap,
    body: String,
}

impl Reply {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or(Value::Null)
    }

    fn header(&self, name: &str) -> Option<String> {
        self.headers
            .get(name)
            .map(|v| v.to_str().unwrap().to_owned())
    }
}

/// A browser on the tailnet, as `tailscale serve` presents it: the
/// configured host, and the identity headers. Every body is kept, for the
/// leak checks.
struct Browser {
    base: String,
    login: Option<String>,
    device: String,
    cookie: Option<String>,
    seen: Vec<(String, String)>,
}

impl Browser {
    fn keep(&mut self, path: &str, mut r: ureq::http::Response<ureq::Body>) -> Reply {
        let body = r.body_mut().read_to_string().unwrap_or_default();
        self.seen.push((path.to_owned(), body.clone()));
        Reply {
            status: r.status().as_u16(),
            headers: r.headers().clone(),
            body,
        }
    }

    fn get(&mut self, path: &str) -> Reply {
        let mut rb = agent()
            .get(format!("{}{path}", self.base))
            .header("Host", HOST)
            .header("X-Forwarded-For", &self.device);
        if let Some(l) = &self.login {
            rb = rb.header("Tailscale-User-Login", l);
        }
        if let Some(c) = &self.cookie {
            rb = rb.header("Cookie", c);
        }
        let r = rb.call().unwrap();
        self.keep(path, r)
    }

    fn post_with(&mut self, path: &str, body: Value, origin: Option<&str>, header: bool) -> Reply {
        let mut rb = agent()
            .post(format!("{}{path}", self.base))
            .header("Host", HOST)
            .header("X-Forwarded-For", &self.device)
            .header("Content-Type", "application/json");
        if let Some(l) = &self.login {
            rb = rb.header("Tailscale-User-Login", l);
        }
        if let Some(c) = &self.cookie {
            rb = rb.header("Cookie", c);
        }
        if let Some(o) = origin {
            rb = rb.header("Origin", o);
        }
        if header {
            rb = rb.header("X-GV-UI", "1");
        }
        let r = rb.send(serde_json::to_vec(&body).unwrap()).unwrap();
        self.keep(path, r)
    }

    fn post(&mut self, path: &str, body: Value) -> Reply {
        self.post_with(path, body, Some(ORIGIN), true)
    }

    /// Submit the passphrase, keeping the session cookie if one comes back.
    fn unlock(&mut self, passphrase: &str) -> Reply {
        let r = self.post("/unlock", json!({ "passphrase": passphrase }));
        if let Some(c) = r.header("set-cookie") {
            self.cookie = Some(c.split(';').next().unwrap().to_owned());
        }
        r
    }

    /// Create this login's keyring, keeping the session cookie it starts.
    fn create(&mut self, passphrase: &str, again: &str) -> Reply {
        let r = self.post(
            "/keyring/create",
            json!({ "passphrase": passphrase, "again": again }),
        );
        if let Some(c) = r.header("set-cookie") {
            self.cookie = Some(c.split(';').next().unwrap().to_owned());
        }
        r
    }

    /// Ask for a critical operation; the step-up's id.
    fn ask(&mut self, path: &str, body: Value) -> u64 {
        let r = self.post(path, body);
        assert_eq!(r.status, 202, "{}", r.body);
        r.json()["stepup"].as_u64().unwrap()
    }

    fn confirm(&mut self, id: u64, passphrase: &str) -> Reply {
        self.post(
            "/api/stepup/confirm",
            json!({ "id": id, "passphrase": passphrase }),
        )
    }

    /// Ask, then pass the step-up.
    fn critical(&mut self, path: &str, body: Value) -> Value {
        let id = self.ask(path, body);
        let r = self.confirm(id, PASSPHRASE);
        assert_eq!(r.status, 200, "{}", r.body);
        r.json()
    }

    fn add_kit(&mut self, kit: &str) {
        self.critical("/api/key/add", json!({ "kit": kit }));
    }
}

/// An application host on the tailnet, as `tailscale serve` presents it on
/// the enrolment port: the enrolment name, its address, and no identity.
struct AppHost {
    base: String,
    address: String,
}

impl AppHost {
    fn post(&self, route: &str, body: Value) -> Reply {
        let mut r = agent()
            .post(format!("{}{route}", self.base))
            .header("Host", ENROL_HOST)
            .header("X-Forwarded-For", &self.address)
            .header("Content-Type", "application/json")
            .send(serde_json::to_vec(&body).unwrap())
            .unwrap();
        let body = r.body_mut().read_to_string().unwrap_or_default();
        Reply {
            status: r.status().as_u16(),
            headers: r.headers().clone(),
            body,
        }
    }

    /// Ask for a token for `name` with `key`; the claim to collect with.
    fn request(&self, name: &str, key: &HostKey, replaces: Option<&str>) -> Value {
        let r = self.post(
            wire::REQUEST,
            json!({ "v": wire::MARKER, "name": name, "public": key.public(), "replaces": replaces }),
        );
        assert_eq!(r.status, 200, "{}", r.body);
        let a = r.json();
        assert_eq!(a["v"], wire::MARKER);
        json!({ "v": wire::MARKER, "id": a["id"], "collect_secret": a["collect_secret"] })
    }

    fn outcome(&self, claim: &Value) -> Value {
        let r = self.post(wire::COLLECT, claim.clone());
        assert_eq!(r.status, 200, "{}", r.body);
        r.json()
    }

    /// Collect an approved grant and open it with `key`.
    fn collect(&self, claim: &Value, key: &HostKey) -> wire::Grant {
        let a = self.outcome(claim);
        assert_eq!(a["outcome"], "ready", "{a}");
        key.open(a["sealed"].as_str().unwrap()).unwrap()
    }

    fn done(&self, claim: &Value) {
        assert_eq!(self.post(wire::DONE, claim.clone()).status, 200);
    }
}

/// The id of the one request waiting on the Apps page for `name`.
fn waiting_request(b: &mut Browser, name: &str) -> String {
    let page = b.get("/apps").body;
    let row = page
        .split("data-request=\"")
        .skip(1)
        .find(|part| part.contains(&format!(">{name}<")))
        .unwrap_or_else(|| panic!("no request for {name} on the Apps page"));
    row.split('"').next().unwrap().to_owned()
}

/// Approve `name`'s request as `grant` says, passing the step-up.
fn approve(b: &mut Browser, name: &str, grant: Value) -> Value {
    let mut body = grant;
    body["request"] = json!(waiting_request(b, name));
    b.critical("/api/enroll/approve", body)
}

/// `gv` with `token` in its environment, against `server`: a service.
fn as_service(server: &str, token: &str, args: &[&str]) -> Output {
    let home = tempfile::tempdir().unwrap();
    common::gv(
        home.path(),
        home.path(),
        args,
        b"",
        &[("GV_SERVER", server), ("GV_TOKEN", token)],
    )
}

/// Let a throttle wait of the first few failures pass.
fn wait_out(failures: u32) {
    std::thread::sleep(Duration::from_millis(30 * (1 << failures) + 40));
}

fn raw(addr: &str, request: &str) -> String {
    let mut s = TcpStream::connect(addr).unwrap();
    s.write_all(request.as_bytes()).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

/// Every file under `dir`, at any depth.
fn files_under(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            out.extend(files_under(&path));
        } else {
            out.push(path);
        }
    }
    out
}

/// A project `acme` with `acme/dev` and `acme/prod`, made on the laptop.
fn project(server: &str) -> (Gv, String) {
    let gv = Gv::new(server);
    let recovery = gv.init("acme");
    gv.ok(&["env", "add", "acme/dev"], b"");
    gv.ok(&["env", "add", "acme/prod"], b"");
    (gv, recovery)
}

// ------------------------------------------------------------------ access

#[test]
fn only_allow_listed_tailscale_identities_are_served() {
    let server = Server::start();
    let web = Web::new(&server.url, quick());

    let mut b = web.browser();
    let r = b.get("/");
    assert_eq!(r.status, 200);
    assert!(r.body.contains("sealed") && r.body.contains(OWNER));

    // A login that is not on the list: a refusal with nothing in it.
    let mut other = web.browser();
    other.login = Some("guest@example.com".to_owned());
    other.device = "100.64.0.99".to_owned();
    for path in ["/", "/projects", "/assets/app.js", "/api/ping"] {
        let r = other.get(path);
        assert_eq!(r.status, 403, "{path}");
        assert!(r.body.is_empty(), "{path}: {}", r.body);
    }
    let r = other.post("/unlock", json!({ "passphrase": PASSPHRASE }));
    assert_eq!(r.status, 403);
    assert!(r.body.is_empty() && r.header("set-cookie").is_none());

    // No identity at all, as from a tagged device: the same.
    let mut tagged = web.browser();
    tagged.login = None;
    let r = tagged.get("/");
    assert_eq!(r.status, 403);
    assert!(r.body.is_empty());

    // A login that only resembles one on the list is not on the list.
    let mut near = web.browser();
    near.login = Some("Owner@example.com".to_owned());
    assert_eq!(near.get("/").status, 403);

    // A refused identity has no keyring to be recorded in: it is in the
    // host's own record, and in no login's activity.
    let refusals: Vec<Value> = web
        .refusals()
        .into_iter()
        .filter(|r| r["action"] == "refused-identity")
        .collect();
    assert!(refusals.len() >= 6);
    assert!(
        web.records()
            .iter()
            .all(|r| r["action"] != "refused-identity")
    );
    assert!(refusals.iter().any(|r| r["login"] == "guest@example.com"
        && r["device"] == "100.64.0.99"
        && r["result"] == "refused"));
    assert!(refusals.iter().any(|r| r["login"] == "-"));

    // Every unsealed session can read that record, under its own filter;
    // a login's own activity does not list it.
    let mut b = web.unsealed();
    let page = b.get("/activity/refusals").body;
    assert!(page.contains("guest@example.com") && page.contains("100.64.0.99"));
    assert!(page.contains("refused-identity"));
    assert!(!b.get("/activity").body.contains("guest@example.com"));
}

#[test]
fn every_request_is_checked_and_every_response_hardened() {
    let server = Server::start();
    let (gv, recovery) = project(&server.url);
    gv.set("acme/dev", "API_KEY", "v1");
    let web = Web::new(&server.url, quick());
    let addr = web.addr();

    // Another name that resolves here is refused first, with nothing in it.
    let out = raw(
        &addr,
        &format!(
            "GET / HTTP/1.1\r\nHost: attacker.example\r\nTailscale-User-Login: {OWNER}\r\nConnection: close\r\n\r\n"
        ),
    );
    assert!(out.starts_with("HTTP/1.1 421"), "{out}");
    assert!(out.to_lowercase().contains("content-security-policy"));
    assert!(out.ends_with("\r\n\r\n"), "a refusal has no body: {out}");
    // The loopback address itself is not the configured host either.
    let out = raw(
        &addr,
        &format!(
            "GET / HTTP/1.1\r\nHost: {addr}\r\nTailscale-User-Login: {OWNER}\r\nConnection: close\r\n\r\n"
        ),
    );
    assert!(out.starts_with("HTTP/1.1 421"), "{out}");

    // Unsealing needs the page's own origin and its header.
    let mut b = web.browser();
    let pass = json!({ "passphrase": PASSPHRASE });
    assert_eq!(
        b.post_with("/unlock", pass.clone(), Some(ORIGIN), false)
            .status,
        403
    );
    assert_eq!(
        b.post_with("/unlock", pass.clone(), Some("https://evil.example"), true)
            .status,
        403
    );
    assert_eq!(b.post_with("/unlock", pass.clone(), None, true).status, 403);
    // The loopback origin is not the page's origin.
    assert_eq!(
        b.post_with("/unlock", pass, Some(&web.base), true).status,
        403
    );
    assert!(b.cookie.is_none());

    let mut b = web.unsealed();
    b.add_kit(&recovery);

    // A page, an asset, an API answer, an API error, a missing page.
    for path in [
        "/projects",
        "/assets/app.css",
        "/assets/app.js",
        "/api/ping",
        "/nope",
        "/e/acme/dev/secrets",
        "/keys",
        "/activity",
    ] {
        let r = b.get(path);
        assert!(
            r.header("content-security-policy")
                .unwrap()
                .starts_with("default-src 'none'; script-src 'self'; style-src 'self'"),
            "{path}"
        );
        assert_eq!(
            r.header("cache-control").as_deref(),
            Some("no-store"),
            "{path}"
        );
        assert_eq!(
            r.header("x-content-type-options").as_deref(),
            Some("nosniff")
        );
        assert_eq!(r.header("referrer-policy").as_deref(), Some("no-referrer"));
        assert_eq!(r.header("x-frame-options").as_deref(), Some("DENY"));
        assert!(r.header("access-control-allow-origin").is_none(), "{path}");
    }
    // The refusals carry them too.
    let mut guest = web.browser();
    guest.login = Some("guest@example.com".to_owned());
    let r = guest.get("/projects");
    assert_eq!(r.status, 403);
    assert_eq!(r.header("cache-control").as_deref(), Some("no-store"));
    assert!(r.header("content-security-policy").is_some());
    let r = b.post_with("/api/set", json!({}), Some(ORIGIN), false);
    assert_eq!(r.status, 403);
    assert!(r.header("content-security-policy").is_some());

    let page = b.get("/e/acme/dev/secrets").body;
    assert!(!page.contains("<script>") && !page.contains(" style="));

    // A URL carries no value, no credential, and no key it does not know.
    assert_eq!(b.get("/e/acme/dev/secrets?value=hunter2").status, 400);
    assert_eq!(b.get("/e/acme/dev/secrets?name=gvt1_abcdef").status, 400);
    assert_eq!(b.get("/e/acme/dev/secrets?name=GVK1%5Fabcdef").status, 400);
    assert_eq!(b.get("/e/acme/dev/secrets?passphrase=x").status, 400);

    // A GET changes nothing, even at an action's path.
    for path in ["/api/lock", "/api/rotate", "/api/set", "/unlock"] {
        let r = b.get(path);
        assert!(r.status == 404 || r.status == 400, "{path}: {}", r.status);
    }
    assert_eq!(b.get("/projects").status, 200, "the session was not locked");
    assert_eq!(gv.generation("acme/dev"), 1, "nothing was rotated");

    // A method that is neither is refused.
    let out = raw(
        &addr,
        &format!(
            "DELETE /api/set HTTP/1.1\r\nHost: {HOST}\r\nTailscale-User-Login: {OWNER}\r\nConnection: close\r\n\r\n"
        ),
    );
    assert!(out.starts_with("HTTP/1.1 405"), "{out}");

    // A name shaped like markup is shown as text.
    let r = b.post(
        "/api/set",
        json!({ "env": "acme/dev", "name": "<b>bold</b>", "value": "v" }),
    );
    assert_eq!(r.status, 200, "{}", r.body);
    let page = b.get("/e/acme/dev/secrets").body;
    assert!(page.contains("&lt;b&gt;bold&lt;/b&gt;") && !page.contains("<b>bold</b>"));

    // A lost race is reported, never overwritten.
    let r = b.post(
        "/api/set",
        json!({ "env": "acme/dev", "name": "API_KEY", "value": "v2", "expected": 7 }),
    );
    assert_eq!(r.status, 409, "{}", r.body);
    assert_eq!(gv.get("acme/dev", "API_KEY"), "v1");

    // A session cookie does not carry another login in.
    let mut stolen = web.browser();
    stolen.cookie = b.cookie.clone();
    stolen.login = Some("guest@example.com".to_owned());
    assert_eq!(stolen.get("/projects").status, 403);
}

#[test]
fn a_stalled_client_delays_nobody_and_an_oversized_body_is_refused() {
    let server = Server::start();
    let mut timings = quick();
    timings.limits = Limits {
        headers: Duration::from_millis(400),
        body: Duration::from_millis(400),
    };
    let web = Web::new(&server.url, timings);
    let addr = web.addr();

    // One client opens a connection and sends half a request line; another
    // promises a body and never sends it.
    let mut silent = TcpStream::connect(&addr).unwrap();
    silent.write_all(b"GET / HT").unwrap();
    let mut slow = TcpStream::connect(&addr).unwrap();
    slow.write_all(
        format!(
            "POST /unlock HTTP/1.1\r\nHost: {HOST}\r\nTailscale-User-Login: {OWNER}\r\nOrigin: {ORIGIN}\r\nX-GV-UI: 1\r\nContent-Length: 40\r\n\r\n{{\"pass"
        )
        .as_bytes(),
    )
    .unwrap();

    // Everyone else is answered meanwhile, at once.
    let started = Instant::now();
    let mut b = web.browser();
    for _ in 0..5 {
        assert_eq!(b.get("/").status, 200);
    }
    assert!(
        started.elapsed() < Duration::from_millis(300),
        "the stalled clients delayed others: {:?}",
        started.elapsed()
    );

    // Both stalled connections are closed once their time is up.
    for (stream, what) in [(&mut silent, "headers"), (&mut slow, "body")] {
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut out = Vec::new();
        let closed = stream.read_to_end(&mut out);
        assert!(closed.is_ok(), "{what}: the connection was left open");
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "{what}: closed only after {:?}",
            started.elapsed()
        );
        let text = String::from_utf8_lossy(&out);
        assert!(
            text.is_empty() || text.starts_with("HTTP/1.1 408"),
            "{what}: {text}"
        );
    }

    // A body over the limit is refused, and the service keeps serving.
    let big = "x".repeat(70 * 1024);
    let r = b.post("/unlock", json!({ "passphrase": big }));
    assert_eq!(r.status, 413);
    assert!(r.header("content-security-policy").is_some());
    assert_eq!(b.get("/").status, 200);
    assert_eq!(b.unlock(PASSPHRASE).status, 200);
}

// ---------------------------------------------------------------- sessions

#[test]
fn unsealing_starts_one_secure_session() {
    let server = Server::start();
    let (_gv, recovery) = project(&server.url);
    let mut web = Web::bare(&server.url, quick());

    // Before the login has a keyring: the creation page, and nothing to
    // unseal.
    let mut b = web.browser();
    let r = b.get("/");
    assert_eq!(r.status, 200);
    assert!(r.body.contains("data-create-form") && !r.body.contains("data-unlock-form"));
    let r = b.unlock(PASSPHRASE);
    assert_eq!(r.status, 401, "{}", r.body);
    assert!(b.cookie.is_none());
    let r = b.get("/projects");
    assert_eq!(r.status, 401);
    assert!(r.body.contains("data-create-form"));
    assert_eq!(b.post("/api/reveal", json!({})).status, 401);

    web.stop();
    web.init(PASSPHRASE);
    web.start();
    let mut b = web.browser();
    assert!(b.get("/").body.contains("type=\"password\""));

    // A wrong passphrase starts nothing, and does not say how it was wrong.
    let r = b.unlock("correct horse battery stapl");
    assert_eq!(r.status, 403);
    assert!(r.header("set-cookie").is_none() && b.cookie.is_none());
    let message = r.json()["message"].as_str().unwrap().to_owned();
    assert!(message.contains("not accepted"), "{message}");
    for hint in ["short", "long", "close", "character", "prefix"] {
        assert!(!message.contains(hint), "{message}");
    }
    assert_eq!(b.get("/projects").status, 401);
    assert_eq!(b.get("/api/ping").status, 401);

    wait_out(1);
    let r = b.unlock(PASSPHRASE);
    assert_eq!(r.status, 200, "{}", r.body);
    let cookie = r.header("set-cookie").unwrap();
    assert!(cookie.starts_with("__Host-gvweb="), "{cookie}");
    for attr in ["; Secure", "; HttpOnly", "; SameSite=Strict", "; Path=/"] {
        assert!(cookie.contains(attr), "{cookie} lacks {attr}");
    }
    assert!(!cookie.contains("Domain"), "host-scoped: {cookie}");
    assert_eq!(
        b.get("/").status,
        303,
        "a live session skips the unlock page"
    );
    b.add_kit(&recovery);

    // Every page of the session shows whose it is, and when it seals.
    for path in ["/projects", "/e/acme/dev/secrets", "/keys", "/activity"] {
        let page = b.get(path).body;
        assert!(page.contains(OWNER) && page.contains(DEVICE), "{path}");
        assert!(
            page.contains("unsealed") && page.contains("data-seal-countdown"),
            "{path}"
        );
        assert!(page.contains("data-lock"), "{path}");
    }

    // A second browser unseals as the same login: the first session ends,
    // and what it was waiting for is cancelled.
    let pending = b.ask("/api/rotate", json!({ "env": "acme/dev" }));
    let mut second = web.browser();
    second.device = "100.64.0.8".to_owned();
    assert_eq!(second.unlock(PASSPHRASE).status, 200);
    let r = b.get("/projects");
    assert_eq!(r.status, 401);
    assert!(r.body.contains("type=\"password\"") && !r.body.contains("acme"));
    assert_eq!(b.post("/api/reveal", json!({})).status, 401);
    assert_eq!(second.get("/projects").status, 200);
    // The cancelled step-up cannot be answered from either session.
    assert_eq!(second.confirm(pending, PASSPHRASE).status, 410);
    let log = web.records();
    assert!(log.iter().any(|r| r["action"] == "seal"
        && r["result"] == "another browser unsealed"
        && r["device"] == DEVICE));
    assert!(
        log.iter()
            .any(|r| r["action"] == "step-up" && r["result"] == "cancelled: sealed")
    );
    assert!(
        log.iter()
            .any(|r| r["action"] == "unseal" && r["result"] == "refused")
    );
    assert!(
        log.iter()
            .any(|r| r["action"] == "unseal" && r["result"] == "ok")
    );
}

#[test]
fn an_allowed_login_creates_its_own_keyring() {
    let server = Server::start();
    let web = Web::bare(&server.url, quick());
    let mut b = web.browser_as(SECOND, SECOND_DEVICE);
    assert!(b.get("/").body.contains("data-create-form"));

    // Two passphrases that differ, and one too short: nothing is written.
    let r = b.create(SECOND_PASSPHRASE, "another quite long passphrasf");
    assert_eq!(r.status, 400, "{}", r.body);
    assert!(r.json()["message"].as_str().unwrap().contains("differ"));
    let r = b.create("short", "short");
    assert_eq!(r.status, 400, "{}", r.body);
    assert!(r.json()["message"].as_str().unwrap().contains("at least"));
    assert!(b.cookie.is_none());
    assert!(
        !web.ring(SECOND).exists(),
        "a refused creation leaves nothing"
    );

    // The same passphrase twice: an empty keyring, and a session at once.
    let r = b.create(SECOND_PASSPHRASE, SECOND_PASSPHRASE);
    assert_eq!(r.status, 200, "{}", r.body);
    let cookie = r.header("set-cookie").unwrap();
    assert!(cookie.starts_with("__Host-gvweb=") && cookie.contains("; HttpOnly"));
    assert!(web.ring(SECOND).join("keys.age").exists());
    assert_eq!(
        std::fs::metadata(web.ring(SECOND))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    let keys = b.get("/keys");
    assert_eq!(keys.status, 200);
    assert!(keys.body.contains("no keys yet") && keys.body.contains(SECOND));

    // The creation is recorded for that login, with no passphrase in it.
    let log = web.activity_of(SECOND);
    assert!(
        web.records_of(SECOND)
            .iter()
            .any(|r| r["action"] == "keyring-create"
                && r["result"] == "ok"
                && r["login"] == SECOND)
    );
    assert!(!log.contains(SECOND_PASSPHRASE) && !log.contains("passphrasf"));

    // A keyring that exists is not replaced, by its own login or anyone:
    // the passphrase that made it still opens it, and the new one does not.
    let before = std::fs::read(web.ring(SECOND).join("keys.age")).unwrap();
    let r = b.create(
        "a third quite long passphrase",
        "a third quite long passphrase",
    );
    assert_eq!(r.status, 409, "{}", r.body);
    assert_eq!(
        std::fs::read(web.ring(SECOND).join("keys.age")).unwrap(),
        before
    );
    assert_eq!(b.post("/api/lock", json!({})).status, 200);
    assert_eq!(b.unlock("a third quite long passphrase").status, 403);
    wait_out(1);
    assert_eq!(b.unlock(SECOND_PASSPHRASE).status, 200);

    // A login that is not on the allow-list gets the empty refusal here
    // too, and no directory.
    let mut guest = web.browser_as("guest@example.com", "100.64.0.99");
    let r = guest.create(SECOND_PASSPHRASE, SECOND_PASSPHRASE);
    assert_eq!(r.status, 403);
    assert!(r.body.is_empty() && r.header("set-cookie").is_none());
    assert!(!web.ring("guest@example.com").exists());

    // The other allowed login still has none: it is offered its own.
    let mut owner = web.browser();
    assert!(owner.get("/").body.contains("data-create-form"));
}

#[test]
fn two_logins_hold_separate_sessions() {
    let server = Server::start();
    let (_gv, recovery) = project(&server.url);
    let web = Web::new(&server.url, quick());

    let mut owner = web.unsealed();
    owner.add_kit(&recovery);
    let pending = owner.ask("/api/rotate", json!({ "env": "acme/dev" }));

    // A second login unseals: the first session goes on, with what it was
    // waiting for intact.
    let mut second = web.second();
    assert_eq!(owner.get("/projects").status, 200);
    let r = owner.confirm(pending, PASSPHRASE);
    assert_eq!(r.status, 200, "{}", r.body);

    // Each sees only what its own keys reach.
    let mine = owner.get("/projects").body;
    assert!(mine.contains("acme/dev") && mine.contains(OWNER) && !mine.contains(SECOND));
    let theirs = second.get("/projects").body;
    assert!(!theirs.contains("acme") && theirs.contains(SECOND) && !theirs.contains(OWNER));
    let r = second.get("/e/acme/dev/secrets");
    assert_eq!(r.status, 400, "the second login holds no key for it");
    assert!(!r.body.contains("DATABASE_URL"));
    assert!(second.get("/keys").body.contains("no keys yet"));

    // Locking one leaves the other open.
    assert_eq!(second.post("/api/lock", json!({})).status, 200);
    assert_eq!(second.get("/projects").status, 401);
    assert_eq!(owner.get("/projects").status, 200);
    let seals = |login: &str| {
        web.records_of(login)
            .iter()
            .filter(|r| r["action"] == "seal")
            .count()
    };
    assert_eq!((seals(OWNER), seals(SECOND)), (0, 1));
}

#[test]
fn a_login_reaches_only_its_own_keyring() {
    let server = Server::start();
    let (gv, recovery) = project(&server.url);
    gv.set("acme/dev", "DATABASE_URL", "postgres://dev.internal/app");
    let web = Web::new(&server.url, quick());
    let mut owner = web.unsealed();
    owner.add_kit(&recovery);
    let r = owner.post(
        "/api/reveal",
        json!({ "env": "acme/dev", "name": "DATABASE_URL" }),
    );
    assert_eq!(r.status, 200, "{}", r.body);
    let mut second = web.second();
    assert_eq!(second.post("/api/lock", json!({})).status, 200);

    // The owner's cookie under the second login's identity is that login's
    // own sealed page, and nothing of the owner's.
    let mut stolen = web.browser_as(SECOND, SECOND_DEVICE);
    stolen.cookie = owner.cookie.clone();
    let r = stolen.get("/projects");
    assert_eq!(r.status, 401);
    assert!(r.body.contains("data-unlock-form") && !r.body.contains("acme"));
    assert_eq!(
        stolen
            .post(
                "/api/reveal",
                json!({ "env": "acme/dev", "name": "DATABASE_URL" })
            )
            .status,
        401
    );
    assert_eq!(stolen.get("/api/ping").status, 401);

    // The owner's passphrase, entered as the second login, is a wrong
    // passphrase for the second login's keyring: the owner's is not opened,
    // and the owner's throttle is not touched.
    let r = stolen.unlock(PASSPHRASE);
    assert_eq!(r.status, 403, "{}", r.body);
    assert!(r.header("set-cookie").is_none(), "no session was started");
    assert!(
        web.records_of(SECOND)
            .iter()
            .any(|r| r["action"] == "unseal" && r["result"] == "refused")
    );
    assert!(
        web.records_of(OWNER)
            .iter()
            .all(|r| !(r["action"] == "unseal" && r["result"] == "refused"))
    );

    // The second login, unsealed, sees no record of what the owner did,
    // and the owner none of the second's.
    wait_out(1);
    let mut second = web.browser_as(SECOND, SECOND_DEVICE);
    assert_eq!(second.unlock(SECOND_PASSPHRASE).status, 200);
    for path in [
        "/activity",
        "/activity/reveals",
        "/activity/changes",
        "/activity/step-ups",
    ] {
        let page = second.get(path).body;
        assert!(
            !page.contains("DATABASE_URL") && !page.contains("acme"),
            "{path}"
        );
        assert!(!page.contains(OWNER) && !page.contains(DEVICE), "{path}");
    }
    let page = owner.get("/activity").body;
    assert!(page.contains("DATABASE_URL") && !page.contains(SECOND));
    assert!(!web.activity_of(SECOND).contains("acme"));
    assert!(!web.activity_of(OWNER).contains(SECOND));
}

#[test]
fn one_logins_wrong_passphrases_do_not_delay_another() {
    let server = Server::start();
    let mut timings = quick();
    timings.throttle_unit = Duration::from_secs(5);
    let web = Web::new(&server.url, timings);
    let mut second = web.second();
    assert_eq!(second.post("/api/lock", json!({})).status, 200);

    // The owner is made to wait.
    let mut owner = web.browser();
    assert_eq!(owner.unlock("wrong number one").status, 403);
    let r = owner.unlock(PASSPHRASE);
    assert_eq!(r.status, 429, "{}", r.body);
    assert!(
        owner
            .get("/")
            .body
            .contains("the next attempt is evaluated in")
    );

    // The second login is not: its page shows no wait, and its right
    // passphrase unseals at once.
    assert!(
        !second
            .get("/")
            .body
            .contains("the next attempt is evaluated in")
    );
    assert_eq!(second.unlock(SECOND_PASSPHRASE).status, 200);
    // And the owner is still waiting.
    assert_eq!(owner.unlock(PASSPHRASE).status, 429);

    // Each count is its own file, in its own directory.
    let count = |login: &str| {
        std::fs::read_to_string(web.ring(login).join("throttle"))
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .to_owned()
    };
    assert_eq!((count(OWNER).as_str(), count(SECOND).as_str()), ("1", "0"));
}

#[test]
fn the_store_seals_on_lock_when_idle_and_on_restart() {
    let server = Server::start();
    let (_gv, recovery) = project(&server.url);
    let mut timings = quick();
    timings.idle = Duration::from_secs(3);
    let mut web = Web::new(&server.url, timings);

    // Lock: sealed at once, and the cookie is withdrawn.
    let mut b = web.unsealed();
    b.add_kit(&recovery);
    assert_eq!(b.get("/projects").status, 200);
    let r = b.post("/api/lock", json!({}));
    assert_eq!(r.status, 200);
    assert!(r.header("set-cookie").unwrap().contains("Max-Age=0"));
    let r = b.get("/projects");
    assert_eq!(r.status, 401);
    assert!(!r.body.contains("acme"));

    // Idle: liveness pings keep answering, and do not put the seal off.
    // A second login that keeps working through it is not sealed with it:
    // each session has its own clock.
    let mut second = web.second();
    let mut b = web.unsealed();
    let deadline = Instant::now() + Duration::from_secs(6);
    let mut answered = 0;
    while Instant::now() < deadline {
        match b.get("/api/ping").status {
            200 => answered += 1,
            401 => break,
            other => panic!("ping answered {other}"),
        }
        assert_eq!(second.get("/keys").status, 200);
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(
        second.get("/keys").status,
        200,
        "one login's idle seal left the other's session open"
    );
    assert!(answered >= 3, "the session lived while it was young");
    assert_eq!(
        b.get("/api/ping").status,
        401,
        "pings did not keep it alive"
    );
    assert_eq!(b.get("/projects").status, 401);

    // A request that is not a ping does count.
    let mut b = web.unsealed();
    for _ in 0..8 {
        std::thread::sleep(Duration::from_millis(600));
        assert_eq!(b.get("/keys").status, 200);
    }

    // Restart: it comes up sealed, whatever it was, and the old cookie is
    // worth nothing.
    web.stop();
    web.start();
    b.base = web.base.clone();
    assert_eq!(b.get("/projects").status, 401);
    let r = b.get("/");
    assert!(r.body.contains("type=\"password\""));
    let mut b = web.unsealed();
    assert!(
        b.get("/projects").body.contains("acme/dev"),
        "the key was kept, sealed"
    );

    let reasons: Vec<String> = web
        .records()
        .iter()
        .filter(|r| r["action"] == "seal")
        .map(|r| r["result"].as_str().unwrap().to_owned())
        .collect();
    for why in ["locked from the page", "idle", "the service stopped"] {
        assert!(reasons.iter().any(|r| r == why), "{reasons:?} lacks {why}");
    }
    // The second login was sealed once, by its own idleness after it
    // stopped working: not by the owner's lock, nor by the owner's idle
    // seal, which it worked straight through.
    let theirs: Vec<String> = web
        .records_of(SECOND)
        .iter()
        .filter(|r| r["action"] == "seal")
        .map(|r| r["result"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(theirs, ["idle"]);
}

#[test]
fn wrong_passphrases_are_throttled_across_unlock_step_up_and_restart() {
    let server = Server::start();
    let mut timings = quick();
    timings.throttle_unit = Duration::from_millis(400);
    let mut web = Web::new(&server.url, timings);
    let mut b = web.browser();

    assert_eq!(b.unlock("wrong number one").status, 403);
    // Inside the wait, even the right passphrase is not evaluated, and the
    // page and the answer both say how long is left.
    let r = b.unlock(PASSPHRASE);
    assert_eq!(r.status, 429, "{}", r.body);
    assert!(r.json()["wait_ms"].as_u64().unwrap() > 0);
    assert!(
        r.json()["message"]
            .as_str()
            .unwrap()
            .contains("evaluated in")
    );
    assert!(b.cookie.is_none());
    assert!(b.get("/").body.contains("the next attempt is evaluated in"));

    // The wait is still in force after a restart.
    web.stop();
    web.start();
    b.base = web.base.clone();
    assert_eq!(b.unlock(PASSPHRASE).status, 429);

    std::thread::sleep(Duration::from_millis(450));
    assert_eq!(b.unlock("wrong number two").status, 403);
    // Two in a row: the wait has doubled.
    std::thread::sleep(Duration::from_millis(450));
    assert_eq!(b.unlock(PASSPHRASE).status, 429);
    std::thread::sleep(Duration::from_millis(450));
    assert_eq!(b.unlock(PASSPHRASE).status, 200);

    // The right passphrase reset the count: the next failure waits one
    // unit again, not four.
    assert_eq!(b.post("/api/lock", json!({})).status, 200);
    let r = b.unlock("wrong number three");
    assert_eq!(r.status, 403);
    assert!(r.json()["wait_ms"].as_u64().unwrap() <= 400, "{}", r.body);
    assert!(!web.activity().contains("wrong number"));
}

// ------------------------------------------------------ reading and writing

#[test]
fn a_full_session_leaks_no_key_and_shows_values_only_when_asked() {
    let server = Server::start();
    let (gv, recovery) = project(&server.url);
    let dev_value = "postgres://dev-only-value";
    let shared = "same-in-both-7c1f";
    let prod_only = "prod-only-value-9a2e";
    gv.set("acme/dev", "DATABASE_URL", dev_value);
    gv.set("acme/dev", "SHARED_TOKEN", shared);
    gv.set("acme/prod", "SHARED_TOKEN", shared);
    gv.set("acme/prod", "PROD_ONLY", prod_only);
    let web = Web::new(&server.url, quick());
    let mut b = web.unsealed();
    b.add_kit(&recovery);

    let r = b.get("/projects");
    assert_eq!(r.status, 200);
    assert!(r.body.contains("acme/dev") && r.body.contains("acme/prod"));

    // The listing: names and metadata, every value masked, and the page
    // says what reveal and copy do.
    let r = b.get("/e/acme/dev/secrets");
    assert_eq!(r.status, 200);
    assert!(r.body.contains("DATABASE_URL") && r.body.contains("SHARED_TOKEN"));
    assert!(!r.body.contains(dev_value) && !r.body.contains(shared));
    assert!(
        r.body
            .contains("reveal and copy both send the value to this page")
    );
    assert!(r.body.contains("recorded in the activity log"));

    // Reveal and copy: one value, for one request.
    let r = b.post(
        "/api/reveal",
        json!({ "env": "acme/dev", "name": "DATABASE_URL" }),
    );
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["value"], dev_value);
    assert_eq!(r.json()["hide_after"], 10);
    assert_eq!(r.header("cache-control").as_deref(), Some("no-store"));
    let r = b.post(
        "/api/copy",
        json!({ "env": "acme/dev", "name": "SHARED_TOKEN" }),
    );
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["value"], shared);

    // Writing, history and restore; a written value is never echoed.
    let r = b.post(
        "/api/set",
        json!({ "env": "acme/dev", "name": "NEW_ONE", "value": "first-value-1" }),
    );
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.json(), json!({ "version": 1 }));
    let r = b.post(
        "/api/set",
        json!({ "env": "acme/dev", "name": "NEW_ONE", "value": "second-value-2", "expected": 1 }),
    );
    assert_eq!(r.json(), json!({ "version": 2 }));
    let page = b.get("/e/acme/dev/secrets?name=NEW_ONE").body;
    assert!(page.contains("restore as v3"));
    let r = b.post(
        "/api/restore",
        json!({ "env": "acme/dev", "name": "NEW_ONE", "version": 1, "expected": 2 }),
    );
    assert_eq!(r.json(), json!({ "version": 3 }));
    assert_eq!(gv.get("acme/dev", "NEW_ONE"), "first-value-1");
    let r = b.post(
        "/api/delete",
        json!({ "env": "acme/dev", "name": "NEW_ONE", "expected": 3 }),
    );
    assert_eq!(r.status, 200, "{}", r.body);

    // Compare: the page gets same or different, never a value.
    let r = b.get("/e/acme/dev/compare?with=acme%2Fprod");
    assert_eq!(r.status, 200);
    assert!(r.body.contains("same value in both") && r.body.contains("only in acme/prod"));

    for path in [
        "/e/acme/dev/tokens",
        "/e/acme/dev/audit",
        "/e/acme/dev/configs",
        "/keys",
        "/activity",
        "/activity/reveals",
    ] {
        assert_eq!(b.get(path).status, 200, "{path}");
    }
    let audit = b.get("/e/acme/dev/audit").body;
    assert!(audit.contains("chain verified"));

    // Only the two responses that were asked for a value carried one, and
    // nothing carried a key.
    for (path, body) in &b.seen {
        assert!(!body.contains("gvk1_"), "{path} carried a key");
        assert!(
            !body.contains(prod_only),
            "{path} carried a value nobody asked for"
        );
        assert!(
            !body.contains("first-value-1") && !body.contains("second-value-2"),
            "{path}"
        );
        if path != "/api/reveal" {
            assert!(!body.contains(dev_value), "{path} carried a revealed value");
        }
        if path != "/api/copy" {
            assert!(!body.contains(shared), "{path} carried a copied value");
        }
        assert!(!body.contains(PASSPHRASE), "{path} carried the passphrase");
    }

    // The activity log: one record per action, with who and what, and never
    // a value, the kit, or the passphrase.
    let log = web.activity();
    for never in [
        dev_value,
        shared,
        prod_only,
        "first-value-1",
        "second-value-2",
        PASSPHRASE,
        "gvk1_",
    ] {
        assert!(!log.contains(never), "the activity log holds {never}");
    }
    let records = web.records();
    let one = |action: &str, target: &str| {
        let hits: Vec<&Value> = records
            .iter()
            .filter(|r| r["action"] == action && r["target"] == target)
            .collect();
        assert_eq!(hits.len(), 1, "{action} {target}: {hits:?}");
        let r = hits[0];
        assert_eq!(r["login"], OWNER);
        assert_eq!(r["device"], DEVICE);
        assert_eq!(r["result"], "ok");
        assert!(r["ts"].as_i64().unwrap() > 1_600_000_000);
    };
    one("unseal", "");
    one("reveal", "acme/dev DATABASE_URL v1");
    one("copy", "acme/dev SHARED_TOKEN v1");
    one("write", "acme/dev NEW_ONE v1");
    one("write", "acme/dev NEW_ONE v2");
    one("restore", "acme/dev NEW_ONE v3");
    one("delete", "acme/dev NEW_ONE v4");
    one("compare", "acme/dev with acme/prod");
    one("key-add", "add the key for acme");

    // The page narrows it, newest first.
    let page = b.get("/activity/reveals").body;
    assert!(page.contains("acme/dev DATABASE_URL v1") && page.contains("acme/dev SHARED_TOKEN v1"));
    assert!(!page.contains("NEW_ONE v2"));
    let copy_at = page.find("SHARED_TOKEN v1").unwrap();
    let reveal_at = page.find("DATABASE_URL v1").unwrap();
    assert!(copy_at < reveal_at, "newest first");
    let page = b.get("/activity/changes").body;
    assert!(page.contains("NEW_ONE v2") && !page.contains("DATABASE_URL v1"));
    assert_eq!(b.get("/activity/values").status, 404);
}

#[test]
fn config_documents_are_edited_with_the_version_that_was_read() {
    let server = Server::start();
    let (_gv, recovery) = project(&server.url);
    let web = Web::new(&server.url, quick());
    let mut b = web.unsealed();
    b.add_kit(&recovery);

    assert!(
        b.get("/e/acme/dev/configs")
            .body
            .contains("no config documents yet")
    );

    // Create.
    let first = "[db]\nhost = \"db.internal\"\nport = 5432\n";
    let r = b.post(
        "/api/config/save",
        json!({ "env": "acme/dev", "name": "app", "format": "toml", "body": first }),
    );
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.json(), json!({ "version": 1 }));
    // The list names its format and version; the body is not in it.
    let list = b.get("/e/acme/dev/configs").body;
    assert!(list.contains("app") && list.contains("toml") && list.contains("v1"));
    assert!(!list.contains("db.internal"));

    // Open: body, format and version, for editing.
    let page = b.get("/e/acme/dev/configs?name=app").body;
    assert!(page.contains("db.internal") && page.contains("name=\"expected\" value=\"1\""));
    assert!(page.contains("value=\"toml\" selected") && page.contains("save as v2"));

    // Save an edit, as the form sends it (the version as text).
    let second = first.replace("5432", "6432");
    let r = b.post(
        "/api/config/save",
        json!({ "env": "acme/dev", "name": "app", "format": "toml", "body": second, "expected": "1" }),
    );
    assert_eq!(r.json(), json!({ "version": 2 }), "{}", r.body);
    assert!(b.get("/e/acme/dev/configs").body.contains("v2"));

    // A body that does not parse: refused, and it says why.
    let r = b.post(
        "/api/config/save",
        json!({ "env": "acme/dev", "name": "app", "format": "toml", "body": "[db\nhost = 1", "expected": 2 }),
    );
    assert_eq!(r.status, 400);
    assert!(
        r.json()["message"].as_str().unwrap().contains("line"),
        "{}",
        r.body
    );
    let r = b.post(
        "/api/config/save",
        json!({ "env": "acme/dev", "name": "j", "format": "json", "body": "{ not json" }),
    );
    assert_eq!(r.status, 400, "{}", r.body);

    // A body holding a credential: refused, naming the line and not the text.
    let key = format!("0x{}", "ab12".repeat(16));
    let r = b.post(
        "/api/config/save",
        json!({ "env": "acme/dev", "name": "app", "format": "toml", "body": format!("a = 1\nkey = \"{key}\"\n"), "expected": 2 }),
    );
    assert_eq!(r.status, 400);
    let message = r.json()["message"].as_str().unwrap().to_owned();
    assert!(message.contains("line 2"), "{message}");
    assert!(!message.contains(&key), "{message}");

    // Someone else saved first: refused, both versions named, nothing lost.
    let r = b.post(
        "/api/config/save",
        json!({ "env": "acme/dev", "name": "app", "format": "toml", "body": first, "expected": 1 }),
    );
    assert_eq!(r.status, 409, "{}", r.body);
    let message = r.json()["message"].as_str().unwrap().to_owned();
    assert!(message.contains('1') && message.contains('2'), "{message}");
    // Creating over an existing document is a stale edit too.
    let r = b.post(
        "/api/config/save",
        json!({ "env": "acme/dev", "name": "app", "format": "toml", "body": first }),
    );
    assert_eq!(r.status, 409, "{}", r.body);
    let page = b.get("/e/acme/dev/configs?name=app").body;
    assert!(
        page.contains("6432") && page.contains("value=\"2\""),
        "v2 is still the latest"
    );

    // Other formats are stored as given.
    let r = b.post(
        "/api/config/save",
        json!({ "env": "acme/dev", "name": "notes", "format": "text", "body": "</textarea><script>x</script>" }),
    );
    assert_eq!(r.status, 200, "{}", r.body);
    let page = b.get("/e/acme/dev/configs?name=notes").body;
    assert!(
        !page.contains("<script>x</script>"),
        "a body is text in the page"
    );
    assert!(page.contains("&lt;script&gt;"));

    // Opening and saving are recorded; the body never is.
    let log = web.activity();
    assert!(!log.contains("db.internal") && !log.contains("port = 6432"));
    let records = web.records();
    assert!(
        records
            .iter()
            .any(|r| r["action"] == "config-open" && r["target"] == "acme/dev app v1")
    );
    assert_eq!(
        records
            .iter()
            .filter(|r| r["action"] == "config-save")
            .count(),
        3
    );
}

#[test]
fn a_forged_or_rewound_server_answer_is_an_integrity_failure() {
    let adv = Adversary::start();
    let (gv, recovery) = project(adv.url());
    gv.set("acme/dev", "API_KEY", "super-secret-value");
    let web = Web::new(adv.url(), quick());
    let mut b = web.unsealed();
    b.add_kit(&recovery);

    // Honest so far: the chain verifies, and this host stores its head.
    let audit = Matcher::get("/v1/audit");
    let listing = Matcher::get("/v1/secrets");
    adv.record(audit.clone());
    adv.record(listing.clone());
    let page = b.get("/e/acme/dev/audit").body;
    assert!(page.contains("chain verified"), "{page}");
    assert_eq!(b.get("/e/acme/dev/secrets").status, 200);

    // The vault moves on, and this host sees it.
    gv.set("acme/dev", "API_KEY", "rotated-value");
    gv.set("acme/dev", "SECOND", "another");
    adv.clear_rules();
    let page = b.get("/e/acme/dev/audit").body;
    assert!(page.contains("chain verified"));
    let r = b.post(
        "/api/reveal",
        json!({ "env": "acme/dev", "name": "API_KEY" }),
    );
    assert_eq!(r.json()["value"], "rotated-value");

    // A rewound chain: the server serves the earlier, genuine rows again.
    adv.serve_recorded(audit.clone());
    let r = b.get("/e/acme/dev/audit");
    assert!(r.body.contains("audit verification failed"), "{}", r.body);
    assert!(!r.body.contains("chain verified"));
    assert!(r.body.contains("the stored head was not moved"));
    adv.clear_rules();

    // A forged row: a new, genuine row with its time changed.
    gv.set("acme/dev", "THIRD", "one-more");
    adv.rewrite(audit.clone(), |v| {
        if let Some(rows) = v.get_mut("rows").and_then(Value::as_array_mut)
            && let Some(row) = rows.last_mut()
            && let Some(ts) = row.get_mut("ts")
        {
            *ts = json!(ts.as_i64().unwrap_or(0) + 1);
        }
    });
    let r = b.get("/e/acme/dev/audit");
    assert!(r.body.contains("audit verification failed"), "{}", r.body);
    assert!(!r.body.contains("chain verified"));
    adv.clear_rules();
    assert!(
        b.get("/e/acme/dev/audit").body.contains("chain verified"),
        "honest again"
    );

    // A rolled-back listing: an older, genuine answer for a vault this host
    // has seen further along.
    adv.serve_recorded(listing);
    let r = b.get("/e/acme/dev/secrets");
    assert_eq!(r.status, 400, "{}", r.body);
    assert!(r.body.contains("could not do that"));
    assert!(!r.body.contains("super-secret-value") && !r.body.contains("rotated-value"));
    adv.clear_rules();

    // A value whose record was swapped for the old one is refused too.
    for (path, body) in &b.seen {
        assert!(!body.contains("gvk1_"), "{path}");
    }
}

// ------------------------------------------------------------------ step-up

#[test]
fn critical_operations_wait_for_the_passphrase() {
    let server = Server::start();
    let (gv, recovery) = project(&server.url);
    gv.set("acme/dev", "DATABASE_URL", "postgres://secret");
    gv.set("acme/dev", "OTHER", "not-for-this-token");
    let mut timings = quick();
    timings.stepup_lapse = Duration::from_secs(5);
    timings.handover_lapse = Duration::from_secs(3);
    timings.throttle_unit = Duration::from_secs(2);
    let web = Web::new(&server.url, timings);
    let mut b = web.unsealed();
    b.add_kit(&recovery);
    let tokens = |b: &mut Browser| {
        b.get("/e/acme/dev/tokens")
            .body
            .matches("/api/revoke")
            .count()
    };
    assert_eq!(tokens(&mut b), 0);

    // The step-up restates the operation, as gv-web holds it.
    let r = b.post(
        "/api/mint",
        json!({ "env": "acme/dev", "scope": "read", "ttl": "1d", "only": "DATABASE_URL" }),
    );
    assert_eq!(r.status, 202, "{}", r.body);
    let asked = r.json();
    let id = asked["stepup"].as_u64().unwrap();
    assert_eq!(asked["title"], "mint a read token for acme/dev");
    assert_eq!(asked["asks_for"], "passphrase");
    let lines = asked["lines"].to_string();
    for shown in ["acme/dev", "read", "DATABASE_URL", "in 1 d"] {
        assert!(lines.contains(shown), "{lines} lacks {shown}");
    }
    // Nothing happened yet.
    assert_eq!(tokens(&mut b), 0);

    // One at a time: a second critical request is refused, the first stays.
    let r = b.post("/api/rotate", json!({ "env": "acme/dev" }));
    assert_eq!(r.status, 409, "{}", r.body);

    // A wrong passphrase: nothing is minted, it counts, and it is recorded.
    let r = b.confirm(id, "not the passphrase at all");
    assert_eq!(r.status, 403, "{}", r.body);
    // Inside the wait, the right one is not evaluated either.
    assert_eq!(b.confirm(id, PASSPHRASE).status, 429);
    assert_eq!(tokens(&mut b), 0);
    std::thread::sleep(Duration::from_millis(2200));

    // The confirmation carries other parameters; they are never read.
    let r = b.post(
        "/api/stepup/confirm",
        json!({ "id": id, "passphrase": PASSPHRASE, "env": "acme/prod", "scope": "admin", "ttl": "3650d", "only": "" }),
    );
    assert_eq!(r.status, 200, "{}", r.body);
    let done = r.json();
    assert_eq!(done["state"], "done");
    assert!(
        done["message"]
            .as_str()
            .unwrap()
            .contains("minted read token")
    );
    assert!(
        !r.body.contains("gvt1_"),
        "the confirmation does not carry the token"
    );
    let handover = done["token"].as_u64().unwrap();
    assert_eq!(tokens(&mut b), 1, "one token, in acme/dev");
    assert_eq!(
        b.get("/e/acme/prod/tokens")
            .body
            .matches("/api/revoke")
            .count(),
        0
    );
    let page = b.get("/e/acme/dev/tokens").body;
    assert!(page.contains("DATABASE_URL") && page.contains("read"));

    // The same step-up answers nothing twice.
    assert_eq!(b.confirm(id, PASSPHRASE).status, 410);

    // Collected once, in the browser.
    let r = b.post("/api/token/take", json!({ "id": handover }));
    assert_eq!(r.status, 200, "{}", r.body);
    let token = r.json()["token"].as_str().unwrap().to_owned();
    assert!(token.starts_with("gvt1_"));
    assert!(r.json()["file"].as_str().unwrap().ends_with(".token"));
    let r = b.post("/api/token/take", json!({ "id": handover }));
    assert_eq!(r.status, 410, "{}", r.body);
    assert!(
        r.json()["message"]
            .as_str()
            .unwrap()
            .contains("stays registered until it expires or is revoked")
    );
    assert!(!r.body.contains(&token));

    // It is the token that was shown: read, limited to one name.
    let file = web.data.parent().unwrap().join("app.token");
    std::fs::write(&file, format!("{token}\n")).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let vault = galata_vault::Vault::from_token_file(&file, &server.url).unwrap();
    assert_eq!(
        vault.secret("DATABASE_URL").unwrap().expose(),
        b"postgres://secret"
    );
    assert!(vault.secret("OTHER").is_err(), "limited to DATABASE_URL");
    assert!(
        vault.set_secret("DATABASE_URL", b"x").is_err(),
        "a read token"
    );
    drop(vault);

    // There is no way to have gv-web write a token to a path or a clipboard.
    for path in [
        "/api/handover/save",
        "/api/handover/copy",
        "/api/token/save",
    ] {
        let r = b.post(
            path,
            json!({ "id": handover, "confirm": handover, "path": "/tmp/gv-web-token" }),
        );
        assert_eq!(r.status, 404, "{path}: {}", r.body);
    }
    assert!(!Path::new("/tmp/gv-web-token").exists());

    // A critical operation cannot be performed without its step-up: there
    // is no route that does one directly, and no step-up to confirm.
    assert_eq!(b.confirm(id + 100, PASSPHRASE).status, 410);
    for path in ["/api/mint/now", "/api/perform", "/api/stepup/perform"] {
        assert_eq!(
            b.post(path, json!({ "env": "acme/dev", "scope": "admin" }))
                .status,
            404
        );
    }
    assert_eq!(tokens(&mut b), 1);

    // An unanswered step-up lapses, and nothing was changed.
    let lapsing = b.ask("/api/rotate", json!({ "env": "acme/dev" }));
    std::thread::sleep(Duration::from_millis(5300));
    assert_eq!(b.confirm(lapsing, PASSPHRASE).status, 410);
    assert_eq!(gv.generation("acme/dev"), 1);

    // A cancelled one does nothing either.
    let cancelled = b.ask("/api/env/delete", json!({ "path": "acme/prod" }));
    assert_eq!(
        b.post("/api/stepup/cancel", json!({ "id": cancelled }))
            .status,
        200
    );
    assert_eq!(b.confirm(cancelled, PASSPHRASE).status, 410);
    assert!(b.get("/projects").body.contains("acme/prod"));

    // A token nobody collects is dropped after its time.
    let done = b.critical(
        "/api/mint",
        json!({ "env": "acme/dev", "scope": "meta", "ttl": "1d" }),
    );
    let uncollected = done["token"].as_u64().unwrap();
    std::thread::sleep(Duration::from_millis(3300));
    assert_eq!(
        b.post("/api/token/take", json!({ "id": uncollected }))
            .status,
        410
    );
    // And one the page closes without asking for never left gv-web.
    let done = b.critical(
        "/api/mint",
        json!({ "env": "acme/dev", "scope": "meta", "ttl": "1d" }),
    );
    let closed = done["token"].as_u64().unwrap();
    assert_eq!(
        b.post("/api/token/done", json!({ "id": closed })).status,
        200
    );
    assert_eq!(
        b.post("/api/token/take", json!({ "id": closed })).status,
        410
    );

    // Revoking a meta token does not rotate, and the step-up says so.
    let page = b.get("/e/acme/dev/tokens").body;
    let ids: Vec<(String, String)> = page
        .split("data-body=\"{&quot;env&quot;:&quot;acme/dev&quot;,&quot;id&quot;:&quot;")
        .skip(1)
        .map(|s| s[..32].to_owned())
        .map(|id| {
            let at = page.find(&format!("title=\"{id}\"")).unwrap();
            let scope = if page[at..at + 400].contains(">meta<") {
                "meta"
            } else {
                "read"
            };
            (id, scope.to_owned())
        })
        .collect();
    assert_eq!(ids.len(), 3, "{ids:?}");
    let meta = &ids.iter().find(|(_, s)| s == "meta").unwrap().0;
    let read = &ids.iter().find(|(_, s)| s == "read").unwrap().0;

    let r = b.post("/api/revoke", json!({ "env": "acme/dev", "id": meta }));
    assert_eq!(r.status, 202);
    assert!(r.json()["lines"].to_string().contains("no rotation"));
    let id = r.json()["stepup"].as_u64().unwrap();
    let r = b.confirm(id, PASSPHRASE);
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(!r.json()["message"].as_str().unwrap().contains("rotated"));
    assert_eq!(gv.generation("acme/dev"), 1);

    // Revoking a token that holds a key rotates in the same step, and the
    // step-up said it would.
    let r = b.post("/api/revoke", json!({ "env": "acme/dev", "id": read }));
    assert_eq!(r.status, 202);
    assert!(r.json()["lines"].to_string().contains("and rotate"));
    let id = r.json()["stepup"].as_u64().unwrap();
    let r = b.confirm(id, PASSPHRASE);
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(
        r.json()["message"]
            .as_str()
            .unwrap()
            .contains("rotated acme/dev to generation 2")
    );
    assert_eq!(gv.generation("acme/dev"), 2);
    assert!(
        galata_vault::Vault::from_token_file(&file, &server.url)
            .and_then(|v| v.secret("DATABASE_URL").map(|_| ()))
            .is_err()
    );

    // Rotate and environment delete, through the step-up.
    let done = b.critical("/api/rotate", json!({ "env": "acme/dev" }));
    assert!(done["message"].as_str().unwrap().contains("generation 3"));
    let done = b.critical("/api/env/delete", json!({ "path": "acme/prod" }));
    assert!(
        done["message"]
            .as_str()
            .unwrap()
            .contains("deleted acme/prod")
    );
    assert!(!b.get("/projects").body.contains("acme/prod"));

    // What was recorded: every attempt, by result; never the passphrase or
    // a token.
    let log = web.activity();
    assert!(!log.contains(PASSPHRASE) && !log.contains("not the passphrase at all"));
    assert!(!log.contains("gvt1_") && !log.contains(&token));
    let records = web.records();
    let stepups = |result: &str| {
        records
            .iter()
            .filter(|r| r["action"] == "step-up" && r["result"] == result)
            .count()
    };
    assert_eq!(stepups("refused"), 1);
    assert_eq!(stepups("refused: a wait is in force"), 1);
    assert_eq!(stepups("lapsed"), 1);
    assert_eq!(stepups("cancelled"), 1);
    assert!(stepups("passed") >= 7);
    let failed = records
        .iter()
        .find(|r| r["action"] == "step-up" && r["result"] == "refused")
        .unwrap();
    assert_eq!(failed["target"], "mint a read token for acme/dev");
    for action in ["mint", "revoke", "rotate", "env-delete"] {
        assert!(
            records
                .iter()
                .any(|r| r["action"] == action && r["result"] == "ok"),
            "no record of {action}"
        );
    }
    assert!(
        records
            .iter()
            .any(|r| r["action"] == "token" && r["result"] == "collected")
    );
    assert!(records.iter().any(|r| {
        r["action"] == "token"
            && r["result"]
                .as_str()
                .unwrap()
                .starts_with("not collected: lapsed")
    }));
    assert!(records.iter().any(|r| {
        r["action"] == "token"
            && r["result"]
                .as_str()
                .unwrap()
                .starts_with("not collected: discarded")
    }));
    let page = b.get("/activity/step-ups").body;
    assert!(page.contains("mint a read token for acme/dev") && page.contains("refused"));
    for (path, body) in &b.seen {
        if path != "/api/token/take" {
            assert!(!body.contains("gvt1_"), "{path} carried a token");
        }
        assert!(!body.contains("gvk1_"), "{path} carried a key");
    }
}

#[test]
fn keys_are_added_from_a_kit_removed_and_never_shown() {
    let server = Server::start();
    let (gv, recovery) = project(&server.url);
    gv.ok(&["env", "add", "acme/dev/eu"], b"");
    gv.set("acme/dev", "API_KEY", "still-here-after-removal");
    let delegation = gv.kit("acme/dev");
    let web = Web::new(&server.url, quick());
    let mut b = web.unsealed();

    let page = b.get("/keys").body;
    assert!(page.contains("no keys yet") && !page.contains("this host holds a project key"));
    assert!(b.get("/projects").body.contains("no keys here yet"));

    // Something that is not a kit: refused, nothing stored, nothing echoed.
    let not_a_kit = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA-not-a-kit\n";
    let r = b.post("/api/key/add", json!({ "kit": not_a_kit }));
    assert_eq!(r.status, 400, "{}", r.body);
    assert!(
        r.json()["message"]
            .as_str()
            .unwrap()
            .contains("not a recovery or delegation kit")
    );
    assert!(!r.body.contains("b3BlbnNzaC1rZXktdjEAAAAA") && !r.body.contains("OPENSSH"));
    assert!(!web.activity().contains("b3BlbnNzaC1rZXktdjEAAAAA"));

    // A kit for another server is refused by name.
    let elsewhere = delegation.replace(&server.url, "https://other.example");
    if elsewhere != delegation {
        let r = b.post("/api/key/add", json!({ "kit": elsewhere }));
        assert_eq!(r.status, 400, "{}", r.body);
    }

    // A valid kit and a failed step-up: no key is added.
    let id = b.ask("/api/key/add", json!({ "kit": delegation }));
    assert_eq!(b.confirm(id, "the wrong passphrase").status, 403);
    assert!(b.get("/keys").body.contains("no keys yet"));
    assert_eq!(
        b.post("/api/stepup/cancel", json!({ "id": id })).status,
        200
    );
    wait_out(1);

    // A delegation kit: its subtree appears, and only its subtree.
    let r = b.post("/api/key/add", json!({ "kit": delegation }));
    assert_eq!(r.status, 202);
    let lines = r.json()["lines"].to_string();
    assert!(
        lines.contains("acme/dev") && lines.contains("delegation kit"),
        "{lines}"
    );
    let id = r.json()["stepup"].as_u64().unwrap();
    assert_eq!(b.confirm(id, PASSPHRASE).status, 200);
    let projects = b.get("/projects").body;
    assert!(projects.contains("acme/dev") && projects.contains("acme/dev/eu"));
    assert!(!projects.contains("acme/prod"));
    let page = b.get("/keys").body;
    assert!(page.contains("delegation kit") && page.contains("acme/dev/eu"));
    assert!(!page.contains("this host holds a project key"));
    let r = b.post(
        "/api/reveal",
        json!({ "env": "acme/dev", "name": "API_KEY" }),
    );
    assert_eq!(r.json()["value"], "still-here-after-removal");
    assert_eq!(
        b.get("/e/acme/prod/secrets").status,
        400,
        "outside the kit's subtree"
    );

    // The recovery kit: the page says what holding it means.
    let r = b.post("/api/key/add", json!({ "kit": recovery }));
    assert!(r.json()["lines"].to_string().contains("the whole project"));
    let id = r.json()["stepup"].as_u64().unwrap();
    assert_eq!(b.confirm(id, PASSPHRASE).status, 200);
    let page = b.get("/keys").body;
    assert!(page.contains("this host holds a project key"));
    assert!(page.contains("delegation kit for that subtree"));
    assert!(b.get("/projects").body.contains("acme/prod"));

    // On disk the keys are sealed: no key, no kit, no path in the clear.
    let sealed = std::fs::read(web.ring(OWNER).join("keys.age")).unwrap();
    let text = String::from_utf8_lossy(&sealed);
    assert!(text.starts_with("age-encryption.org/v1"));
    assert!(!text.contains("gvk1_") && !text.contains("node:acme"));
    let files = files_under(&web.data);
    assert!(files.iter().any(|p| p.ends_with("keys.age")));
    for path in files {
        let bytes = std::fs::read(&path).unwrap();
        assert!(
            !String::from_utf8_lossy(&bytes).contains("gvk1_"),
            "{} holds a key in the clear",
            path.display()
        );
    }

    // Remove the project key: what only it reached leaves the UI, and the
    // server's vaults are untouched.
    let r = b.post("/api/key/remove", json!({ "path": "acme/prod" }));
    assert_eq!(r.status, 400, "no key is held for that path: {}", r.body);
    let done = b.critical("/api/key/remove", json!({ "path": "acme" }));
    assert!(done["message"].as_str().unwrap().contains("unchanged"));
    let projects = b.get("/projects").body;
    assert!(projects.contains("acme/dev") && !projects.contains("acme/prod"));
    assert!(
        !b.get("/keys")
            .body
            .contains("this host holds a project key")
    );
    b.critical("/api/key/remove", json!({ "path": "acme/dev" }));
    assert!(b.get("/keys").body.contains("no keys yet"));
    assert!(b.get("/projects").body.contains("no keys here yet"));
    assert_eq!(gv.get("acme/dev", "API_KEY"), "still-here-after-removal");
    assert!(gv.ok(&["env", "ls"], b"").contains("acme/prod"));

    // The removal reached the disk: a new session holds nothing.
    b.post("/api/lock", json!({}));
    let mut b = web.unsealed();
    assert!(b.get("/keys").body.contains("no keys yet"));
    b.add_kit(&delegation);

    // Change the passphrase: the current one is checked like any attempt.
    let new = "an entirely new passphrase";
    let r = b.post(
        "/api/passphrase",
        json!({ "current": "wrong current one", "new": new, "again": new }),
    );
    assert_eq!(r.status, 403, "{}", r.body);
    wait_out(1);
    let r = b.post(
        "/api/passphrase",
        json!({ "current": PASSPHRASE, "new": new, "again": "different" }),
    );
    assert_eq!(r.status, 400);
    let r = b.post(
        "/api/passphrase",
        json!({ "current": PASSPHRASE, "new": "short", "again": "short" }),
    );
    assert_eq!(r.status, 400);
    let r = b.post(
        "/api/passphrase",
        json!({ "current": PASSPHRASE, "new": new, "again": new }),
    );
    assert_eq!(r.status, 200, "{}", r.body);
    b.post("/api/lock", json!({}));
    let mut b = web.browser();
    assert_eq!(
        b.unlock(PASSPHRASE).status,
        403,
        "the old passphrase is retired"
    );
    wait_out(1);
    assert_eq!(b.unlock(new).status, 200);
    assert!(
        b.get("/projects").body.contains("acme/dev"),
        "the keys came through the change"
    );

    let log = web.activity();
    for never in [PASSPHRASE, new, "gvk1_", "wrong current one"] {
        assert!(!log.contains(never), "the activity log holds {never}");
    }
    for (path, body) in &b.seen {
        assert!(!body.contains("gvk1_"), "{path} carried a key");
    }
}

// --------------------------------------------------------- project creation

/// Pass the step-up that generates `name`'s key and kit; the creation's id.
fn begin_project(b: &mut Browser, name: &str) -> u64 {
    let done = b.critical("/api/project/create", json!({ "name": name }));
    done["kit"].as_u64().unwrap()
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// Mode 0600, as `gv` requires of a file that holds keys.
fn private(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// Every vault id the server holds, by asking its database.
fn vaults_on(server: &Server) -> usize {
    let db = rusqlite::Connection::open(server._dir.path().join("vault.db")).unwrap();
    db.query_row("SELECT COUNT(*) FROM vaults", [], |r| r.get::<_, i64>(0))
        .unwrap() as usize
}

#[test]
fn a_project_is_created_only_after_its_kit_is_taken() {
    let server = Server::start();
    let web = Web::new(&server.url, quick());
    let mut b = web.unsealed();
    assert_eq!(vaults_on(&server), 0);

    // A name that is not one is refused before any step-up.
    for bad in ["", "Has Space", "a/b", "UPPER"] {
        let r = b.post("/api/project/create", json!({ "name": bad }));
        assert_eq!(r.status, 400, "{bad:?}: {}", r.body);
    }
    assert!(
        web.records().iter().all(|r| r["action"] != "step-up"),
        "a refused name opened no step-up"
    );

    // Asked, and not confirmed: no key, no kit, nothing to hand over.
    let id = b.ask("/api/project/create", json!({ "name": "nova" }));
    let r = b.post("/api/project/kit", json!({ "id": id }));
    assert_eq!(r.status, 410, "{}", r.body);
    assert!(!b.get("/projects").body.contains("data-pending-project"));
    let r = b.confirm(id, "correct horse battery stapl");
    assert_eq!(r.status, 403);
    assert!(!b.get("/projects").body.contains("data-pending-project"));
    assert_eq!(
        b.post("/api/stepup/cancel", json!({ "id": id })).status,
        200
    );
    wait_out(1);

    // The step-up restates the project and the server, and passing it
    // generates the key: the page says the project does not exist yet.
    let r = b.post("/api/project/create", json!({ "name": "nova" }));
    assert_eq!(r.status, 202, "{}", r.body);
    let lines = r.json()["lines"].to_string();
    assert!(
        lines.contains("nova") && lines.contains(&server.url),
        "{lines}"
    );
    assert!(lines.contains("nothing is created"), "{lines}");
    let step = r.json()["stepup"].as_u64().unwrap();
    let done = b.confirm(step, PASSPHRASE);
    assert_eq!(done.status, 200, "{}", done.body);
    let creation = done.json()["kit"].as_u64().unwrap();
    assert!(
        !done.body.contains("gvk1_"),
        "the step-up's answer holds no key"
    );
    let page = b.get("/projects").body;
    assert!(page.contains("data-pending-project") && page.contains("does not exist yet"));
    assert!(page.contains(&format!("data-kit-download=\"{creation}\"")));
    assert!(
        !page.contains("gvk1_"),
        "the kit is never rendered into a page"
    );
    assert_eq!(vaults_on(&server), 0, "the server was asked for nothing");
    assert!(!b.get("/keys").body.contains("nova"));

    // A second creation while one waits is refused.
    let r = b.post("/api/project/create", json!({ "name": "other" }));
    assert_eq!(r.status, 400, "{}", r.body);
    assert!(r.json()["message"].as_str().unwrap().contains("nova"));

    // Confirming before the kit was downloaded is refused: no step-up
    // opens, and nothing is created.
    let r = b.post("/api/project/stored", json!({ "id": creation }));
    assert_eq!(r.status, 400, "{}", r.body);
    assert!(
        r.json()["message"]
            .as_str()
            .unwrap()
            .contains("download it first")
    );
    assert_eq!(vaults_on(&server), 0);

    // The kit, once: a file for the browser to save, never cached.
    let r = b.post("/api/project/kit", json!({ "id": creation }));
    assert_eq!(r.status, 200);
    let kit = r.body.clone();
    assert!(kit.contains("gvk1_"));
    assert_eq!(
        r.header("content-disposition").as_deref(),
        Some("attachment; filename=\"nova-recovery.gvkit\"")
    );
    assert_eq!(r.header("cache-control").as_deref(), Some("no-store"));
    let again = b.post("/api/project/kit", json!({ "id": creation }));
    assert_eq!(again.status, 410, "{}", again.body);
    assert!(!again.body.contains("gvk1_"));
    assert_eq!(
        vaults_on(&server),
        0,
        "handing the kit over creates nothing"
    );
    let page = b.get("/projects").body;
    assert!(page.contains("data-kit-stored") && page.contains("/api/project/stored"));

    // Confirming is a step-up of its own, because it is what writes the
    // keyring. A wrong passphrase creates nothing and keeps the creation.
    let step = b.ask("/api/project/stored", json!({ "id": creation }));
    assert_eq!(b.confirm(step, "correct horse battery stapl").status, 403);
    assert_eq!(vaults_on(&server), 0);
    wait_out(1);
    let done = b.confirm(step, PASSPHRASE);
    assert_eq!(done.status, 200, "{}", done.body);
    assert!(
        done.json()["message"]
            .as_str()
            .unwrap()
            .contains("created the project nova")
    );
    assert_eq!(vaults_on(&server), 1);

    // It is in the keyring, sealed, and listed; and it works.
    let page = b.get("/projects").body;
    assert!(page.contains("nova") && !page.contains("data-pending-project"));
    assert!(b.get("/keys").body.contains("nova"));
    let r = b.post("/api/env/add", json!({ "path": "nova/dev" }));
    assert_eq!(r.status, 200, "{}", r.body);
    let r = b.post(
        "/api/set",
        json!({ "env": "nova/dev", "name": "API_KEY", "value": "made in the browser" }),
    );
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(b.post("/api/lock", json!({})).status, 200);
    let mut b = web.unsealed();
    assert!(
        b.get("/projects").body.contains("nova/dev"),
        "the key was sealed"
    );

    // The downloaded kit is the project's: `gv recover` on another machine
    // reaches what the browser wrote.
    let laptop = Gv::new(&server.url);
    let file = laptop.work.path().join("nova-recovery.gvkit");
    std::fs::write(&file, &kit).unwrap();
    // A browser saves it readable by others; `gv` wants it private first.
    private(&file);
    laptop.ok(&["recover", file.to_str().unwrap()], b"");
    assert_eq!(laptop.get("nova/dev", "API_KEY"), "made in the browser");

    // What was recorded: the step-ups, the hand-over and the creation, by
    // name, with no key and no kit.
    let records = web.records();
    for (action, result) in [("project-kit", "handed over"), ("project-create", "ok")] {
        assert!(
            records
                .iter()
                .any(|r| r["action"] == action && r["result"] == result),
            "{action} {result}"
        );
    }
    assert!(records.iter().any(|r| r["action"] == "step-up"
        && r["target"] == "create the project nova"
        && r["result"] == "passed"));
    let log = web.activity();
    assert!(!log.contains("gvk1_") && !log.contains(PASSPHRASE));
    for path in files_under(&web.data) {
        if path.ends_with("keys.age") {
            continue;
        }
        let text = String::from_utf8_lossy(&std::fs::read(&path).unwrap()).into_owned();
        assert!(!text.contains("gvk1_"), "{} holds a key", path.display());
    }
    // The only response that ever held a key was the one download.
    let with_key: Vec<&str> = b
        .seen
        .iter()
        .filter(|(_, body)| body.contains("gvk1_"))
        .map(|(p, _)| p.as_str())
        .collect();
    assert!(with_key.is_empty(), "{with_key:?}");
}

#[test]
fn an_abandoned_creation_leaves_no_trace() {
    let server = Server::start();
    let mut timings = quick();
    timings.kit_lapse = Duration::from_secs(2);
    let web = Web::new(&server.url, timings);
    let abandoned = |web: &Web, why: &str| {
        web.records().iter().any(|r| {
            r["action"] == "project-create" && r["result"].as_str().unwrap().starts_with(why)
        })
    };
    let opens_nothing = |kit: &str| {
        let laptop = Gv::new(&server.url);
        let file = laptop.work.path().join("k.gvkit");
        std::fs::write(&file, kit).unwrap();
        private(&file);
        let out = laptop.run(&["recover", file.to_str().unwrap()], b"");
        assert!(
            !out.status.success(),
            "a kit for nothing recovered something"
        );
        let said = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(
            !said.contains("has mode"),
            "refused for the wrong reason: {said}"
        );
    };

    // Cancelled after the download: nothing was created, and the kit that
    // was downloaded opens nothing.
    let mut b = web.unsealed();
    let id = begin_project(&mut b, "one");
    let kit = b.post("/api/project/kit", json!({ "id": id })).body;
    assert_eq!(
        b.post("/api/project/cancel", json!({ "id": id })).status,
        200
    );
    assert!(abandoned(&web, "cancelled"));
    assert_eq!(
        b.post("/api/project/stored", json!({ "id": id })).status,
        400
    );
    assert!(!b.get("/projects").body.contains("data-pending-project"));
    assert_eq!(vaults_on(&server), 0);
    opens_nothing(&kit);

    // Left unconfirmed: it lapses, and a step-up that was waiting to create
    // it has nothing left to create.
    let id = begin_project(&mut b, "two");
    let kit = b.post("/api/project/kit", json!({ "id": id })).body;
    let step = b.ask("/api/project/stored", json!({ "id": id }));
    std::thread::sleep(Duration::from_millis(2600));
    assert!(abandoned(&web, "lapsed"));
    assert_eq!(b.confirm(step, PASSPHRASE).status, 410);
    assert_eq!(vaults_on(&server), 0);
    opens_nothing(&kit);

    // Sealed without confirming: the same, and the next session finds no
    // creation and no key.
    let id = begin_project(&mut b, "three");
    let kit = b.post("/api/project/kit", json!({ "id": id })).body;
    assert_eq!(b.post("/api/lock", json!({})).status, 200);
    assert!(abandoned(&web, "abandoned: sealed"));
    let mut b = web.unsealed();
    assert_eq!(
        b.post("/api/project/stored", json!({ "id": id })).status,
        400
    );
    let page = b.get("/projects").body;
    assert!(!page.contains("data-pending-project") && !page.contains("three"));
    assert!(b.get("/keys").body.contains("no keys yet"));
    assert_eq!(vaults_on(&server), 0);
    opens_nothing(&kit);
}

#[test]
fn a_creation_that_fails_after_the_vault_exists_says_what_the_kit_is_worth() {
    let server = Server::start();
    let web = Web::new(&server.url, quick());
    let mut b = web.unsealed();
    let id = begin_project(&mut b, "nova");
    let kit = b.post("/api/project/kit", json!({ "id": id })).body;

    // The keyring cannot be rewritten: where its temporary file goes there
    // is a directory. Unlock and step-up only read it, so both still work.
    std::fs::create_dir(web.ring(OWNER).join("keys.age.tmp")).unwrap();
    let step = b.ask("/api/project/stored", json!({ "id": id }));
    let r = b.confirm(step, PASSPHRASE);
    assert_eq!(r.status, 400, "{}", r.body);
    let message = r.json()["message"].as_str().unwrap().to_owned();
    assert!(
        message.contains("the vault of nova exists")
            && message.contains("only copy of its key")
            && message.contains("add that kit on the keys page"),
        "{message}"
    );
    assert_eq!(vaults_on(&server), 1, "the vault was created");

    // Memory agrees with the disk: the session holds no key the file lacks.
    assert!(!b.get("/projects").body.contains("nova"));
    assert!(b.get("/keys").body.contains("no keys yet"));
    assert!(
        web.records()
            .iter()
            .any(|r| r["action"] == "project-create" && r["result"] == "failed")
    );

    // And the remedy it names works: the kit, added on the keys page.
    std::fs::remove_dir(web.ring(OWNER).join("keys.age.tmp")).unwrap();
    b.add_kit(&kit);
    assert!(b.get("/projects").body.contains("nova"));
}

#[test]
fn no_page_offers_a_change_of_key_custody() {
    let server = Server::start();
    let (gv, recovery) = project(&server.url);
    gv.set("acme/dev", "API_KEY", "v1");
    gv.ok(
        &["token", "mint", "--scope", "meta", "--env", "acme/dev"],
        b"",
    );
    let web = Web::new(&server.url, quick());
    let mut b = web.unsealed();
    b.add_kit(&recovery);

    let mut pages = String::new();
    for path in [
        "/projects",
        "/keys",
        "/activity",
        "/e/acme/secrets",
        "/e/acme/dev/secrets",
        "/e/acme/dev/configs",
        "/e/acme/dev/tokens",
        "/e/acme/dev/audit",
        "/e/acme/dev/compare",
    ] {
        let r = b.get(path);
        assert_eq!(r.status, 200, "{path}");
        pages.push_str(&r.body);
    }
    // Every action a page can ask for, by the attributes the script reads.
    let mut actions = Vec::new();
    for attr in [
        "data-api=\"",
        "data-confirm-api=\"",
        "data-form=\"",
        "data-confirm-form=\"",
    ] {
        for part in pages.split(attr).skip(1) {
            actions.push(part.split('"').next().unwrap().to_owned());
        }
    }
    actions.sort();
    actions.dedup();
    assert_eq!(
        actions,
        [
            "/api/config/save",
            "/api/delete",
            "/api/env/add",
            "/api/env/delete",
            "/api/key/remove",
            "/api/mint",
            "/api/passphrase",
            "/api/project/create",
            "/api/revoke",
            "/api/rotate",
            "/api/set",
        ],
        "the pages offer exactly these, plus the kit upload"
    );
    assert!(pages.contains("data-kit-form"));
    // Creating a project is offered; exporting what exists and re-rooting
    // are not. With no creation under way, no page has a control that
    // downloads anything, and no page names a kit of a project that exists.
    for control in [
        "rekey\"",
        "/api/kit",
        "/api/export",
        "/api/init",
        "/api/project/kit",
        "/api/project/stored",
        "data-kit-download",
        "download=\"",
    ] {
        assert!(!pages.contains(control), "a page offers {control}");
    }
    assert!(!pages.contains("gvk1_"));

    // The one kit this UI hands over is for a project that does not exist:
    // asking for one with no creation under way, or for a project already
    // in the keyring, gets nothing.
    for id in [0u64, 1, 1_700_000_000_000] {
        let r = b.post("/api/project/kit", json!({ "id": id, "path": "acme" }));
        assert_eq!(r.status, 410, "{}", r.body);
        assert!(!r.body.contains("gvk1_"));
    }
    let r = b.post("/api/project/create", json!({ "name": "acme" }));
    assert_eq!(r.status, 400, "a project the keyring holds: {}", r.body);
    assert!(
        r.json()["message"]
            .as_str()
            .unwrap()
            .contains("already holds")
    );

    // And nothing answers at the paths such an action would have.
    for path in [
        "/api/kit/export",
        "/api/key/export",
        "/api/export",
        "/api/init",
        "/api/project/export",
        "/api/project/rekey",
        "/api/rekey",
        "/api/env/rekey",
    ] {
        let r = b.post(
            path,
            json!({ "path": "acme", "project": "new", "env": "acme/dev" }),
        );
        assert_eq!(r.status, 404, "{path}: {}", r.body);
    }
    assert_eq!(b.get("/kit").status, 404);
    assert_eq!(b.get("/keys/export").status, 404);
}

#[test]
fn a_server_on_the_same_host_is_dialled_over_loopback_under_its_own_name() {
    // The vault server's name is one this process cannot reach, as a
    // container cannot reach its host's tailnet name. Kits carry the name.
    let server = Server::start();
    let (gv, _recovery) = project(&server.url);
    gv.set("acme/dev", "API_KEY", "read-over-loopback");
    let name = "https://vault.unreachable.invalid";
    let original = gv.kit("acme/dev");
    let kit = original.replace(&server.url, name);
    assert!(kit.contains(name), "the kit names its server");

    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let config = |connect: Option<&str>| {
        WebConfig::parse(
            &format!(
                "listen = \"127.0.0.1:0\"\norigin = \"{ORIGIN}\"\nallow = [\"{OWNER}\"]\n\
                 data_dir = \"{}\"\nserver = \"{name}\"\n{}",
                data.display(),
                connect.map_or(String::new(), |c| format!("server_connect = \"{c}\"\n"))
            ),
            Path::new("web.toml"),
        )
        .unwrap()
    };
    while_lock_lingers(|| {
        galata_vault::web::init(&config(None), OWNER, true, FACTOR, &mut |_| {
            Ok(PASSPHRASE.to_owned())
        })
    });
    let start = |connect: Option<&str>| {
        while_lock_lingers(|| {
            galata_vault::web::start(WebOptions {
                config: config(connect),
                timings: quick(),
                work_factor: FACTOR,
            })
        })
    };
    let browser = |handle: &WebHandle| Browser {
        base: format!("http://{}", handle.addr),
        login: Some(OWNER.to_owned()),
        device: DEVICE.to_owned(),
        cookie: None,
        seen: Vec::new(),
    };

    // Without it, the name is all there is, and it cannot be reached.
    let mut handle = start(None);
    let mut b = browser(&handle);
    assert_eq!(b.unlock(PASSPHRASE).status, 200);
    let id = b.ask("/api/key/add", json!({ "kit": kit }));
    let r = b.confirm(id, PASSPHRASE);
    assert_eq!(r.status, 400, "{}", r.body);
    assert!(b.get("/keys").body.contains("no keys yet"));
    handle.stop();

    // With it, the same kit works, and the pages still name the server.
    let handle = start(Some(&server.url));
    let mut b = browser(&handle);
    assert_eq!(b.unlock(PASSPHRASE).status, 200);
    b.add_kit(&kit);
    assert!(b.get("/keys").body.contains(name));
    let r = b.post(
        "/api/reveal",
        json!({ "env": "acme/dev", "name": "API_KEY" }),
    );
    assert_eq!(r.json()["value"], "read-over-loopback", "{}", r.body);
    assert!(b.get("/e/acme/dev/audit").body.contains("chain verified"));
    // A kit for any other server is still refused, by name.
    let other = original.replace(&server.url, "https://other.invalid");
    assert_eq!(b.post("/api/key/add", json!({ "kit": other })).status, 400);
}

// --------------------------------------------------------------- end to end

#[test]
fn from_init_to_an_application_reading_with_a_minted_token() {
    let server = Server::start();
    let (gv, _recovery) = project(&server.url);
    let kit = gv.kit("acme/dev");

    // The host: initialise at its terminal, start sealed.
    let web = Web::new(&server.url, quick());
    let mut b = web.browser();
    assert!(b.get("/").body.contains("type=\"password\""));
    assert_eq!(b.get("/projects").status, 401);

    // Unseal, and add the kit for the subtree this host needs.
    assert_eq!(b.unlock(PASSPHRASE).status, 200);
    b.add_kit(&kit);
    assert!(b.get("/projects").body.contains("acme/dev"));

    // Write a secret and read it back.
    let r = b.post(
        "/api/set",
        json!({ "env": "acme/dev", "name": "DATABASE_URL", "value": "postgres://app@db/prod" }),
    );
    assert_eq!(r.status, 200, "{}", r.body);
    let r = b.post(
        "/api/reveal",
        json!({ "env": "acme/dev", "name": "DATABASE_URL" }),
    );
    assert_eq!(r.json()["value"], "postgres://app@db/prod");

    // Save a config document.
    let r = b.post(
        "/api/config/save",
        json!({ "env": "acme/dev", "name": "app", "format": "toml", "body": "workers = 4\n" }),
    );
    assert_eq!(r.status, 200, "{}", r.body);

    // Mint an application's token, behind the step-up, and collect it once.
    let done = b.critical(
        "/api/mint",
        json!({ "env": "acme/dev", "scope": "admin", "ttl": "7d" }),
    );
    let id = done["token"].as_u64().unwrap();
    let taken = b.post("/api/token/take", json!({ "id": id }));
    assert_eq!(taken.status, 200);
    let token = taken.json()["token"].as_str().unwrap().to_owned();
    assert_eq!(b.post("/api/token/take", json!({ "id": id })).status, 410);
    assert_eq!(b.post("/api/token/done", json!({ "id": id })).status, 200);

    // The application: a 0600 token file and the SDK, against gv-server.
    // gv-web is not in this path at all.
    let file = web.data.parent().unwrap().join("app.token");
    std::fs::write(&file, format!("{token}\n")).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let vault = galata_vault::Vault::from_token_file(&file, &server.url).unwrap();
    assert_eq!(
        vault.secret("DATABASE_URL").unwrap().expose(),
        b"postgres://app@db/prod"
    );
    assert_eq!(vault.config("app").unwrap().expose(), b"workers = 4\n");

    // Lock. The application keeps reading while the host is sealed.
    assert_eq!(b.post("/api/lock", json!({})).status, 200);
    assert_eq!(b.get("/projects").status, 401);
    assert_eq!(
        vault.secret("DATABASE_URL").unwrap().expose(),
        b"postgres://app@db/prod"
    );
    // The laptop sees what the host wrote.
    assert_eq!(gv.get("acme/dev", "DATABASE_URL"), "postgres://app@db/prod");
}

// --------------------------------------------------------------- enrolment

/// A hosted UI whose owner holds `acme`, with `API_KEY` and `DB_URL` in
/// `acme/prod`, and an unsealed browser.
fn enrolment(server: &Server, timings: Timings) -> (Gv, Web, Browser) {
    let (gv, recovery) = project(&server.url);
    gv.set("acme/prod", "API_KEY", "k-1");
    gv.set("acme/prod", "DB_URL", "postgres://prod");
    gv.set("acme/prod", "OTHER", "not for this app");
    let web = Web::new(&server.url, timings);
    let mut b = web.unsealed();
    b.add_kit(&recovery);
    (gv, web, b)
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// How many tokens `env` has registered, from its tokens page.
fn tokens_in(b: &mut Browser, env: &str) -> usize {
    b.get(&format!("/e/{env}/tokens"))
        .body
        .matches("data-confirm-api=\"/api/revoke\"")
        .count()
}

fn reads(server: &Server, token: &str, name: &str) -> Option<String> {
    let out = as_service(&server.url, token, &["get", name]);
    out.status
        .success()
        .then(|| String::from_utf8(out.stdout).unwrap())
}

#[test]
fn the_enrolment_listener_serves_nothing_but_enrolment() {
    let server = Server::start();
    let web = Web::new(&server.url, quick());
    let host = web.app_host();
    let addr = web.enrol_addr();
    assert_ne!(addr, web.addr(), "a listener of its own");

    // No page, no asset, no session, no vault data: an empty refusal,
    // whatever identity the request claims.
    for (method, path) in [
        ("GET", "/"),
        ("GET", "/projects"),
        ("GET", "/apps"),
        ("GET", "/assets/app.css"),
        ("GET", "/favicon.ico"),
        ("GET", "/request"),
        ("POST", "/unlock"),
        ("POST", "/api/ping"),
        ("POST", "/keyring/create"),
        ("POST", "/v1/vaults"),
    ] {
        let body = "{\"passphrase\":\"correct horse battery staple\",\"again\":\"correct horse battery staple\"}";
        let answer = raw(
            &addr,
            &format!(
                "{method} {path} HTTP/1.1\r\nHost: {ENROL_HOST}\r\nTailscale-User-Login: {OWNER}\r\nOrigin: {ORIGIN}\r\nX-GV-UI: 1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        );
        assert!(
            answer.starts_with("HTTP/1.1 404"),
            "{method} {path}: {answer}"
        );
        assert!(
            answer.ends_with("\r\n\r\n"),
            "{method} {path} has a body: {answer}"
        );
        assert!(!answer.contains("set-cookie"), "{method} {path}");
    }
    // Another name that resolves here is refused before anything is read.
    let answer = raw(
        &addr,
        "POST /request HTTP/1.1\r\nHost: attacker.example\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    );
    assert!(answer.starts_with("HTTP/1.1 421"), "{answer}");
    // A body over 4 KiB is not read.
    let big = "x".repeat(5 * 1024);
    let answer = raw(
        &addr,
        &format!(
            "POST /request HTTP/1.1\r\nHost: {ENROL_HOST}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{big}",
            big.len()
        ),
    );
    assert!(answer.starts_with("HTTP/1.1 413"), "{answer}");
    // What is not a request of this version is refused, by name.
    let key = HostKey::generate();
    let r = host.post(
        wire::REQUEST,
        json!({ "v": "gv-enroll v1", "name": "app", "public": key.public() }),
    );
    assert_eq!(r.status, 400, "{}", r.body);
    let message = r.json()["message"].as_str().unwrap().to_owned();
    assert!(
        message.contains(wire::MARKER) && message.contains(wire::SINCE),
        "{message}"
    );

    // A request is taken with no identity at all, and recorded on the host.
    let claim = host.request("datawatch", &key, None);
    assert_eq!(host.outcome(&claim)["outcome"], "waiting");
    let arrivals: Vec<Value> = web
        .refusals()
        .into_iter()
        .filter(|r| r["action"] == "enrol-request")
        .collect();
    assert_eq!(arrivals.len(), 2, "{arrivals:?}");
    assert_eq!(arrivals[1]["target"], "datawatch");
    assert_eq!(arrivals[1]["device"], APP_HOST);
    assert_eq!(arrivals[1]["result"], "waiting");
    assert!(
        arrivals[0]["result"]
            .as_str()
            .unwrap()
            .starts_with("refused")
    );

    // The UI's port serves no enrolment, and a sealed UI shows no request.
    let mut b = web.browser();
    let r = b.post(
        wire::REQUEST,
        json!({ "v": wire::MARKER, "name": "x", "public": key.public() }),
    );
    assert_eq!(r.status, 401, "{}", r.body);
    let r = b.get("/apps");
    assert_eq!(r.status, 401);
    assert!(!r.body.contains("datawatch") && !r.body.contains(&key.code()));

    // Over the limit from one address: refused, and the waiting one stays.
    for i in 0..3 {
        host.request(&format!("more{i}"), &HostKey::generate(), None);
    }
    let r = host.post(
        wire::REQUEST,
        json!({ "v": wire::MARKER, "name": "fifth", "public": HostKey::generate().public() }),
    );
    assert_eq!(r.status, 429, "{}", r.body);
    assert_eq!(host.outcome(&claim)["outcome"], "waiting");

    // With no enrolment configured there is no listener, and the page says
    // enrolment is off.
    let off = Web::without_enrolment(&server.url, quick());
    assert!(off.enrol_port.is_none());
    let mut b = off.unsealed();
    let page = b.get("/apps");
    assert_eq!(page.status, 200);
    assert!(page.body.contains("data-enrol-off") && page.body.contains("enrolment is off"));
}

#[test]
fn an_enrolment_is_approved_as_restated() {
    let server = Server::start();
    let (_gv, web, mut b) = enrolment(&server, quick());
    let host = web.app_host();
    let before = tokens_in(&mut b, "acme/prod");

    let key = HostKey::generate();
    let claim = host.request("datawatch", &key, None);
    // The page lists who is asking, with the code the host shows.
    let page = b.get("/apps").body;
    assert!(page.contains("datawatch") && page.contains(APP_HOST));
    assert!(page.contains(&key.code()), "the page shows the host's code");
    assert!(!page.contains("conflict"));

    // The step-up restates the whole grant.
    let request = waiting_request(&mut b, "datawatch");
    let grant = json!({
        "request": request, "env": "acme/prod", "scope": "read",
        "only": "API_KEY, DB_URL", "ttl": "30d",
    });
    let r = b.post("/api/enroll/approve", grant.clone());
    assert_eq!(r.status, 202, "{}", r.body);
    let lines = r.json()["lines"].to_string();
    for part in [
        "datawatch",
        APP_HOST,
        &key.code(),
        "acme/prod",
        "read",
        "API_KEY, DB_URL",
        "30d",
    ] {
        assert!(lines.contains(part), "{part} is not restated: {lines}");
    }
    let step = r.json()["stepup"].as_u64().unwrap();

    // Not passed: nothing is minted, and the request still waits.
    assert_eq!(b.confirm(step, "correct horse battery stapl").status, 403);
    assert_eq!(tokens_in(&mut b, "acme/prod"), before);
    assert_eq!(host.outcome(&claim)["outcome"], "waiting");
    wait_out(1);

    // Passed, with a confirmation that carries another grant: what is
    // minted is what was restated.
    let r = b.post(
        "/api/stepup/confirm",
        json!({
            "id": step, "passphrase": PASSPHRASE,
            "env": "acme/dev", "scope": "admin", "only": "", "ttl": "365d", "request": "other",
        }),
    );
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(
        !r.body.contains("gvt1_"),
        "the approval's answer holds no token"
    );
    assert_eq!(tokens_in(&mut b, "acme/prod"), before + 1);
    assert_eq!(tokens_in(&mut b, "acme/dev"), 0);

    let got = host.collect(&claim, &key);
    assert_eq!(got.server, server.url);
    let left = got.expires_at - now();
    assert!((29 * 86_400..=30 * 86_400).contains(&left), "{left}");
    assert_eq!(
        reads(&server, &got.token, "API_KEY").as_deref(),
        Some("k-1")
    );
    assert_eq!(
        reads(&server, &got.token, "DB_URL").as_deref(),
        Some("postgres://prod")
    );
    assert_eq!(
        reads(&server, &got.token, "OTHER"),
        None,
        "limited to the two names"
    );
    host.done(&claim);

    // Two requests showing one code: both marked, neither approvable.
    let same = HostKey::generate();
    host.request("worker", &same, None);
    host.request("imposter", &same, None);
    let page = b.get("/apps").body;
    assert_eq!(page.matches("two requests show this code").count(), 2);
    for name in ["worker", "imposter"] {
        let request = waiting_request(&mut b, name);
        let r = b.post(
            "/api/enroll/approve",
            json!({ "request": request, "env": "acme/prod", "scope": "read" }),
        );
        assert_eq!(r.status, 400, "{}", r.body);
        assert!(r.json()["message"].as_str().unwrap().contains(&same.code()));
    }
    assert_eq!(tokens_in(&mut b, "acme/prod"), before + 1);

    // A request that is not waiting, and an environment the keyring does
    // not know, are refused before any step-up.
    for body in [
        json!({ "request": "0000000000000000", "env": "acme/prod", "scope": "read" }),
        json!({ "request": request, "env": "acme/prod", "scope": "read" }),
    ] {
        assert_eq!(b.post("/api/enroll/approve", body).status, 400);
    }
}

#[test]
fn an_enrolled_token_reaches_only_its_host() {
    let server = Server::start();
    let mut timings = quick();
    timings.desk.collect = Duration::from_secs(2);
    let (_gv, web, mut b) = enrolment(&server, timings);
    let host = web.app_host();
    let before = tokens_in(&mut b, "acme/prod");

    // Approved, and collected by the host that asked: once.
    let key = HostKey::generate();
    let claim = host.request("datawatch", &key, None);
    approve(
        &mut b,
        "datawatch",
        json!({ "env": "acme/prod", "scope": "read" }),
    );

    // Someone who did not make the request is told nothing, and the grant
    // still waits for its host.
    let mut thief = claim.clone();
    thief["collect_secret"] = json!("0".repeat(64));
    assert_eq!(host.outcome(&thief)["outcome"], "gone");
    assert!(host.outcome(&thief)["sealed"].is_null());

    let a = host.outcome(&claim);
    assert_eq!(a["outcome"], "ready");
    let sealed = a["sealed"].as_str().unwrap().to_owned();
    assert!(!sealed.contains("gvt1_"), "it travels encrypted");
    // Another host's key does not open it.
    assert!(HostKey::generate().open(&sealed).is_err());
    let got = key.open(&sealed).unwrap();
    assert_eq!(
        reads(&server, &got.token, "API_KEY").as_deref(),
        Some("k-1")
    );
    // A second collection gets nothing.
    let again = host.outcome(&claim);
    assert_eq!(again["outcome"], "gone");
    assert!(again["sealed"].is_null());
    host.done(&claim);

    // It is listed as an application, with its grant and no token.
    let page = b.get("/apps").body;
    assert!(page.contains("datawatch") && page.contains("acme/prod"));
    assert!(page.contains("data-enrolled=\""));

    // Approved and never collected: revoked after the collection time, and
    // no application is listed for it.
    let other = HostKey::generate();
    let claim = host.request("phantom-app", &other, None);
    approve(
        &mut b,
        "phantom-app",
        json!({ "env": "acme/prod", "scope": "read" }),
    );
    assert_eq!(tokens_in(&mut b, "acme/prod"), before + 2);
    std::thread::sleep(Duration::from_millis(2600));
    assert_eq!(
        tokens_in(&mut b, "acme/prod"),
        before + 1,
        "the uncollected token is revoked"
    );
    assert_eq!(host.outcome(&claim)["outcome"], "lapsed");
    assert!(!b.get("/apps").body.contains("phantom-app"));
    assert!(
        web.records()
            .iter()
            .any(|r| r["action"] == "enrol-uncollected"
                && r["result"].as_str().unwrap().starts_with("revoked"))
    );

    // Approved, then the session locks before the host collects: revoked
    // at the lock, because nobody could revoke it afterwards.
    let third = HostKey::generate();
    let claim = host.request("late", &third, None);
    approve(
        &mut b,
        "late",
        json!({ "env": "acme/prod", "scope": "read" }),
    );
    assert_eq!(b.post("/api/lock", json!({})).status, 200);
    assert_eq!(host.outcome(&claim)["outcome"], "lapsed");
    let mut b = web.unsealed();
    assert_eq!(tokens_in(&mut b, "acme/prod"), before + 1);

    // The token is in no page, no activity record and no file of the host.
    for (path, body) in &b.seen {
        assert!(!body.contains(&got.token), "{path} holds the token");
        assert!(!body.contains("gvt1_"), "{path} holds a token");
    }
    for path in files_under(&web.data) {
        let text = String::from_utf8_lossy(&std::fs::read(&path).unwrap()).into_owned();
        assert!(!text.contains("gvt1_"), "{} holds a token", path.display());
    }
    // What was recorded: the approval, the collection, by name.
    let records = web.records();
    for action in ["enrol-approve", "enrol-collect", "enrol-done"] {
        assert!(records.iter().any(|r| r["action"] == action), "{action}");
    }
    assert!(records.iter().any(|r| {
        r["action"] == "step-up"
            && r["target"]
                .as_str()
                .unwrap()
                .starts_with("enrol datawatch (")
            && r["result"] == "passed"
    }));
}

#[test]
fn a_host_that_hung_up_before_its_answer_still_gets_its_token() {
    let server = Server::start();
    let (_gv, mut web, _b) = enrolment(&server, quick());
    // Keyrings written from here on cost about a second of the one thread
    // that answers everything: a stand-in for a passphrase check on a
    // small host.
    web.stop();
    web.factor = 14;
    web.start();
    let mut b = web.unsealed();
    let host = web.app_host();
    let key = HostKey::generate();
    let claim = host.request("datawatch", &key, None);
    approve(
        &mut b,
        "datawatch",
        json!({ "env": "acme/prod", "scope": "read" }),
    );

    // The thread is busy creating another login's keyring...
    let mut second = web.browser_as(SECOND, SECOND_DEVICE);
    let busy = std::thread::spawn(move || {
        let r = second.create(SECOND_PASSPHRASE, SECOND_PASSPHRASE);
        assert_eq!(r.status, 200, "{}", r.body);
    });
    std::thread::sleep(Duration::from_millis(150));
    // ...while the host asks to collect, gives up waiting, and hangs up.
    let body = claim.to_string();
    let began = Instant::now();
    {
        let mut s = TcpStream::connect(web.enrol_addr()).unwrap();
        write!(
            s,
            "POST /collect HTTP/1.1\r\nHost: {ENROL_HOST}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
        std::thread::sleep(Duration::from_millis(100));
    }
    busy.join().unwrap();
    assert!(
        began.elapsed() > Duration::from_millis(300),
        "the thread was not busy for long enough to prove anything: {:?}",
        began.elapsed()
    );
    std::thread::sleep(Duration::from_millis(200));

    // The grant was not spent on a connection that was gone: the host asks
    // again and gets it, once, and it is recorded as collected once.
    let got = host.collect(&claim, &key);
    assert_eq!(
        reads(&server, &got.token, "API_KEY").as_deref(),
        Some("k-1")
    );
    assert_eq!(host.outcome(&claim)["outcome"], "gone");
    let collected = web
        .records()
        .iter()
        .filter(|r| r["action"] == "enrol-collect")
        .count();
    assert_eq!(collected, 1);
}

#[test]
fn re_enrolment_replaces_a_token() {
    let server = Server::start();
    let (gv, web, mut b) = enrolment(&server, quick());
    let host = web.app_host();

    let key = HostKey::generate();
    let claim = host.request("datawatch", &key, None);
    approve(
        &mut b,
        "datawatch",
        json!({ "env": "acme/prod", "scope": "read" }),
    );
    let first = host.collect(&claim, &key);
    host.done(&claim);
    let old_id = galata_vault::keys::TokenKeys::parse(&first.token)
        .unwrap()
        .id()
        .to_hex();
    let generation = gv.generation("acme/prod");

    // The host asks again, saying which token it holds. The owner approves
    // it as a replacement, and the step-up says what happens to the old one.
    let key = HostKey::generate();
    let claim = host.request("datawatch", &key, Some(&old_id));
    let request = waiting_request(&mut b, "datawatch");
    let body = json!({ "request": request, "env": "acme/prod", "scope": "read", "replace": "on" });
    let r = b.post("/api/enroll/approve", body);
    assert_eq!(r.status, 202, "{}", r.body);
    let lines = r.json()["lines"].to_string();
    assert!(
        lines.contains("revoked without rotating") && lines.contains(&old_id[..8]),
        "{lines}"
    );
    let step = r.json()["stepup"].as_u64().unwrap();
    assert_eq!(b.confirm(step, PASSPHRASE).status, 200);

    // Collected and not yet reported: both tokens work, and the page says
    // the old one is still valid.
    let second = host.collect(&claim, &key);
    assert_eq!(
        reads(&server, &first.token, "API_KEY").as_deref(),
        Some("k-1")
    );
    assert_eq!(
        reads(&server, &second.token, "API_KEY").as_deref(),
        Some("k-1")
    );
    let page = b.get("/apps").body;
    assert!(
        page.contains(&format!("data-old-token=\"{old_id}\"")),
        "{page}"
    );
    assert!(page.contains("still valid"));
    assert_eq!(
        page.matches("data-enrolled=\"").count(),
        1,
        "one application, not two"
    );

    // Reported: the old token stops authenticating, the new one works, and
    // the environment did not rotate.
    host.done(&claim);
    assert_eq!(reads(&server, &first.token, "API_KEY"), None);
    assert_eq!(
        reads(&server, &second.token, "API_KEY").as_deref(),
        Some("k-1")
    );
    assert_eq!(
        gv.generation("acme/prod"),
        generation,
        "replaced without rotating"
    );
    let page = b.get("/apps").body;
    assert!(!page.contains("data-old-token") && page.contains("datawatch"));
    assert!(web.records().iter().any(|r| {
        r["action"] == "enrol-replace"
            && r["result"]
                .as_str()
                .unwrap()
                .starts_with("revoked the replaced token")
    }));

    // A replacement of a token that is not this environment's is refused
    // before any step-up.
    let key = HostKey::generate();
    host.request("stranger", &key, Some(&"ab".repeat(16)));
    let request = waiting_request(&mut b, "stranger");
    let r = b.post(
        "/api/enroll/approve",
        json!({ "request": request, "env": "acme/prod", "scope": "read", "replace": "on" }),
    );
    assert_eq!(r.status, 400, "{}", r.body);

    // Reported while its login is sealed: the old token cannot be revoked,
    // which is said, by its id, and the new token still works.
    let third_key = HostKey::generate();
    let new_id = galata_vault::keys::TokenKeys::parse(&second.token)
        .unwrap()
        .id()
        .to_hex();
    let claim = host.request("datawatch", &third_key, Some(&new_id));
    let request = waiting_request(&mut b, "datawatch");
    b.critical(
        "/api/enroll/approve",
        json!({ "request": request, "env": "acme/prod", "scope": "read", "replace": "on" }),
    );
    let third = host.collect(&claim, &third_key);
    assert_eq!(b.post("/api/lock", json!({})).status, 200);
    host.done(&claim);
    assert_eq!(
        reads(&server, &third.token, "API_KEY").as_deref(),
        Some("k-1")
    );
    assert_eq!(
        reads(&server, &second.token, "API_KEY").as_deref(),
        Some("k-1")
    );
    let mut b = web.unsealed();
    let page = b.get("/apps").body;
    assert!(
        page.contains("revocation failed") && page.contains(&new_id),
        "{page}"
    );

    // Revoking an application from the page is an ordinary revocation: a
    // step-up, a rotation, and it is listed no more.
    let third_id = galata_vault::keys::TokenKeys::parse(&third.token)
        .unwrap()
        .id()
        .to_hex();
    let r = b.post("/api/revoke", json!({ "env": "acme/prod", "id": third_id }));
    assert_eq!(r.status, 202, "{}", r.body);
    assert!(r.json()["lines"].to_string().contains("rotate"));
    let step = r.json()["stepup"].as_u64().unwrap();
    assert_eq!(b.confirm(step, PASSPHRASE).status, 200);
    assert_eq!(reads(&server, &third.token, "API_KEY"), None);
    assert_eq!(gv.generation("acme/prod"), generation + 1);
    assert!(
        !b.get("/apps")
            .body
            .contains(&format!("data-enrolled=\"{third_id}\""))
    );
}

#[test]
fn applications_and_dismissals_belong_to_the_login_that_answered() {
    let server = Server::start();
    let (_gv, web, mut b) = enrolment(&server, quick());
    let host = web.app_host();
    let mut second = web.second();

    // A waiting request belongs to nobody: both logins see it.
    let key = HostKey::generate();
    let claim = host.request("datawatch", &key, None);
    assert!(second.get("/apps").body.contains(&key.code()));
    assert!(b.get("/apps").body.contains(&key.code()));

    // The owner approves: it is the owner's application, and not listed
    // for the other login, in its page or its activity.
    approve(
        &mut b,
        "datawatch",
        json!({ "env": "acme/prod", "scope": "read" }),
    );
    host.collect(&claim, &key);
    host.done(&claim);
    assert!(b.get("/apps").body.contains("data-enrolled=\""));
    let other = second.get("/apps").body;
    assert!(
        !other.contains("data-enrolled=\"") && !other.contains("datawatch"),
        "{other}"
    );
    assert!(!web.activity_of(SECOND).contains("datawatch"));
    assert!(!web.ring(SECOND).join("apps.toml").exists());
    let apps = std::fs::read_to_string(web.ring(OWNER).join("apps.toml")).unwrap();
    assert!(apps.contains("datawatch") && !apps.contains("gvt1_"));
    assert_eq!(
        std::fs::metadata(web.ring(OWNER).join("apps.toml"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    // A login with no environment to grant cannot approve.
    let key = HostKey::generate();
    let claim = host.request("worker", &key, None);
    let request = waiting_request(&mut second, "worker");
    let r = second.post(
        "/api/enroll/approve",
        json!({ "request": request, "env": "acme/prod", "scope": "read" }),
    );
    assert_eq!(r.status, 400, "another login's environment: {}", r.body);

    // Dismissed: the host is told it was refused, and nothing was minted.
    let before = tokens_in(&mut b, "acme/prod");
    let r = second.post("/api/enroll/dismiss", json!({ "request": request }));
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(host.outcome(&claim)["outcome"], "refused");
    assert_eq!(tokens_in(&mut b, "acme/prod"), before);
    assert!(!b.get("/apps").body.contains("worker"));
    assert!(
        web.records_of(SECOND)
            .iter()
            .any(|r| r["action"] == "enrol-dismiss"
                && r["target"].as_str().unwrap().starts_with("worker from"))
    );
    for login in [OWNER, SECOND] {
        assert!(!web.activity_of(login).contains("gvt1_"));
    }
}

// --------------------------------------------------------------- gv enroll

/// An application host: a machine with no owner key and no configuration.
struct Machine {
    home: tempfile::TempDir,
}

impl Machine {
    fn new() -> Machine {
        Machine {
            home: tempfile::tempdir().unwrap(),
        }
    }

    fn file(&self, name: &str) -> PathBuf {
        self.home.path().join(name)
    }

    /// `gv enroll` at `at`, in the background: it waits for a person.
    fn enroll(
        &self,
        at: &str,
        name: &str,
        out: &Path,
        replace: bool,
    ) -> std::thread::JoinHandle<Output> {
        let home = self.home.path().to_owned();
        let mut args = vec![
            "enroll".to_owned(),
            "--at".to_owned(),
            at.to_owned(),
            "--name".to_owned(),
            name.to_owned(),
            "--out".to_owned(),
            out.to_str().unwrap().to_owned(),
        ];
        if replace {
            args.push("--replace".to_owned());
        }
        std::thread::spawn(move || {
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            // Token mode is configured, and points nowhere: enrolment
            // needs neither a token nor an owner key.
            common::gv(
                &home,
                &home,
                &args,
                b"",
                &[
                    ("GV_TOKEN_FILE", "/nonexistent/token"),
                    ("GV_SERVER", "http://127.0.0.1:1"),
                ],
            )
        })
    }
}

/// Wait for `name`'s request to reach the Apps page; its id.
fn wait_for_request(b: &mut Browser, name: &str) -> String {
    let until = Instant::now() + Duration::from_secs(20);
    loop {
        let page = b.get("/apps").body;
        if page.contains(&format!(">{name}<")) {
            return waiting_request(b, name);
        }
        assert!(Instant::now() < until, "{name} never asked");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn texts(out: &Output) -> (String, String) {
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn gv_enroll_writes_a_token_file_a_service_reads_with() {
    let server = Server::start();
    let (gv, web, mut b) = enrolment(&server, quick());
    let machine = Machine::new();
    let at = format!("http://{}", web.enrol_addr());
    let out = machine.file("datawatch.gvt");

    let waiting = machine.enroll(&at, "datawatch", &out, false);
    let request = wait_for_request(&mut b, "datawatch");
    let page = b.get("/apps").body;
    let shown = page
        .split("data-code>")
        .nth(1)
        .unwrap()
        .split('<')
        .next()
        .unwrap()
        .to_owned();
    b.critical(
        "/api/enroll/approve",
        json!({ "request": request, "env": "acme/prod", "scope": "read", "only": "API_KEY", "ttl": "90d" }),
    );
    let done = waiting.join().unwrap();
    let (stdout, stderr) = texts(&done);
    assert!(done.status.success(), "{stderr}");

    // The host showed the code the page showed.
    assert!(stderr.contains(&shown), "{shown} is not in:\n{stderr}");
    // The file: private, and exactly the token.
    assert_eq!(mode(&out), 0o600);
    let token = std::fs::read_to_string(&out).unwrap();
    assert!(token.starts_with("gvt1_") && !token.contains(char::is_whitespace));
    assert!(galata_vault::keys::TokenKeys::parse(&token).is_ok());
    // No temporary file is left beside it.
    let beside: Vec<_> = std::fs::read_dir(machine.home.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.contains("enroll"))
        .collect();
    assert!(beside.is_empty(), "{beside:?}");
    // What it printed: where to use it and when it expires, never the token.
    assert!(
        stdout.contains(&server.url) && stdout.contains("expires"),
        "{stdout}"
    );
    assert!(stdout.contains("mode 0600"));
    assert!(!stdout.contains("gvt1_") && !stderr.contains("gvt1_"));

    // A service in token mode reads the named secret with it, and no other.
    let home = tempfile::tempdir().unwrap();
    let service = |args: &[&str]| {
        common::gv(
            home.path(),
            home.path(),
            args,
            b"",
            &[
                ("GV_SERVER", server.url.as_str()),
                ("GV_TOKEN_FILE", out.to_str().unwrap()),
            ],
        )
    };
    let read = service(&[
        "run",
        "--only",
        "API_KEY",
        "--",
        "sh",
        "-c",
        "printf %s \"$API_KEY\"",
    ]);
    assert!(
        read.status.success(),
        "{}",
        String::from_utf8_lossy(&read.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&read.stdout), "k-1");
    assert!(!service(&["get", "OTHER"]).status.success());

    // The host reported: the application is listed as in place.
    let page = b.get("/apps").body;
    assert!(page.contains("datawatch") && !page.contains("has not reported"));

    // The UI sealed or stopped changes nothing for the service.
    assert_eq!(b.post("/api/lock", json!({})).status, 200);
    assert!(service(&["get", "API_KEY"]).status.success());
    drop(web);
    assert!(service(&["get", "API_KEY"]).status.success());
    drop(gv);
}

#[test]
fn gv_enroll_replaces_the_token_in_its_file_only_with_a_new_one() {
    let server = Server::start();
    let (gv, web, mut b) = enrolment(&server, quick());
    let machine = Machine::new();
    let at = format!("http://{}", web.enrol_addr());
    let out = machine.file("app.gvt");

    let waiting = machine.enroll(&at, "app", &out, false);
    let request = wait_for_request(&mut b, "app");
    b.critical(
        "/api/enroll/approve",
        json!({ "request": request, "env": "acme/prod", "scope": "read" }),
    );
    assert!(waiting.join().unwrap().status.success());
    let first = std::fs::read_to_string(&out).unwrap();
    let generation = gv.generation("acme/prod");

    // Without --replace an existing file is refused before anything is
    // sent: no request reaches the page.
    let refused = machine.enroll(&at, "app", &out, false).join().unwrap();
    let (_, stderr) = texts(&refused);
    assert!(!refused.status.success());
    assert!(
        stderr.contains("already exists") && stderr.contains("nothing was sent"),
        "{stderr}"
    );
    assert!(!b.get("/apps").body.contains("data-request=\""));

    // A replacement that is dismissed leaves the file as it was.
    let waiting = machine.enroll(&at, "app", &out, true);
    let request = wait_for_request(&mut b, "app");
    assert!(
        b.get("/apps").body.contains("replaces token"),
        "the host said which token it holds"
    );
    assert_eq!(
        b.post("/api/enroll/dismiss", json!({ "request": request }))
            .status,
        200
    );
    let failed = waiting.join().unwrap();
    let (_, stderr) = texts(&failed);
    assert!(!failed.status.success());
    assert!(stderr.contains("dismissed"), "{stderr}");
    assert_eq!(std::fs::read_to_string(&out).unwrap(), first, "untouched");
    assert_eq!(reads(&server, &first, "API_KEY").as_deref(), Some("k-1"));

    // Approved as a replacement: a new token in the file, the old one
    // revoked once the host reported, and no rotation.
    let waiting = machine.enroll(&at, "app", &out, true);
    let request = wait_for_request(&mut b, "app");
    b.critical(
        "/api/enroll/approve",
        json!({ "request": request, "env": "acme/prod", "scope": "read", "replace": "on" }),
    );
    let done = waiting.join().unwrap();
    assert!(done.status.success(), "{}", texts(&done).1);
    let second = std::fs::read_to_string(&out).unwrap();
    assert_ne!(second, first);
    assert_eq!(mode(&out), 0o600);
    assert_eq!(reads(&server, &second, "API_KEY").as_deref(), Some("k-1"));
    assert_eq!(
        reads(&server, &first, "API_KEY"),
        None,
        "the old token is revoked"
    );
    assert_eq!(gv.generation("acme/prod"), generation);

    // A file that holds no token has nothing to replace: refused unsent.
    let other = machine.file("notes.txt");
    std::fs::write(&other, "not a token").unwrap();
    std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o600)).unwrap();
    let refused = machine.enroll(&at, "app", &other, true).join().unwrap();
    assert!(!refused.status.success());
    assert!(texts(&refused).1.contains("does not hold a token"));
    assert_eq!(std::fs::read_to_string(&other).unwrap(), "not a token");
}

#[test]
fn gv_enroll_fails_by_name_and_writes_nothing() {
    let server = Server::start();
    let mut timings = quick();
    timings.desk.lapse = Duration::from_secs(2);
    let (_gv, mut web, _b) = enrolment(&server, timings);
    let machine = Machine::new();
    let at = format!("http://{}", web.enrol_addr());
    let out = machine.file("app.gvt");
    let failed = |waiting: std::thread::JoinHandle<Output>, says: &str| {
        let done = waiting.join().unwrap();
        let (stdout, stderr) = texts(&done);
        assert!(!done.status.success(), "{says}: it succeeded");
        assert!(stderr.contains(says), "{says} is not in:\n{stderr}");
        assert!(!stdout.contains("gvt1_") && !stderr.contains("gvt1_"));
        assert!(!out.exists(), "{says}: a file was written");
    };

    // Nobody answers: the request lapses, and the host is told so.
    let waiting = machine.enroll(&at, "lapsing", &out, false);
    failed(waiting, "the request lapsed");
    assert!(web.refusals().iter().any(|r| r["action"] == "enrol-request"
        && r["target"] == "lapsing"
        && r["result"].as_str().unwrap().starts_with("lapsed")));

    // The service restarts while the host waits: the request is gone.
    web.stop();
    web.timings.desk.lapse = Duration::from_secs(30);
    web.start();
    let mut b2 = web.unsealed();
    let waiting = machine.enroll(&at, "restarted", &out, false);
    wait_for_request(&mut b2, "restarted");
    web.stop();
    web.start();
    failed(waiting, "no longer knows this request");

    // What is collected is not a token: named, not quoted, and not written.
    let fake = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let fake_at = format!("http://{}", fake.local_addr().unwrap());
    std::thread::spawn(move || {
        let mut public = String::new();
        for stream in fake.incoming() {
            let mut stream = stream.unwrap();
            let mut seen = Vec::new();
            let mut buf = [0u8; 4096];
            let (head, body) = loop {
                let n = stream.read(&mut buf).unwrap();
                seen.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&seen).into_owned();
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let len: usize = head
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(|v| v.trim().parse().unwrap())
                        })
                        .unwrap_or(0);
                    if body.len() >= len {
                        break (head.to_owned(), body.to_owned());
                    }
                }
                assert!(n > 0, "the request broke off");
            };
            let answer = if head.starts_with("POST /request") {
                let v: Value = serde_json::from_str(&body).unwrap();
                public = v["public"].as_str().unwrap().to_owned();
                json!({ "v": wire::MARKER, "id": "00", "collect_secret": "11", "expires_in": 60 })
            } else if head.starts_with("POST /collect") {
                let sealed = wire::seal(
                    &public,
                    &wire::Grant {
                        v: wire::MARKER.to_owned(),
                        token: "definitely-not-a-token-zzz".to_owned(),
                        server: "https://vault.example".to_owned(),
                        expires_at: 1,
                    },
                )
                .unwrap();
                json!({ "v": wire::MARKER, "outcome": "ready", "sealed": sealed })
            } else {
                json!({ "v": wire::MARKER, "ok": true })
            };
            let answer = answer.to_string();
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                answer.len()
            );
        }
    });
    let done = machine
        .enroll(&fake_at, "fooled", &out, false)
        .join()
        .unwrap();
    let (stdout, stderr) = texts(&done);
    assert!(!done.status.success());
    assert!(
        stderr.contains("is not a token; nothing was written"),
        "{stderr}"
    );
    assert!(
        !stderr.contains("definitely-not-a-token") && !stdout.contains("definitely-not-a-token")
    );
    assert!(!out.exists());

    // Something that is not an enrolment address says so.
    let done = machine
        .enroll(&server.url, "wrong-port", &out, false)
        .join()
        .unwrap();
    assert!(!done.status.success());
    assert!(
        texts(&done).1.contains("not an enrolment address"),
        "{}",
        texts(&done).1
    );
    assert!(!out.exists());
}

/// Status of a mixed project: each environment's header says whether it is
/// hybrid post-quantum or X25519, and rotating one from the interface makes
/// that one hybrid and says what the change does not cover.
#[test]
fn a_mixed_project_shows_which_environments_are_hybrid() {
    let server = Server::start();
    let gv = Gv::new(&server.url);
    let kit = gv.work.path().join("acme.gvkit");
    let old = |args: &[&str], stdin: &[u8]| {
        let out = common::gv(
            gv.home.path(),
            gv.work.path(),
            args,
            stdin,
            &[("GV_TEST_CLASSICAL_VAULTS", "1")],
        );
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    old(
        &[
            "init",
            "acme",
            "--server",
            &server.url,
            "--kit",
            kit.to_str().unwrap(),
        ],
        b"saved\n",
    );
    old(&["env", "add", "acme/dev"], b"");
    // An environment created now is hybrid from the start.
    gv.ok(&["env", "add", "acme/prod"], b"");
    gv.set("acme/dev", "API_KEY", "v1");
    let recovery = std::fs::read_to_string(kit).unwrap();

    let web = Web::new(&server.url, quick());
    let mut b = web.unsealed();
    b.add_kit(&recovery);
    const OLD: &str = "X25519, not post-quantum";
    const NEW: &str = "hybrid post-quantum";
    let head = |b: &mut Browser, env: &str| b.get(&format!("/e/{env}/tokens")).body;
    let page = head(&mut b, "acme/dev");
    assert!(page.contains(OLD) && !page.contains(NEW), "{page}");
    assert!(head(&mut b, "acme/prod").contains(NEW));
    assert!(head(&mut b, "acme").contains(OLD));

    let done = b.critical("/api/rotate", json!({ "env": "acme/dev" }));
    let message = done["message"].as_str().unwrap();
    assert!(
        message.contains("generation 2") && message.contains("now hybrid post-quantum"),
        "{message}"
    );
    let page = head(&mut b, "acme/dev");
    assert!(page.contains(NEW) && !page.contains(OLD), "{page}");
    assert!(head(&mut b, "acme").contains(OLD));
    assert_eq!(gv.get("acme/dev", "API_KEY"), "v1");
}
