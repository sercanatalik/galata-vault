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
use galata_vault::server::journal::FileJournal;
use galata_vault::server::{AppState, ServerConfig, SystemClock, router};
use galata_vault::web::config::WebConfig;
use galata_vault::web::{Limits, Timings, WebHandle, WebOptions};
use gv_adversary::{Adversary, Matcher};
use serde_json::{Value, json};

#[path = "cli_common/mod.rs"]
mod common;

const HOST: &str = "vault.test-tailnet.ts.net:8443";
const ORIGIN: &str = "https://vault.test-tailnet.ts.net:8443";
const OWNER: &str = "owner@example.com";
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
        reveal: Duration::from_secs(10),
        throttle_unit: Duration::from_millis(30),
        limits: Limits::default(),
    }
}

/// The host: a data directory and a running `gv-web`.
struct Web {
    handle: Option<WebHandle>,
    base: String,
    data: PathBuf,
    server: String,
    timings: Timings,
    _dir: tempfile::TempDir,
}

impl Web {
    fn config(data: &Path, server: &str) -> WebConfig {
        WebConfig::parse(
            &format!(
                "listen = \"127.0.0.1:0\"\norigin = \"{ORIGIN}\"\nallow = [\"{OWNER}\"]\n\
                 data_dir = \"{}\"\nserver = \"{server}\"\n",
                data.display()
            ),
            Path::new("web.toml"),
        )
        .unwrap()
    }

    /// A host that has not run `gv-web init`.
    fn bare(server: &str, timings: Timings) -> Web {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let mut web = Web {
            handle: None,
            base: String::new(),
            data,
            server: server.to_owned(),
            timings,
            _dir: dir,
        };
        web.start();
        web
    }

    /// A host after `gv-web init`.
    fn new(server: &str, timings: Timings) -> Web {
        let mut web = Web::bare(server, timings);
        web.stop();
        web.init(PASSPHRASE);
        web.start();
        web
    }

    fn init(&self, passphrase: &'static str) {
        galata_vault::web::init(
            &Web::config(&self.data, &self.server),
            true,
            FACTOR,
            &mut |_| Ok(passphrase.to_owned()),
        )
        .unwrap();
    }

    fn start(&mut self) {
        let handle = galata_vault::web::start(WebOptions {
            config: Web::config(&self.data, &self.server),
            timings: self.timings,
            work_factor: FACTOR,
        })
        .unwrap();
        assert!(handle.addr.ip().is_loopback());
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

    fn activity(&self) -> String {
        std::fs::read_to_string(self.data.join("activity.log")).unwrap_or_default()
    }

    /// Activity records, oldest first.
    fn records(&self) -> Vec<Value> {
        self.activity()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    fn browser(&self) -> Browser {
        Browser {
            base: self.base.clone(),
            login: Some(OWNER.to_owned()),
            device: DEVICE.to_owned(),
            cookie: None,
            seen: Vec::new(),
        }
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

    let refusals: Vec<Value> = web
        .records()
        .into_iter()
        .filter(|r| r["action"] == "refused-identity")
        .collect();
    assert!(refusals.len() >= 6);
    assert!(refusals.iter().any(|r| r["login"] == "guest@example.com"
        && r["device"] == "100.64.0.99"
        && r["result"] == "refused"));
    assert!(refusals.iter().any(|r| r["login"] == "-"));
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

    // Before `gv-web init`: no passphrase form, and nothing to unseal.
    let mut b = web.browser();
    let r = b.get("/");
    assert_eq!(r.status, 200);
    assert!(r.body.contains("gv-web init") && r.body.contains("not initialised"));
    assert!(!r.body.contains("<form") && !r.body.contains("type=\"password\""));
    let r = b.unlock(PASSPHRASE);
    assert_eq!(r.status, 409, "{}", r.body);
    assert!(b.cookie.is_none());
    assert_eq!(b.get("/projects").status, 401);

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

    // A second browser unseals: the first session ends, and what it was
    // waiting for is cancelled.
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
    let mut b = web.unsealed();
    let deadline = Instant::now() + Duration::from_secs(6);
    let mut answered = 0;
    while Instant::now() < deadline {
        match b.get("/api/ping").status {
            200 => answered += 1,
            401 => break,
            other => panic!("ping answered {other}"),
        }
        std::thread::sleep(Duration::from_millis(100));
    }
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
    assert!(!log.contains("db.internal") && !log.contains("6432"));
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
    let sealed = std::fs::read(web.data.join("keys.age")).unwrap();
    let text = String::from_utf8_lossy(&sealed);
    assert!(text.starts_with("age-encryption.org/v1"));
    assert!(!text.contains("gvk1_") && !text.contains("node:acme"));
    for entry in std::fs::read_dir(&web.data).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() {
            let bytes = std::fs::read(&path).unwrap();
            assert!(
                !String::from_utf8_lossy(&bytes).contains("gvk1_"),
                "{} holds a key in the clear",
                path.display()
            );
        }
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
            "/api/revoke",
            "/api/rotate",
            "/api/set",
        ],
        "the pages offer exactly these, plus the kit upload"
    );
    assert!(pages.contains("data-kit-form"));
    for control in [
        "rekey\"",
        "/api/kit",
        "/api/export",
        "/api/init",
        "/api/project",
        "download=\"",
    ] {
        assert!(!pages.contains(control), "a page offers {control}");
    }
    assert!(!pages.contains("gvk1_"));

    // And nothing answers at the paths such an action would have.
    for path in [
        "/api/kit/export",
        "/api/key/export",
        "/api/export",
        "/api/init",
        "/api/project/create",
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
    galata_vault::web::init(&config(None), true, FACTOR, &mut |_| {
        Ok(PASSPHRASE.to_owned())
    })
    .unwrap();
    let start = |connect: Option<&str>| {
        galata_vault::web::start(WebOptions {
            config: config(connect),
            timings: quick(),
            work_factor: FACTOR,
        })
        .unwrap()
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
