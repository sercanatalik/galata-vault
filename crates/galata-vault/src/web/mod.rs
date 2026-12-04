//! `gv-web`: the vault in a browser, for one always-on host on a tailnet.
//!
//! It is `gv ui` with the four things a hosted UI cannot have replaced.
//! `gv ui` listens on loopback for the person at the keyboard; this listens
//! on loopback for `tailscale serve`, and admits only allow-listed Tailscale
//! identities. `gv ui` reads keys from the OS keychain; this keeps each
//! login's in one file sealed under that login's passphrase ([`sealed`]),
//! in a directory of its own ([`config::LoginDir`]), and holds them in
//! memory only while that login's session has unsealed it. `gv ui` waits for `y` in its
//! terminal before a critical operation; this asks for the passphrase again
//! (`stepup`). `gv ui` copies through the machine's clipboard and can save
//! a token to a path; here both happen in the browser, because the host's
//! clipboard and filesystem are not the viewer's.
//!
//! What that changes: while unsealed, this process can decrypt, and so can
//! whoever has root on its host. `gv-server` still cannot, and still links
//! none of this (`scripts/check-linkage.sh`).

mod activity;
mod app;
mod apps;
pub mod config;
mod enroll;
mod front;
mod pages;
pub mod sealed;
mod stepup;
mod throttle;

use std::io::IsTerminal;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::Duration;

use anyhow::{Context as _, bail};
use zeroize::Zeroizing;

use crate::browser::http::{self, Resp};
use config::{DataDir, LoginDir, WebConfig};
pub use enroll::DeskLimits;
use front::Door;
pub use front::Limits;
use sealed::{SealedStore, check_new_passphrase};

/// How long things last. The defaults are the spec's; tests shorten them.
#[derive(Debug, Clone, Copy)]
pub struct Timings {
    /// A session with no request seals after this.
    pub idle: Duration,
    /// A step-up nobody answers is cancelled after this.
    pub stepup_lapse: Duration,
    /// A minted token nobody collects is dropped after this.
    pub handover_lapse: Duration,
    /// A new project's key and kit are dropped after this, if its kit was
    /// not confirmed stored: time to put a file in a password manager.
    pub kit_lapse: Duration,
    /// The page hides a revealed value after this.
    pub reveal: Duration,
    /// The wait after the first wrong passphrase; it doubles from there.
    pub throttle_unit: Duration,
    /// How long a client may take to send a request.
    pub limits: Limits,
    /// How many enrolment requests may wait, and for how long.
    pub desk: DeskLimits,
}

impl Default for Timings {
    fn default() -> Timings {
        Timings {
            idle: Duration::from_secs(15 * 60),
            stepup_lapse: Duration::from_secs(120),
            handover_lapse: Duration::from_secs(120),
            kit_lapse: Duration::from_secs(600),
            reveal: Duration::from_secs(10),
            throttle_unit: Duration::from_secs(1),
            limits: Limits::default(),
            desk: DeskLimits::default(),
        }
    }
}

/// How [`start`] runs the service.
pub struct WebOptions {
    pub config: WebConfig,
    pub timings: Timings,
    /// scrypt's work factor for the sealed store. [`sealed::WORK_FACTOR`],
    /// except in tests.
    pub work_factor: u8,
}

impl WebOptions {
    pub fn new(config: WebConfig) -> WebOptions {
        WebOptions {
            config,
            timings: Timings::default(),
            work_factor: sealed::WORK_FACTOR,
        }
    }
}

/// A running `gv-web`. Dropping it stops the service and seals the keys.
pub struct WebHandle {
    /// Where it listens: always loopback.
    pub addr: SocketAddr,
    /// Where the enrolment listener listens, when enrolment is on.
    pub enroll_addr: Option<SocketAddr>,
    stop: Arc<AtomicBool>,
    front_stop: tokio::sync::watch::Sender<bool>,
    owner: Option<JoinHandle<()>>,
    front: Option<JoinHandle<()>>,
}

impl WebHandle {
    /// Seal, stop serving, and wait for both threads.
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.owner.take() {
            let _ = t.join();
        }
        let _ = self.front_stop.send(true);
        if let Some(t) = self.front.take() {
            let _ = t.join();
        }
    }
}

impl Drop for WebHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// The tower mark, as the tab's icon.
pub(crate) const FAVICON: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><circle cx="32" cy="4.2" r="1.6" fill="#0E5E68"/><path fill="#0E5E68" fill-rule="evenodd" d="M32 6.5L46.5 25.5H44.5V34H42V56H46V60H18V56H22V34H19.5V25.5H17.5ZM24.2 32V29.4A1.8 1.8 0 0 1 27.8 29.4V32ZM30.2 32V29.4A1.8 1.8 0 0 1 33.8 29.4V32ZM36.2 32V29.4A1.8 1.8 0 0 1 39.8 29.4V32ZM30.8 42V38.6A1.2 1.2 0 0 1 33.2 38.6V42ZM29.6 47.5A2.4 2.4 0 0 1 34.4 47.5A2.4 2.4 0 0 1 33.38 49.47L34.3 55H29.7L30.62 49.47A2.4 2.4 0 0 1 29.6 47.5Z"/></svg>"##;

/// The hosted shell's assets: its own script and its additions to the
/// stylesheet, over what both shells share.
pub(crate) fn asset(name: &str) -> Resp {
    match name {
        "app.js" => Resp::bytes(
            200,
            "text/javascript; charset=utf-8",
            include_bytes!("assets/hosted.js").to_vec(),
        ),
        "app.css" => Resp::bytes(
            200,
            "text/css; charset=utf-8",
            concat!(
                include_str!("../browser/assets/app.css"),
                include_str!("assets/hosted.css")
            )
            .as_bytes()
            .to_vec(),
        ),
        other => http::asset(other),
    }
}

/// Start `gv-web`: check the configuration, open and lock the data
/// directory, listen, and serve on two threads (the HTTP front, and the one
/// that holds the keys). It starts sealed, whatever it was before.
pub fn start(opts: WebOptions) -> anyhow::Result<WebHandle> {
    let WebOptions {
        config,
        timings,
        work_factor,
    } = opts;
    config.validate()?;
    let data = DataDir::open(&config.data_dir).map_err(anyhow::Error::msg)?;
    if config::earlier_layout(data.path()) {
        // One store for the whole host: it has no login to belong to until
        // the operator says which.
        bail!("{}", config::earlier_layout_message(data.path()));
    }
    let listener = std::net::TcpListener::bind(config.listen)
        .with_context(|| format!("binding {}", config.listen))?;
    listener.set_nonblocking(true)?;
    let addr = listener.local_addr()?;
    if !addr.ip().is_loopback() {
        // `validate` already refused this; the address actually bound is
        // checked too, because it is the one that matters.
        bail!("{addr} is not a loopback address");
    }
    // The enrolment listener: only when enrolment is configured.
    let enroll = match config.enroll_host() {
        Some(_) => {
            let l = std::net::TcpListener::bind(config.enroll_listen)
                .with_context(|| format!("binding {}", config.enroll_listen))?;
            l.set_nonblocking(true)?;
            let at = l.local_addr()?;
            if !at.ip().is_loopback() {
                bail!("{at} is not a loopback address");
            }
            Some((l, at))
        }
        None => None,
    };
    let enroll_addr = enroll.as_ref().map(|(_, at)| *at);

    let stop = Arc::new(AtomicBool::new(false));
    let (jobs_tx, jobs_rx) = mpsc::channel();
    let (front_stop, front_stopped) = tokio::sync::watch::channel(false);
    let limits = timings.limits;

    let flag = stop.clone();
    let owner = std::thread::Builder::new()
        .name("gv-web-owner".into())
        .spawn(move || {
            // The keys never leave this thread; the directory's lock is
            // held for as long as it runs.
            let _data = data;
            app::App::new(config, work_factor, timings, jobs_rx, flag).run();
        })?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("gv-web-front")
        .enable_all()
        .build()
        .context("starting the HTTP front")?;
    let front = std::thread::Builder::new()
        .name("gv-web-front".into())
        .spawn(move || {
            runtime.block_on(async move {
                if let Some((l, _)) = enroll {
                    let (jobs, stopped) = (jobs_tx.clone(), front_stopped.clone());
                    match tokio::net::TcpListener::from_std(l) {
                        Ok(l) => {
                            tokio::spawn(front::serve(l, jobs, limits, stopped, Door::Enroll));
                        }
                        Err(e) => eprintln!("gv-web: the enrolment listener failed: {e}"),
                    }
                }
                match tokio::net::TcpListener::from_std(listener) {
                    Ok(listener) => {
                        front::serve(listener, jobs_tx, limits, front_stopped, Door::Ui).await;
                    }
                    Err(e) => eprintln!("gv-web: the listener failed: {e}"),
                }
            });
        })?;
    Ok(WebHandle {
        addr,
        enroll_addr,
        stop,
        front_stop,
        owner: Some(owner),
        front: Some(front),
    })
}

/// Create `login`'s keyring and set its first passphrase: `gv-web init
/// --login <login>`.
///
/// At a terminal on the host. The login can also create its own keyring in
/// the browser; this is for an operator who wants it to exist before the
/// login first arrives. Neither replaces a keyring that exists. `prompt`
/// reads one line without echo.
pub fn init(
    config: &WebConfig,
    login: &str,
    terminal: bool,
    work_factor: u8,
    prompt: &mut dyn FnMut(&str) -> std::io::Result<String>,
) -> anyhow::Result<PathBuf> {
    if !terminal {
        bail!(
            "gv-web init needs a terminal: the passphrase is typed on the host, and never \
             piped in. Nothing was written"
        );
    }
    if !config.allows(login) {
        bail!(
            "{login} is not on `allow`, so it could never open a keyring here. Add it to \
             `allow` first. Nothing was written"
        );
    }
    let data = DataDir::open(&config.data_dir).map_err(anyhow::Error::msg)?;
    if config::earlier_layout(data.path()) {
        bail!("{}", config::earlier_layout_message(data.path()));
    }
    let found = LoginDir::find(data.path(), login).map_err(anyhow::Error::msg)?;
    if let Some(dir) = &found {
        let sealed = SealedStore::with_work_factor(dir.path(), work_factor);
        if sealed.exists() {
            bail!(
                "{} already exists, and it is not overwritten: it may hold keys. To change its \
                 passphrase, unlock the UI and use the keys page. To start over, delete the \
                 file yourself; the keys are still in the kits they came from",
                sealed.path().display()
            );
        }
    }
    let first = Zeroizing::new(prompt("passphrase: ").context("reading the passphrase")?);
    check_new_passphrase(&first).map_err(anyhow::Error::msg)?;
    let again = Zeroizing::new(prompt("passphrase, again: ").context("reading the passphrase")?);
    if *first != *again {
        bail!("the two passphrases differ; nothing was written");
    }
    let dir = LoginDir::create(data.path(), login).map_err(anyhow::Error::msg)?;
    let sealed = SealedStore::with_work_factor(dir.path(), work_factor);
    sealed.create(&first).map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(sealed.path().to_owned())
}

/// The files of the earlier layout, where one keyring served the whole
/// host. They move together or not at all.
const EARLIER: [&str; 5] = [
    sealed::FILE,
    "state.toml",
    "config.toml",
    throttle::FILE,
    activity::FILE,
];

/// Carry a data directory from before keyrings were per login over to
/// `login`: `gv-web adopt --login <login>`.
///
/// The sealed store, the owner's state, the throttle and the activity log
/// are renamed into the login's directory. Nothing is decrypted or
/// re-encrypted, so the same passphrase unseals it afterwards. `Ok(None)`
/// when there is nothing to carry over.
pub fn adopt(config: &WebConfig, login: &str) -> anyhow::Result<Option<PathBuf>> {
    if !config.allows(login) {
        bail!(
            "{login} is not on `allow`, so it could never open the keyring. Add it to `allow` \
             first. Nothing was moved"
        );
    }
    let data = DataDir::open(&config.data_dir).map_err(anyhow::Error::msg)?;
    if !config::earlier_layout(data.path()) {
        return Ok(None);
    }
    let existing = LoginDir::find(data.path(), login).map_err(anyhow::Error::msg)?;
    if let Some(dir) = &existing
        && let Some(name) = EARLIER.iter().find(|n| dir.path().join(n).exists())
    {
        bail!(
            "{login} already has {}, which is not overwritten. Nothing was moved",
            dir.path().join(name).display()
        );
    }
    let dir = LoginDir::create(data.path(), login).map_err(anyhow::Error::msg)?;
    // The sealed store goes last: until it has moved, the directory is
    // still in the earlier layout, and a run that stopped half-way is
    // finished by running this again.
    for name in EARLIER.iter().rev() {
        let (from, to) = (data.path().join(name), dir.path().join(name));
        match std::fs::rename(&from, &to) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => bail!("moving {} to {}: {e}", from.display(), to.display()),
        }
    }
    Ok(Some(dir.path().to_owned()))
}

/// What `gv-web check` found: one line per thing checked, and whether every
/// one of them passed. It starts nothing and creates nothing.
pub fn check(path: &Path, work_factor: u8) -> (Vec<String>, bool) {
    let mut lines = Vec::new();
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) => {
            return (
                vec![format!(
                    "config      FAILED: cannot read {}: {e}",
                    path.display()
                )],
                false,
            );
        }
    };
    let config: WebConfig = match toml::from_str(&text) {
        Ok(c) => c,
        Err(e) => {
            return (
                vec![format!("config      FAILED: {}: {e}", path.display())],
                false,
            );
        }
    };
    let mut ok = true;
    let problems = config.problems();
    if problems.is_empty() {
        lines.push(format!("config      ok: {}", path.display()));
        lines.push(format!("listen      ok: {} (loopback)", config.listen));
        lines.push(format!("origin      ok: {}", config.origin));
        lines.push(format!("allow       ok: {} login(s)", config.allow.len()));
        lines.push(match &config.server_connect {
            Some(connect) => format!("server      ok: {}, dialled at {connect}", config.server),
            None => format!("server      ok: {}", config.server),
        });
        lines.push(match &config.enroll_origin {
            Some(origin) => format!(
                "enrolment   ok: {origin}, listening on {} (loopback)",
                config.enroll_listen
            ),
            None => {
                "enrolment   off: set enroll_origin to accept `gv enroll` from application hosts"
                    .to_owned()
            }
        });
    } else {
        ok = false;
        for p in problems {
            lines.push(format!("config      FAILED: {p}"));
        }
    }
    match data_dir_state(&config.data_dir) {
        Ok(state) => lines.push(format!("data_dir    ok: {state}")),
        Err(e) => {
            ok = false;
            lines.push(format!("data_dir    FAILED: {e}"));
        }
    }
    if ok {
        // Only for a configuration that would start: it takes about as long
        // as an unlock, and as much memory.
        match sealed::measure(work_factor) {
            Ok(took) => lines.push(format!(
                "scrypt      ok: a passphrase check takes {:.1} s here (work factor {work_factor}, {} MiB)",
                took.as_secs_f64(),
                (1u64 << work_factor) / 1024
            )),
            Err(e) => {
                ok = false;
                lines.push(format!(
                    "scrypt      FAILED: this host could not run a passphrase check at work factor {work_factor}: {e}"
                ));
            }
        }
    }
    if config::earlier_layout(&config.data_dir) {
        ok = false;
        lines.push(format!(
            "keyrings    FAILED: {}",
            config::earlier_layout_message(&config.data_dir)
        ));
        return (lines, ok);
    }
    for login in &config.allow {
        lines.push(match LoginDir::find(&config.data_dir, login) {
            Ok(Some(dir)) if SealedStore::new(dir.path()).exists() => {
                format!("keyring     ok: {login} has one; the service starts sealed")
            }
            Ok(_) => format!(
                "keyring     none yet: {login} creates its own in the browser, or run `gv-web init --login {login}`"
            ),
            Err(e) => {
                ok = false;
                format!("keyring     FAILED: {login}: {e}")
            }
        });
    }
    (lines, ok)
}

/// The data directory as it is, without creating it.
fn data_dir_state(dir: &Path) -> Result<String, String> {
    match std::fs::metadata(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(format!(
            "{} does not exist yet; it is created with mode 0700",
            dir.display()
        )),
        Err(e) => Err(format!("cannot read {}: {e}", dir.display())),
        Ok(_) => config::prepare(dir).map(|()| format!("{} (mode 0700)", dir.display())),
    }
}

/// A systemd unit that runs `bin --config config` as the user `gv-web`.
pub fn service_definition(bin: &Path, config_path: &Path, config: &WebConfig) -> String {
    let quote = |p: &Path| {
        let s = p.display().to_string();
        if s.contains([' ', '"', '\\']) {
            format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
        } else {
            s
        }
    };
    format!(
        "# galata-vault hosted UI, as a systemd service. Install and start:\n\
         #   gv-web --print-service systemd --config {config} | sudo tee /etc/systemd/system/gv-web.service\n\
         #   sudo systemctl daemon-reload && sudo systemctl enable --now gv-web\n\
         # It starts sealed: someone on the allow-list unseals it in a browser.\n\
         [Unit]\n\
         Description=galata-vault hosted UI (gv-web)\n\
         After=network-online.target tailscaled.service\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         User=gv-web\n\
         ExecStart={bin} --config {config}\n\
         Restart=on-failure\n\
         # The unsealed keys are in this process's memory: no core dumps, no\n\
         # new privileges, and nothing writable but the data directory.\n\
         LimitCORE=0\n\
         NoNewPrivileges=true\n\
         ProtectSystem=strict\n\
         ProtectHome=true\n\
         PrivateTmp=true\n\
         ReadWritePaths={data}\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        bin = quote(bin),
        config = quote(config_path),
        data = quote(&config.data_dir),
    )
}

const USAGE: &str = "usage: gv-web [--config <path>]              serve (or set GV_WEB_CONFIG)\n       \
                     gv-web check [--config <path>]        validate the configuration and exit\n       \
                     gv-web init --login <login> [--config <path>]\n       \
                     \x20                                     create that login's keyring, at this terminal\n       \
                     gv-web adopt --login <login> [--config <path>]\n       \
                     \x20                                     carry a single-keyring data directory over to that login\n       \
                     gv-web --print-service systemd [--config <path>]\n\n\
                     gv-web serves plain HTTP on loopback only. Put `tailscale serve` in front of it;\n\
                     never Funnel. See docs/hosted-ui.md.";

#[derive(Debug, PartialEq, Eq)]
enum Mode {
    Serve,
    Check,
    Init(String),
    Adopt(String),
    PrintService,
}

fn parse_args(args: &[String]) -> Result<(Mode, PathBuf), String> {
    let mut mode = Mode::Serve;
    let mut path = None;
    let mut login = None;
    let mut rest = args.iter().map(String::as_str);
    let mut first = true;
    while let Some(arg) = rest.next() {
        match arg {
            "check" if first => mode = Mode::Check,
            "init" if first => mode = Mode::Init(String::new()),
            "adopt" if first => mode = Mode::Adopt(String::new()),
            "--login" => {
                login = Some(rest.next().ok_or(USAGE)?.to_owned());
            }
            "--config" => {
                path = Some(PathBuf::from(rest.next().ok_or(USAGE)?));
            }
            "--print-service" => match rest.next() {
                Some("systemd") => mode = Mode::PrintService,
                _ => return Err("--print-service takes `systemd`".into()),
            },
            _ => return Err(USAGE.into()),
        }
        first = false;
    }
    // A keyring is always somebody's: the two commands that make or move
    // one say whose, and nothing else takes a login.
    let mode = match (mode, login) {
        (Mode::Init(_), Some(l)) if !l.is_empty() => Mode::Init(l),
        (Mode::Adopt(_), Some(l)) if !l.is_empty() => Mode::Adopt(l),
        (Mode::Init(_), _) => {
            return Err(
                "gv-web init takes --login <login>: the login whose keyring it creates".into(),
            );
        }
        (Mode::Adopt(_), _) => {
            return Err(
                "gv-web adopt takes --login <login>: the login the existing keyring belongs to"
                    .into(),
            );
        }
        (_, Some(_)) => return Err(USAGE.into()),
        (mode, None) => mode,
    };
    let path = path
        .or_else(|| std::env::var_os("GV_WEB_CONFIG").map(PathBuf::from))
        .ok_or(USAGE)?;
    Ok((mode, path))
}

/// SIGINT or SIGTERM (what systemd sends to stop a service).
async fn shutdown() {
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        () = terminate => {}
    }
}

fn run(args: &[String]) -> anyhow::Result<ExitCode> {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }
    if args.iter().any(|a| a == "--version") {
        println!("gv-web {}", env!("CARGO_PKG_VERSION"));
        return Ok(ExitCode::SUCCESS);
    }
    let (mode, path) = parse_args(args).map_err(anyhow::Error::msg)?;
    match mode {
        Mode::Check => {
            let (lines, ok) = check(&path, sealed::WORK_FACTOR);
            for line in lines {
                println!("{line}");
            }
            Ok(if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
        Mode::Init(login) => {
            let config = WebConfig::load(&path)?;
            let terminal = std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
            let at = init(
                &config,
                &login,
                terminal,
                sealed::WORK_FACTOR,
                &mut |label| rpassword::prompt_password(label),
            )?;
            println!(
                "keyring created for {login}: {}\nit is empty. Start gv-web, unseal it in a browser as {login}, and add a kit on the keys page.\nThere is no reset: a lost passphrase loses this file, not the vaults, which are still reachable with their kits.",
                at.display()
            );
            Ok(ExitCode::SUCCESS)
        }
        Mode::Adopt(login) => {
            let config = WebConfig::load(&path)?;
            match adopt(&config, &login)? {
                Some(at) => println!(
                    "carried over to {login}: {}\nnothing was re-encrypted: the same passphrase unseals it. Start gv-web.",
                    at.display()
                ),
                None => println!(
                    "nothing to carry over: {} holds no keyring from before each login had its own",
                    config.data_dir.display()
                ),
            }
            Ok(ExitCode::SUCCESS)
        }
        Mode::PrintService => {
            let config = WebConfig::load(&path)?;
            let bin = std::env::current_exe().context("locating this binary")?;
            let path = std::fs::canonicalize(&path).unwrap_or(path);
            print!("{}", service_definition(&bin, &path, &config));
            Ok(ExitCode::SUCCESS)
        }
        Mode::Serve => {
            let config = WebConfig::load(&path)?;
            // The unsealed keys live in this process: no core dumps.
            if let Err(e) = rlimit::setrlimit(rlimit::Resource::CORE, 0, 0) {
                eprintln!("gv-web: warning: could not disable core dumps: {e}");
            }
            let (origin, allowed) = (config.origin.clone(), config.allow.len());
            let mut handle = start(WebOptions::new(config))?;
            // Never a header, a body or an address: only what was configured.
            eprintln!(
                "gv-web listening on {} for {origin} · {allowed} login(s) allowed · sealed",
                handle.addr
            );
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .context("waiting for a signal")?;
            runtime.block_on(shutdown());
            handle.stop();
            eprintln!("gv-web stopped: the keys are sealed");
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// The `gv-web` binary.
pub fn main(args: &[String]) -> ExitCode {
    match run(args) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("gv-web: {e:#}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FACTOR: u8 = 4;
    const OWNER: &str = "owner@example.com";

    fn ring(c: &WebConfig, login: &str) -> SealedStore {
        SealedStore::with_work_factor(&LoginDir::path_for(&c.data_dir, login), FACTOR)
    }

    fn config(dir: &Path) -> WebConfig {
        WebConfig::parse(
            &format!(
                "origin = \"https://vault.example.ts.net\"\nallow = [\"owner@example.com\"]\n\
                 data_dir = \"{}\"\nserver = \"https://vault.example.ts.net\"\n",
                dir.display()
            ),
            Path::new("web.toml"),
        )
        .unwrap()
    }

    fn answers(lines: &'static [&'static str]) -> impl FnMut(&str) -> std::io::Result<String> {
        let mut it = lines.iter();
        move |_| Ok(it.next().copied().unwrap_or("").to_owned())
    }

    #[test]
    fn init_needs_a_terminal_and_writes_nothing_without_one() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("data");
        let c = config(&dir);
        let err = init(
            &c,
            OWNER,
            false,
            FACTOR,
            &mut answers(&["a long passphrase", "a long passphrase"]),
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("terminal") && err.contains("Nothing was written"),
            "{err}"
        );
        assert!(!dir.exists(), "not even the directory");
    }

    #[test]
    fn init_creates_an_empty_store_once() {
        let tmp = tempfile::tempdir().unwrap();
        let c = config(&tmp.path().join("data"));

        let err = init(&c, OWNER, true, FACTOR, &mut answers(&["short", "short"]))
            .unwrap_err()
            .to_string();
        assert!(err.contains("at least"), "{err}");
        let err = init(
            &c,
            OWNER,
            true,
            FACTOR,
            &mut answers(&["a long passphrase", "a long passphrasf"]),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("differ"), "{err}");
        let sealed = ring(&c, OWNER);
        assert!(!sealed.exists());
        assert!(
            !c.data_dir.join(config::USERS).exists(),
            "a refused init leaves no directory behind"
        );

        let at = init(
            &c,
            OWNER,
            true,
            FACTOR,
            &mut answers(&["a long passphrase", "a long passphrase"]),
        )
        .unwrap();
        assert_eq!(at, sealed.path());
        assert!(
            sealed
                .unseal("a long passphrase")
                .unwrap()
                .names()
                .is_empty()
        );

        // A second init does not replace it, whatever passphrase it gives.
        let err = init(
            &c,
            OWNER,
            true,
            FACTOR,
            &mut answers(&["another passphrase", "another passphrase"]),
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("already exists") && err.contains("not overwritten"),
            "{err}"
        );
        sealed.unseal("a long passphrase").unwrap();

        // A login that could never open it gets none, and is told why.
        let err = init(
            &c,
            "guest@example.com",
            true,
            FACTOR,
            &mut answers(&["a long passphrase", "a long passphrase"]),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("not on `allow`"), "{err}");
        assert!(!ring(&c, "guest@example.com").exists());
    }

    /// A data directory as the release before this one left it.
    fn earlier(dir: &Path, passphrase: &str) {
        config::prepare(dir).unwrap();
        SealedStore::with_work_factor(dir, FACTOR)
            .create(passphrase)
            .unwrap();
        std::fs::write(dir.join("state.toml"), "# state\n").unwrap();
        std::fs::write(dir.join("config.toml"), "# config\n").unwrap();
        std::fs::write(dir.join("throttle"), "0 0\n").unwrap();
        std::fs::write(dir.join("activity.log"), "{}\n").unwrap();
    }

    #[test]
    fn adopt_carries_the_earlier_layout_over_to_one_login_once() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("data");
        let c = config(&dir);
        earlier(&dir, "a long passphrase");
        let before = std::fs::read(dir.join("keys.age")).unwrap();

        // A login that is not allowed is refused, and nothing moves.
        let err = adopt(&c, "guest@example.com").unwrap_err().to_string();
        assert!(
            err.contains("not on `allow`") && err.contains("Nothing was moved"),
            "{err}"
        );
        assert!(dir.join("keys.age").exists());

        let at = adopt(&c, OWNER).unwrap().unwrap();
        assert_eq!(at, LoginDir::path_for(&dir, OWNER));
        for name in EARLIER {
            assert!(!dir.join(name).exists(), "{name} left behind");
            assert!(at.join(name).exists(), "{name} not carried over");
        }
        // The same bytes: nothing was re-encrypted, so the same passphrase
        // opens it.
        assert_eq!(std::fs::read(at.join("keys.age")).unwrap(), before);
        ring(&c, OWNER).unseal("a long passphrase").unwrap();
        assert_eq!(
            std::fs::read_to_string(at.join("state.toml")).unwrap(),
            "# state\n"
        );

        // A second run finds nothing to do and changes nothing.
        assert_eq!(adopt(&c, OWNER).unwrap(), None);
        assert_eq!(std::fs::read(at.join("keys.age")).unwrap(), before);
    }

    #[test]
    fn adopt_does_not_overwrite_a_keyring_the_login_already_has() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("data");
        let c = config(&dir);
        init(
            &c,
            OWNER,
            true,
            FACTOR,
            &mut answers(&["the newer passphrase", "the newer passphrase"]),
        )
        .unwrap();
        earlier(&dir, "a long passphrase");
        let err = adopt(&c, OWNER).unwrap_err().to_string();
        assert!(
            err.contains("not overwritten") && err.contains("Nothing was moved"),
            "{err}"
        );
        assert!(dir.join("keys.age").exists());
        ring(&c, OWNER).unseal("the newer passphrase").unwrap();
    }

    #[test]
    fn the_earlier_layout_is_refused_until_it_is_carried_over() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("data");
        let mut c = config(&dir);
        c.listen = "127.0.0.1:0".parse().unwrap();
        earlier(&dir, "a long passphrase");
        let listing = |d: &Path| {
            let mut names: Vec<String> = std::fs::read_dir(d)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .filter(|n| n != "lock")
                .collect();
            names.sort();
            names
        };
        let before = listing(&dir);

        let mut opts = WebOptions::new(c.clone());
        opts.work_factor = FACTOR;
        let err = match start(opts) {
            Ok(_) => panic!("it served the earlier layout"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("gv-web adopt --login"), "{err}");
        assert_eq!(listing(&dir), before, "nothing was changed");

        // `init` does not start a second keyring beside it either.
        let err = init(
            &c,
            OWNER,
            true,
            FACTOR,
            &mut answers(&["a long passphrase", "a long passphrase"]),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("gv-web adopt --login"), "{err}");

        let path = tmp.path().join("web.toml");
        std::fs::write(
            &path,
            format!(
                "origin = \"https://v.ts.net\"\nallow = [\"{OWNER}\"]\ndata_dir = \"{}\"\nserver = \"https://v.ts.net\"\n",
                dir.display()
            ),
        )
        .unwrap();
        let (lines, ok) = check(&path, FACTOR);
        let text = lines.join("\n");
        assert!(
            !ok && text.contains("keyrings    FAILED") && text.contains("gv-web adopt"),
            "{text}"
        );
        assert_eq!(listing(&dir), before, "check changes nothing");

        adopt(&c, OWNER).unwrap().unwrap();
        let (lines, ok) = check(&path, FACTOR);
        let text = lines.join("\n");
        assert!(
            ok && text.contains(&format!("keyring     ok: {OWNER}")),
            "{text}"
        );
        let mut opts = WebOptions::new(c);
        opts.work_factor = FACTOR;
        start(opts).unwrap().stop();
    }

    #[test]
    fn check_reports_every_failure_and_serves_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("web.toml");

        let (lines, ok) = check(&path, FACTOR);
        assert!(!ok && lines[0].contains("cannot read"));

        std::fs::write(
            &path,
            "data_dir = \"/nonexistent/gv-web\"\nlisten = \"0.0.0.0:8751\"\n",
        )
        .unwrap();
        let (lines, ok) = check(&path, FACTOR);
        assert!(!ok);
        let text = lines.join("\n");
        for setting in ["listen", "allow", "origin", "server"] {
            assert!(text.contains(&format!("FAILED: {setting}")), "{text}");
        }

        std::fs::write(&path, "data_dir = \"/x\"\nalow = []\n").unwrap();
        let (lines, ok) = check(&path, FACTOR);
        assert!(!ok && lines[0].contains("alow"), "{lines:?}");

        let dir = tmp.path().join("data");
        let good = format!(
            "origin = \"https://v.ts.net\"\nallow = [\"o@example.com\"]\ndata_dir = \"{}\"\nserver = \"https://v.ts.net\"\n",
            dir.display()
        );
        std::fs::write(&path, good).unwrap();
        let (lines, ok) = check(&path, FACTOR);
        let text = lines.join("\n");
        assert!(ok, "{text}");
        assert!(
            text.contains("keyring     none yet: o@example.com"),
            "{text}"
        );
        assert!(
            text.contains("gv-web init --login o@example.com")
                && text.contains("does not exist yet")
        );
        assert!(text.contains("scrypt      ok") && text.contains("work factor 4"));
        assert!(!dir.exists(), "check creates nothing");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::create_dir(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            let (lines, ok) = check(&path, FACTOR);
            let text = lines.join("\n");
            assert!(
                !ok && text.contains("data_dir    FAILED") && text.contains("0755"),
                "{text}"
            );
        }
    }

    #[test]
    fn arguments() {
        let args = |s: &[&str]| s.iter().map(|a| (*a).to_owned()).collect::<Vec<_>>();
        assert!(matches!(
            parse_args(&args(&["check", "--config", "w.toml"])),
            Ok((Mode::Check, _))
        ));
        assert_eq!(
            parse_args(&args(&["init", "--login", "a@b.c", "--config", "w.toml"]))
                .unwrap()
                .0,
            Mode::Init("a@b.c".into())
        );
        assert_eq!(
            parse_args(&args(&["adopt", "--config", "w.toml", "--login", "a@b.c"]))
                .unwrap()
                .0,
            Mode::Adopt("a@b.c".into())
        );
        // A keyring is somebody's: neither command runs without a login,
        // and nothing else takes one.
        for bad in [
            &["init", "--config", "w.toml"][..],
            &["adopt", "--config", "w.toml"],
            &["init", "--login", "", "--config", "w.toml"],
            &["check", "--login", "a@b.c", "--config", "w.toml"],
            &["--login", "a@b.c", "--config", "w.toml"],
        ] {
            assert!(parse_args(&args(bad)).is_err(), "{bad:?}");
        }
        assert!(matches!(
            parse_args(&args(&["--print-service", "systemd", "--config", "w.toml"])),
            Ok((Mode::PrintService, _))
        ));
        assert!(matches!(
            parse_args(&args(&["--config", "w.toml"])),
            Ok((Mode::Serve, _))
        ));
        assert!(parse_args(&args(&["--listen", "0.0.0.0:1"])).is_err());
        assert!(parse_args(&args(&["--config"])).is_err());
    }

    #[test]
    fn the_service_definition_names_the_config_and_only_the_data_directory() {
        let c = config(Path::new("/var/lib/gv-web"));
        let unit = service_definition(
            Path::new("/usr/bin/gv-web"),
            Path::new("/etc/gv/web.toml"),
            &c,
        );
        assert!(unit.contains("ExecStart=/usr/bin/gv-web --config /etc/gv/web.toml"));
        assert!(unit.contains("ReadWritePaths=/var/lib/gv-web"));
        assert!(unit.contains("LimitCORE=0") && unit.contains("User=gv-web"));
    }

    #[test]
    fn the_hosted_assets_are_its_own_script_and_one_stylesheet() {
        let js = String::from_utf8(asset("app.js").body).unwrap();
        assert!(js.contains("/api/stepup/confirm") && !js.contains("/api/handover"));
        let css = String::from_utf8(asset("app.css").body).unwrap();
        assert!(css.contains(".t-secrets") && css.contains(".t-activity"));
        assert_eq!(asset("plex-sans.woff2").status, 200);
        assert_eq!(asset("nope").status, 404);
    }
}
