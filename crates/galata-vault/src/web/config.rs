//! `gv-web`'s configuration file, and the data directory it names.
//!
//! ```toml
//! origin   = "https://vault.example-tailnet.ts.net:8443"
//! allow    = ["owner@example.com"]
//! data_dir = "/var/lib/gv-web"
//! server   = "https://vault.example-tailnet.ts.net"
//! # listen = "127.0.0.1:8751"   (the default)
//! # server_connect = "http://127.0.0.1:8750"   (when the server is on this host)
//! ```
//!
//! Unknown keys are refused, as `gv-server`'s are: a typo in `allow` must
//! not start a service with no allow-list.

use std::fs::{File, OpenOptions, TryLockError};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::Deserialize;

/// The file whose exclusive lock marks the data directory as open.
const LOCK: &str = "lock";
/// The directory, inside the data directory, that holds one directory per
/// login.
pub const USERS: &str = "users";
/// The file, inside a login's directory, that holds the login itself.
const LOGIN: &str = "login";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebConfig {
    /// Where to listen. Loopback only: `tailscale serve` is what faces the
    /// tailnet, and it is what makes the identity headers trustworthy.
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// The one origin the UI is reached at, as a browser sends it:
    /// `https://<host>.<tailnet>.ts.net`, with `:port` unless it is 443.
    #[serde(default)]
    pub origin: String,
    /// The Tailscale logins that may use the UI.
    #[serde(default)]
    pub allow: Vec<String>,
    /// Where the sealed keys, the owner's state, the throttle and the
    /// activity log live. Mode 0700.
    pub data_dir: PathBuf,
    /// The vault server this UI is for. A kit for any other is refused.
    #[serde(default)]
    pub server: String,
    /// Where to dial that server, when it runs on this same host: its
    /// loopback address. `server` stays the server's name, the one kits and
    /// every other client carry. Without this, `gv-web` reaches the server
    /// at `server`, through the proxy in front of it; a container cannot
    /// always do that, and a host need not.
    #[serde(default)]
    pub server_connect: Option<String>,
    /// The address application hosts send enrolment requests to, as they
    /// spell it: `https://<host>.<tailnet>.ts.net:<port>`, a port of its
    /// own. Without it enrolment is off and no listener is opened.
    #[serde(default)]
    pub enroll_origin: Option<String>,
    /// Where the enrolment listener listens. Loopback only, like `listen`,
    /// and a different port: application hosts are allowed this one and
    /// denied the UI's.
    #[serde(default = "default_enroll_listen")]
    pub enroll_listen: SocketAddr,
}

fn default_listen() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 8751))
}

fn default_enroll_listen() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 8752))
}

/// Why the configuration was refused. Each names the setting.
#[derive(Debug)]
pub enum ConfigError {
    Read {
        path: PathBuf,
        message: String,
    },
    Parse {
        path: PathBuf,
        message: String,
    },
    /// `listen` is not a loopback address.
    Listen(SocketAddr),
    /// `allow` is missing or empty, or holds an empty login.
    Allow(&'static str),
    /// `origin` is missing or not an `https://` origin.
    Origin(String),
    /// `server` is missing or not a server address.
    Server(String),
    /// `server_connect` is not a loopback `http://` address.
    ServerConnect(String),
    /// `enroll_listen` is not a loopback address, or is `listen`.
    EnrollListen(SocketAddr, &'static str),
    /// `enroll_origin` is not an `https://` origin, or is `origin`.
    EnrollOrigin(String),
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConfigError::Read { path, message } => {
                write!(f, "cannot read {}: {message}", path.display())
            }
            ConfigError::Parse { path, message } => {
                write!(f, "{}: {message}", path.display())
            }
            ConfigError::Listen(addr) => write!(
                f,
                "listen = \"{addr}\" is not a loopback address. gv-web serves plain HTTP and \
                 trusts the identity headers it is sent, so only a TLS-terminating Tailscale \
                 proxy on this host (`tailscale serve`) may reach it; there is no setting that \
                 overrides this"
            ),
            ConfigError::Allow(why) => write!(
                f,
                "allow {why}: set `allow` to the Tailscale logins that may use the UI, for \
                 example allow = [\"you@example.com\"]"
            ),
            ConfigError::Origin(why) => write!(
                f,
                "origin {why}: set `origin` to the address the UI is opened at, for example \
                 origin = \"https://vault.example-tailnet.ts.net:8443\""
            ),
            ConfigError::Server(why) => write!(
                f,
                "server {why}: set `server` to the vault server this UI is for, for example \
                 server = \"https://vault.example-tailnet.ts.net\""
            ),
            ConfigError::ServerConnect(value) => write!(
                f,
                "server_connect = \"{value}\" is not a loopback http:// address. It is for a \
                 vault server on this same host, for example server_connect = \
                 \"http://127.0.0.1:8750\"; a server anywhere else is reached at `server`, \
                 over TLS"
            ),
            ConfigError::EnrollListen(addr, why) => write!(
                f,
                "enroll_listen = \"{addr}\" {why}. The enrolment listener serves plain HTTP, \
                 so only a TLS-terminating Tailscale proxy on this host may reach it, on a \
                 port of its own; there is no setting that overrides this"
            ),
            ConfigError::EnrollOrigin(why) => write!(
                f,
                "enroll_origin {why}: set it to the address application hosts enrol at, on a \
                 port of its own, for example enroll_origin = \
                 \"https://vault.example-tailnet.ts.net:8444\"; leave it out to keep enrolment \
                 off"
            ),
        }
    }
}

impl std::error::Error for ConfigError {}

impl WebConfig {
    pub fn load(path: &Path) -> Result<WebConfig, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|e| ConfigError::Read {
            path: path.to_owned(),
            message: e.to_string(),
        })?;
        WebConfig::parse(&text, path)
    }

    pub fn parse(text: &str, path: &Path) -> Result<WebConfig, ConfigError> {
        let mut config: WebConfig = toml::from_str(text).map_err(|e| ConfigError::Parse {
            path: path.to_owned(),
            message: e.to_string(),
        })?;
        config.origin = config.origin.trim_end_matches('/').to_owned();
        config.server = config.server.trim_end_matches('/').to_owned();
        config.server_connect = config
            .server_connect
            .map(|s| s.trim_end_matches('/').to_owned());
        config.enroll_origin = config
            .enroll_origin
            .map(|s| s.trim_end_matches('/').to_owned());
        config.validate()?;
        Ok(config)
    }

    /// Every refusal there is, not only the first: `gv-web check` prints
    /// them all.
    pub fn problems(&self) -> Vec<ConfigError> {
        let mut out = Vec::new();
        if !self.listen.ip().is_loopback() {
            out.push(ConfigError::Listen(self.listen));
        }
        if self.allow.is_empty() {
            out.push(ConfigError::Allow("is missing or empty"));
        } else if self.allow.iter().any(|l| l.trim().is_empty()) {
            out.push(ConfigError::Allow("holds an empty login"));
        }
        if let Err(why) = host_of(&self.origin) {
            out.push(ConfigError::Origin(why));
        }
        if self.server.is_empty() {
            out.push(ConfigError::Server("is missing".into()));
        } else if let Err(e) = crate::proto::url::validate_server_url(&self.server) {
            out.push(ConfigError::Server(format!("is not usable ({e})")));
        }
        if let Some(connect) = &self.server_connect {
            // `validate_server_url` allows plain http only to loopback, and
            // loopback is the only place this may point.
            let loopback = connect.starts_with("http://")
                && crate::proto::url::validate_server_url(connect).is_ok();
            if !loopback {
                out.push(ConfigError::ServerConnect(connect.clone()));
            }
        }
        if let Some(origin) = &self.enroll_origin {
            // Checked only when enrolment is on: an unused default is not a
            // problem.
            if !self.enroll_listen.ip().is_loopback() {
                out.push(ConfigError::EnrollListen(
                    self.enroll_listen,
                    "is not a loopback address",
                ));
            } else if self.enroll_listen == self.listen && self.listen.port() != 0 {
                // Port 0 is "any free port", twice over: two listeners.
                out.push(ConfigError::EnrollListen(
                    self.enroll_listen,
                    "is the UI's own `listen` address",
                ));
            }
            if let Err(why) = host_of(origin) {
                out.push(ConfigError::EnrollOrigin(why));
            } else if *origin == self.origin {
                out.push(ConfigError::EnrollOrigin(
                    "is the UI's own origin; application hosts are denied that port".into(),
                ));
            }
        }
        out
    }

    /// Where to dial `server`: its loopback address when it is the
    /// configured server and one is set, otherwise the name itself.
    pub fn dial<'a>(&'a self, server: &'a str) -> &'a str {
        match &self.server_connect {
            Some(connect) if server == self.server => connect,
            _ => server,
        }
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        match self.problems().into_iter().next() {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// The `Host` header every request must carry: the origin's authority.
    pub fn host(&self) -> String {
        host_of(&self.origin).unwrap_or_default()
    }

    /// The `Host` header of an enrolment request, when enrolment is on.
    pub fn enroll_host(&self) -> Option<String> {
        self.enroll_origin.as_deref().and_then(|o| host_of(o).ok())
    }

    /// Whether `login` may use the UI. Exact, case-sensitive: a login that
    /// arrives encoded or altered is not one on the list.
    pub fn allows(&self, login: &str) -> bool {
        self.allow.iter().any(|l| l == login)
    }
}

/// The authority of an `https://` origin, or why it is not one.
fn host_of(origin: &str) -> Result<String, String> {
    if origin.is_empty() {
        return Err("is missing".into());
    }
    let Some(authority) = origin.strip_prefix("https://") else {
        return Err(format!(
            "= \"{origin}\" is not an https:// origin (the session cookie is sent over HTTPS only)"
        ));
    };
    let plain = !authority.is_empty()
        && authority
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-.:[]".contains(&b));
    if !plain {
        return Err(format!(
            "= \"{origin}\" is not a bare origin: scheme, host and port only, no path"
        ));
    }
    Ok(authority.to_owned())
}

/// The open data directory: checked, and locked against a second `gv-web`.
#[derive(Debug)]
pub struct DataDir {
    path: PathBuf,
    _lock: File,
}

impl DataDir {
    /// Create `path` with mode 0700, or check an existing one, then take its
    /// lock. The same rule as `gv-server`'s data directory, for the same
    /// reason: what is inside is not for the machine's other users.
    pub fn open(path: &Path) -> Result<DataDir, String> {
        prepare(path)?;
        let lock_path = path.join(LOCK);
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options
            .open(&lock_path)
            .map_err(|e| format!("cannot open {}: {e}", lock_path.display()))?;
        match file.try_lock() {
            Ok(()) => Ok(DataDir {
                path: path.to_path_buf(),
                _lock: file,
            }),
            Err(TryLockError::WouldBlock) => Err(format!(
                "{} is already open in another gv-web; a data directory has one at a time",
                path.display()
            )),
            Err(TryLockError::Error(e)) => Err(format!("cannot lock {}: {e}", lock_path.display())),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// One login's directory: its sealed keys, its owner state, its throttle,
/// its activity and its applications.
///
/// ```text
/// data_dir/users/<sha256(login), hex>/      0700
///     login                                 the exact login
///     keys.age  state.toml  config.toml  throttle  activity.log  apps.toml
/// ```
///
/// A login is an address, which may hold characters a path must not and may
/// be longer than a file name can be, so the directory is named by its hash.
/// The `login` file says whose it is, and is compared whenever the directory
/// is opened: a directory copied under another login's name is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginDir {
    path: PathBuf,
}

impl LoginDir {
    /// The directory's name for `login`.
    pub fn name(login: &str) -> String {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(login.as_bytes()))
    }

    /// Where `login`'s directory is, whether or not it exists.
    pub fn path_for(data_dir: &Path, login: &str) -> PathBuf {
        data_dir.join(USERS).join(LoginDir::name(login))
    }

    /// `login`'s directory, if it has one. An existing directory is checked:
    /// its mode, and that it is this login's.
    pub fn find(data_dir: &Path, login: &str) -> Result<Option<LoginDir>, String> {
        let path = LoginDir::path_for(data_dir, login);
        match std::fs::metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
            Ok(_) => {}
        }
        prepare(&path)?;
        let file = path.join(LOGIN);
        let found = std::fs::read_to_string(&file)
            .map_err(|e| format!("cannot read {}: {e}", file.display()))?;
        if found.trim_end_matches('\n') != login {
            // Never the other login: it is someone else's name.
            return Err(format!(
                "{} belongs to another login, so it is not opened",
                path.display()
            ));
        }
        Ok(Some(LoginDir { path }))
    }

    /// Create `login`'s directory, with mode 0700, and write whose it is. An
    /// existing one is returned as [`LoginDir::find`] finds it.
    pub fn create(data_dir: &Path, login: &str) -> Result<LoginDir, String> {
        if login.is_empty() || login.contains('\n') {
            return Err("that is not a login".to_owned());
        }
        if let Some(dir) = LoginDir::find(data_dir, login)? {
            return Ok(dir);
        }
        prepare(data_dir)?;
        prepare(&data_dir.join(USERS))?;
        let path = LoginDir::path_for(data_dir, login);
        prepare(&path)?;
        let file = path.join(LOGIN);
        crate::cli::fsutil::write_private(&file, format!("{login}\n").as_bytes())
            .map_err(|e| format!("writing {}: {e:#}", file.display()))?;
        Ok(LoginDir { path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Whether `data_dir` is in the layout from before keyrings were per login:
/// a sealed store at its top. Such a directory is carried over with
/// `gv-web adopt` before anything is served from it.
pub fn earlier_layout(data_dir: &Path) -> bool {
    data_dir.join(super::sealed::FILE).exists()
}

/// What to tell the operator about a data directory in the earlier layout.
pub fn earlier_layout_message(data_dir: &Path) -> String {
    format!(
        "{} holds one sealed key store for the whole host, from before each login had its own. \
         Carry it over to the login it belongs to, once: gv-web adopt --login <login>. Nothing \
         was changed",
        data_dir.display()
    )
}

/// Create the data directory with mode 0700, or refuse an existing one that
/// its group or others can reach.
#[cfg(unix)]
pub fn prepare(dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    match std::fs::metadata(dir) {
        Ok(meta) if !meta.is_dir() => {
            Err(format!("{} exists and is not a directory", dir.display()))
        }
        Ok(meta) => {
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                return Err(format!(
                    "{} has mode {mode:04o}; it holds the sealed keys and the activity log, so \
                     it must be 0700 (chmod 700 {})",
                    dir.display(),
                    dir.display()
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if let Some(parent) = dir.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
            }
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(dir)
                .map_err(|e| format!("cannot create {}: {e}", dir.display()))
        }
        Err(e) => Err(format!("cannot read {}: {e}", dir.display())),
    }
}

/// Elsewhere the directory's permissions cannot be checked, so it is refused
/// rather than trusted.
#[cfg(not(unix))]
pub fn prepare(dir: &Path) -> Result<(), String> {
    Err(format!(
        "{}: a data directory's permissions cannot be verified on this platform, so it is refused",
        dir.display()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = r#"
origin = "https://vault.example.ts.net:8443/"
allow = ["owner@example.com"]
data_dir = "/var/lib/gv-web"
server = "https://vault.example.ts.net"
"#;

    fn parse(text: &str) -> Result<WebConfig, ConfigError> {
        WebConfig::parse(text, Path::new("web.toml"))
    }

    #[test]
    fn a_good_file() {
        let c = parse(GOOD).unwrap();
        assert_eq!(c.listen, "127.0.0.1:8751".parse().unwrap());
        assert_eq!(c.origin, "https://vault.example.ts.net:8443");
        assert_eq!(c.host(), "vault.example.ts.net:8443");
        assert!(c.allows("owner@example.com"));
        assert!(!c.allows("Owner@example.com") && !c.allows(""));
        assert!(c.problems().is_empty());
    }

    #[test]
    fn a_typo_is_refused_by_name() {
        let err = parse(&GOOD.replace("allow =", "alow ="))
            .unwrap_err()
            .to_string();
        assert!(err.contains("alow"), "{err}");
        let err = parse(&format!("{GOOD}behind_tls_proxy = true\n"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("behind_tls_proxy"), "{err}");
    }

    #[test]
    fn a_routable_listen_address_is_refused_and_nothing_overrides_it() {
        for addr in ["0.0.0.0:8751", "100.64.0.1:8751", "[::]:8751"] {
            let err = parse(&format!("{GOOD}listen = \"{addr}\"\n"))
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("listen") && err.contains(addr) && err.contains("tailscale serve"),
                "{err}"
            );
        }
        parse(&format!("{GOOD}listen = \"[::1]:9000\"\n")).unwrap();
    }

    #[test]
    fn a_missing_or_empty_allow_list_is_refused() {
        for text in [
            GOOD.replace("allow = [\"owner@example.com\"]", ""),
            GOOD.replace("[\"owner@example.com\"]", "[]"),
            GOOD.replace("[\"owner@example.com\"]", "[\"\"]"),
        ] {
            let err = parse(&text).unwrap_err().to_string();
            assert!(err.starts_with("allow "), "{err}");
        }
    }

    #[test]
    fn a_missing_or_unusable_origin_is_refused() {
        for (text, why) in [
            (
                GOOD.replace("origin = \"https://vault.example.ts.net:8443/\"", ""),
                "missing",
            ),
            (
                GOOD.replace("https://vault.example.ts.net:8443/", ""),
                "missing",
            ),
            (
                GOOD.replace(
                    "https://vault.example.ts.net:8443/",
                    "http://vault.example.ts.net",
                ),
                "https",
            ),
            (GOOD.replace(":8443/", ":8443/ui"), "no path"),
        ] {
            let err = parse(&text).unwrap_err().to_string();
            assert!(err.starts_with("origin ") && err.contains(why), "{err}");
        }
    }

    #[test]
    fn a_missing_server_is_refused_and_check_lists_everything() {
        let err = parse(&GOOD.replace("server = \"https://vault.example.ts.net\"", ""))
            .unwrap_err()
            .to_string();
        assert!(err.starts_with("server "), "{err}");

        let all: WebConfig = toml::from_str("data_dir = \"/x\"\nlisten = \"0.0.0.0:1\"\n").unwrap();
        let problems: Vec<String> = all.problems().iter().map(ToString::to_string).collect();
        assert_eq!(problems.len(), 4, "{problems:?}");
        for (p, setting) in problems.iter().zip(["listen", "allow", "origin", "server"]) {
            assert!(p.starts_with(setting), "{p}");
        }
    }

    #[test]
    fn server_connect_is_loopback_http_only() {
        let c = parse(&format!(
            "{GOOD}server_connect = \"http://127.0.0.1:8750/\"\n"
        ))
        .unwrap();
        assert_eq!(
            c.dial("https://vault.example.ts.net"),
            "http://127.0.0.1:8750"
        );
        assert_eq!(
            c.dial("https://elsewhere.example"),
            "https://elsewhere.example"
        );
        assert_eq!(
            parse(GOOD).unwrap().dial("https://vault.example.ts.net"),
            "https://vault.example.ts.net"
        );
        for bad in [
            "http://10.0.0.5:8750",
            "https://127.0.0.1:8750",
            "http://vault.example.ts.net",
            "127.0.0.1:8750",
        ] {
            let err = parse(&format!("{GOOD}server_connect = \"{bad}\"\n"))
                .unwrap_err()
                .to_string();
            assert!(
                err.starts_with("server_connect") && err.contains(bad),
                "{err}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn enrolment_is_off_unless_configured_and_loopback_only() {
        let base = "origin = \"https://vault.example.ts.net:8443\"\nallow = [\"a@example.com\"]\n\
                    data_dir = \"/var/lib/gv-web\"\nserver = \"https://vault.example.ts.net\"\n";
        // Off: no host to answer as, and the unused default is not checked.
        let off = parse(base).unwrap();
        assert_eq!(off.enroll_origin, None);
        assert_eq!(off.enroll_host(), None);
        let unused = parse(&format!("{base}enroll_listen = \"0.0.0.0:8752\"\n")).unwrap();
        assert_eq!(unused.enroll_host(), None);

        let on = format!("{base}enroll_origin = \"https://vault.example.ts.net:8444/\"\n");
        let c = parse(&on).unwrap();
        assert_eq!(
            c.enroll_host().as_deref(),
            Some("vault.example.ts.net:8444")
        );
        assert_eq!(c.enroll_listen, "127.0.0.1:8752".parse().unwrap());

        // A routable listener is refused, and nothing overrides it.
        for routable in ["0.0.0.0:8752", "100.64.0.1:8752", "[::]:8752"] {
            let e = parse(&format!("{on}enroll_listen = \"{routable}\"\n")).unwrap_err();
            let said = e.to_string();
            assert!(
                said.contains("enroll_listen") && said.contains("not a loopback"),
                "{said}"
            );
            assert!(said.contains("no setting that overrides"), "{said}");
        }
        let e = parse(&format!("{on}enroll_listen = \"127.0.0.1:8751\"\n")).unwrap_err();
        assert!(e.to_string().contains("UI's own"), "{e}");
        for bad in [
            "http://vault.example.ts.net:8444",
            "https://vault.example.ts.net:8443",
        ] {
            let e = parse(&format!("{base}enroll_origin = \"{bad}\"\n")).unwrap_err();
            assert!(e.to_string().contains("enroll_origin"), "{e}");
        }
    }

    #[test]
    fn each_login_has_a_directory_of_its_own() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path().join("gv-web");
        assert_eq!(LoginDir::find(&data, "a@example.com").unwrap(), None);

        let a = LoginDir::create(&data, "a@example.com").unwrap();
        let b = LoginDir::create(&data, "b@example.com").unwrap();
        assert_ne!(a.path(), b.path());
        assert_eq!(a.path().parent().unwrap(), data.join(USERS));
        for dir in [&data, &data.join(USERS), &a.path().to_path_buf()] {
            assert_eq!(
                std::fs::metadata(dir).unwrap().permissions().mode() & 0o777,
                0o700,
                "{}",
                dir.display()
            );
        }
        // Found again, and created again, as the same directory.
        assert_eq!(
            LoginDir::find(&data, "a@example.com").unwrap(),
            Some(a.clone())
        );
        assert_eq!(LoginDir::create(&data, "a@example.com").unwrap(), a);
        // A name is a hash: nothing a login holds can leave `users/`.
        let odd = LoginDir::create(&data, "../../etc/passwd").unwrap();
        assert_eq!(odd.path().parent().unwrap(), data.join(USERS));
        assert!(LoginDir::create(&data, "").is_err());
        assert!(LoginDir::create(&data, "a\nb").is_err());

        // A directory whose `login` file names someone else is not opened,
        // and the refusal does not say who.
        std::fs::write(a.path().join(LOGIN), "b@example.com\n").unwrap();
        let err = LoginDir::find(&data, "a@example.com").unwrap_err();
        assert!(
            err.contains("another login") && !err.contains("b@example.com"),
            "{err}"
        );
        std::fs::write(a.path().join(LOGIN), "a@example.com\n").unwrap();

        // One its group can read is refused, naming the mode it wants.
        std::fs::set_permissions(b.path(), std::fs::Permissions::from_mode(0o750)).unwrap();
        let err = LoginDir::find(&data, "b@example.com").unwrap_err();
        assert!(err.contains("0750") && err.contains("0700"), "{err}");
    }

    #[test]
    fn the_earlier_layout_is_a_sealed_store_at_the_top() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(!earlier_layout(tmp.path()));
        std::fs::write(tmp.path().join("keys.age"), b"x").unwrap();
        assert!(earlier_layout(tmp.path()));
        let m = earlier_layout_message(tmp.path());
        assert!(m.contains("gv-web adopt --login"), "{m}");
    }

    #[cfg(unix)]
    #[test]
    fn a_data_directory_others_can_read_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("gv-web");
        let open = DataDir::open(&dir).unwrap();
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let second = DataDir::open(&dir).unwrap_err();
        assert!(second.contains("already open"), "{second}");
        drop(open);

        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = DataDir::open(&dir).unwrap_err();
        assert!(
            err.contains(&dir.display().to_string())
                && err.contains("0755")
                && err.contains("0700"),
            "{err}"
        );
    }
}
