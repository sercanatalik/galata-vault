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
}

fn default_listen() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 8751))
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
