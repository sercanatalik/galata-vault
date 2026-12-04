//! The applications a login has enrolled: what each token may do and when
//! it expires. In clear, in the login's 0700 directory, like the owner
//! state beside it. A token is never written here: only its id.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::enroll::Granted;

/// The file, inside a login's directory.
pub const APPS: &str = "apps.toml";

/// Fewer days left than this is a warning.
pub const WARN_DAYS: i64 = 30;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppEntry {
    pub name: String,
    pub env: String,
    pub token_id: String,
    pub scope: String,
    #[serde(default)]
    pub only: Vec<String>,
    /// Seconds since the epoch.
    pub expires_at: i64,
    pub enrolled_at: i64,
    /// The address the request came from.
    pub address: String,
    /// The host said the token is in its file.
    #[serde(default)]
    pub reported: bool,
    /// The token this one replaced, while it has not been revoked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_token: Option<String>,
    /// Why the old token is still there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_state: Option<String>,
    /// Something a person should act on, in words.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
}

/// How close a token is to expiry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expiry {
    Ok,
    Warn,
    Expired,
}

impl Expiry {
    pub fn label(self) -> &'static str {
        match self {
            Expiry::Ok => "ok",
            Expiry::Warn => "WARN",
            Expiry::Expired => "EXPIRED",
        }
    }
}

/// Whole days left at `now`, and the state they mean: `ok` with 30 or more,
/// `WARN` with fewer, `EXPIRED` once lapsed.
pub fn expiry(expires_at: i64, now: i64) -> (i64, Expiry) {
    let left = expires_at - now;
    let days = left.div_euclid(86_400);
    let state = if left <= 0 {
        Expiry::Expired
    } else if days < WARN_DAYS {
        Expiry::Warn
    } else {
        Expiry::Ok
    };
    (days.max(0), state)
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    app: Vec<AppEntry>,
}

/// One login's applications file.
pub struct Apps {
    path: PathBuf,
}

impl Apps {
    pub fn open(dir: &Path) -> Apps {
        Apps {
            path: dir.join(APPS),
        }
    }

    /// Every application, newest first. A missing file is no applications.
    pub fn list(&self) -> Result<Vec<AppEntry>, String> {
        let text = match std::fs::read_to_string(&self.path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(format!("cannot read {}: {e}", self.path.display())),
        };
        let mut file: File =
            toml::from_str(&text).map_err(|e| format!("{}: {e}", self.path.display()))?;
        file.app.sort_by_key(|a| std::cmp::Reverse(a.enrolled_at));
        Ok(file.app)
    }

    fn save(&self, app: Vec<AppEntry>) -> Result<(), String> {
        let text = toml::to_string(&File { app }).map_err(|e| e.to_string())?;
        let tmp = self.path.with_extension("toml.tmp");
        let failed = |e: String| format!("cannot write {}: {e}", self.path.display());
        crate::cli::fsutil::write_private(&tmp, text.as_bytes())
            .map_err(|e| failed(e.to_string()))?;
        std::fs::rename(&tmp, &self.path).map_err(|e| failed(e.to_string()))
    }

    fn change(&self, f: impl FnOnce(&mut Vec<AppEntry>)) -> Result<(), String> {
        let mut apps = self.list()?;
        f(&mut apps);
        self.save(apps)
    }

    /// Record what was granted, at `now`. With a replacement, the old
    /// token is noted as still valid until the host reports.
    pub fn add(&self, g: &Granted, now: i64, problem: Option<String>) -> Result<(), String> {
        let entry = AppEntry {
            name: g.name.clone(),
            env: g.env.clone(),
            token_id: g.token_id.clone(),
            scope: g.scope.clone(),
            only: g.only.clone(),
            expires_at: g.expires_at,
            enrolled_at: now,
            address: g.address.clone(),
            reported: false,
            old_token: g.replaces.clone(),
            old_state: g.replaces.as_ref().map(|_| {
                "still valid: the host has not reported its new token in place".to_owned()
            }),
            problem,
        };
        self.change(|apps| {
            // The token it replaces is listed as this entry's old token
            // from here on, not as an application of its own.
            if let Some(old) = &g.replaces {
                apps.retain(|a| &a.token_id != old);
            }
            apps.retain(|a| a.token_id != entry.token_id);
            apps.push(entry);
        })
    }

    /// The host reported the token `token_id` in place.
    pub fn reported(&self, token_id: &str) -> Result<(), String> {
        self.change(|apps| {
            for a in apps.iter_mut().filter(|a| a.token_id == token_id) {
                a.reported = true;
            }
        })
    }

    /// What became of the token that `token_id` replaced: gone (`None`),
    /// or still there and why.
    pub fn old_token(&self, token_id: &str, state: Option<String>) -> Result<(), String> {
        self.change(|apps| {
            for a in apps.iter_mut().filter(|a| a.token_id == token_id) {
                if state.is_none() {
                    a.old_token = None;
                }
                a.old_state = state.clone();
            }
        })
    }

    /// Forget the application whose token is `token_id`: it was revoked.
    pub fn remove(&self, token_id: &str) -> Result<(), String> {
        self.change(|apps| apps.retain(|a| a.token_id != token_id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn granted(token: &str, replaces: Option<&str>) -> Granted {
        Granted {
            login: "owner@example.com".into(),
            name: "datawatch".into(),
            address: "100.64.0.9".into(),
            env: "acme/prod".into(),
            token_id: token.repeat(16),
            scope: "read".into(),
            only: vec!["DB_URL".into(), "API_KEY".into()],
            expires_at: 2_000_000_000,
            replaces: replaces.map(|r| r.repeat(16)),
        }
    }

    #[test]
    fn expiry_states_turn_at_thirty_days_and_at_zero() {
        let day = 86_400;
        let now = 1_000_000_000;
        assert_eq!(expiry(now + 30 * day, now), (30, Expiry::Ok));
        assert_eq!(expiry(now + 30 * day - 1, now), (29, Expiry::Warn));
        assert_eq!(expiry(now + 29 * day, now), (29, Expiry::Warn));
        assert_eq!(expiry(now + 12 * day + 5, now), (12, Expiry::Warn));
        assert_eq!(expiry(now + 1, now), (0, Expiry::Warn));
        assert_eq!(expiry(now, now), (0, Expiry::Expired));
        assert_eq!(expiry(now - 5 * day, now), (0, Expiry::Expired));
        assert_eq!(
            [
                Expiry::Ok.label(),
                Expiry::Warn.label(),
                Expiry::Expired.label()
            ],
            ["ok", "WARN", "EXPIRED"]
        );
    }

    #[test]
    fn the_file_holds_what_was_granted_and_never_a_token() {
        let dir = tempfile::tempdir().unwrap();
        let apps = Apps::open(dir.path());
        assert!(apps.list().unwrap().is_empty());
        apps.add(&granted("ab", None), 100, None).unwrap();
        let listed = apps.list().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "datawatch");
        assert_eq!(listed[0].only, ["DB_URL", "API_KEY"]);
        assert!(!listed[0].reported && listed[0].old_token.is_none());
        apps.reported(&"ab".repeat(16)).unwrap();
        assert!(apps.list().unwrap()[0].reported);

        // A replacement takes the old entry's place and remembers its
        // token until that is revoked.
        apps.add(&granted("cd", Some("ab")), 200, None).unwrap();
        let listed = apps.list().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].token_id, "cd".repeat(16));
        assert_eq!(listed[0].old_token, Some("ab".repeat(16)));
        assert!(
            listed[0]
                .old_state
                .as_deref()
                .unwrap()
                .starts_with("still valid")
        );
        apps.old_token(&"cd".repeat(16), Some("revocation failed: no".into()))
            .unwrap();
        let listed = apps.list().unwrap();
        assert_eq!(listed[0].old_token, Some("ab".repeat(16)));
        assert_eq!(
            listed[0].old_state.as_deref(),
            Some("revocation failed: no")
        );
        apps.old_token(&"cd".repeat(16), None).unwrap();
        let listed = apps.list().unwrap();
        assert!(listed[0].old_token.is_none() && listed[0].old_state.is_none());

        let text = std::fs::read_to_string(dir.path().join(APPS)).unwrap();
        assert!(!text.contains("gvt1_"), "{text}");
        assert!(text.contains(&"cd".repeat(16)));
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.path().join(APPS))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);

        apps.remove(&"cd".repeat(16)).unwrap();
        assert!(apps.list().unwrap().is_empty());
    }
}
