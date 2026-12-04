//! The activity log: what was done through the hosted UI, by whom.
//!
//! One JSON object per line, appended to a 0600 file in the data directory.
//! It takes the place of the feed `gv ui` prints to its terminal. A record
//! names an environment and a secret or config, never a value, a config
//! body, a token or a passphrase: no caller here has one to give it, because
//! [`Record`] has no field that could carry one.
//!
//! It is not the audit chain. The chain is kept by the vault server, covers
//! every client, and is verified; this is one host's own account of its UI,
//! and whoever has root on the host can edit it.

use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// The log's file, inside the data directory.
pub const FILE: &str = "activity.log";
/// The host's record of refused identities, at the top of the data
/// directory: a refused identity has no login directory to be recorded in.
pub const REFUSALS: &str = "refusals.log";
/// How much of the file's end the page reads.
const TAIL: u64 = 512 * 1024;

/// What the activity page can narrow to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    /// Unseal, seal, a refused identity.
    Session,
    /// A value or a config body reached the page.
    Reveal,
    /// Something in a vault, or in the key store, changed.
    Change,
    /// A step-up was passed, failed or lapsed.
    StepUp,
}

impl Kind {
    /// The filter's name in a URL: `/activity/reveals`.
    pub fn from_filter(s: &str) -> Option<Kind> {
        match s {
            "reveals" => Some(Kind::Reveal),
            "changes" => Some(Kind::Change),
            "step-ups" => Some(Kind::StepUp),
            _ => None,
        }
    }
}

/// One line of the log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// Seconds since the epoch.
    pub ts: i64,
    /// The Tailscale login, or `-` when the request carried none.
    pub login: String,
    /// The device's tailnet address, as the proxy reported it.
    pub device: String,
    pub kind: Kind,
    /// `reveal`, `mint`, `unseal`, …
    pub action: String,
    /// An environment, and a name within it where there is one.
    pub target: String,
    /// `ok`, `refused`, or a short reason.
    pub result: String,
}

#[derive(Debug)]
pub struct Activity {
    path: PathBuf,
}

impl Activity {
    /// The activity log in `dir`: one login's directory.
    pub fn open(dir: &Path) -> Activity {
        Activity {
            path: dir.join(FILE),
        }
    }

    /// A log at `path`.
    pub fn at(path: PathBuf) -> Activity {
        Activity { path }
    }

    /// Append `record`. A log that cannot be written is reported, so the
    /// caller can refuse the action it would have recorded.
    pub fn append(&self, record: &Record) -> Result<(), String> {
        let mut line = serde_json::to_string(record).map_err(|e| e.to_string())?;
        line.push('\n');
        let mut options = std::fs::OpenOptions::new();
        options.append(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut f = options
            .open(&self.path)
            .map_err(|e| format!("cannot open {}: {e}", self.path.display()))?;
        f.write_all(line.as_bytes())
            .map_err(|e| format!("cannot write {}: {e}", self.path.display()))
    }

    /// The newest `limit` records, newest first, narrowed to `kind`.
    pub fn recent(&self, limit: usize, kind: Option<Kind>) -> Vec<Record> {
        let Ok(mut f) = std::fs::File::open(&self.path) else {
            return Vec::new();
        };
        let len = f.metadata().map_or(0, |m| m.len());
        let from = len.saturating_sub(TAIL);
        if f.seek(SeekFrom::Start(from)).is_err() {
            return Vec::new();
        }
        let mut text = String::new();
        let mut bytes = Vec::new();
        if f.read_to_end(&mut bytes).is_ok() {
            text = String::from_utf8_lossy(&bytes).into_owned();
        }
        let mut lines = text.lines();
        if from > 0 {
            // The first line of a tail is probably half a record.
            lines.next();
        }
        let mut out: Vec<Record> = lines
            .filter_map(|l| serde_json::from_str::<Record>(l).ok())
            .filter(|r| kind.is_none_or(|k| r.kind == k))
            .collect();
        out.reverse();
        out.truncate(limit);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(kind: Kind, action: &str, target: &str) -> Record {
        Record {
            ts: 1_700_000_000,
            login: "owner@example.com".into(),
            device: "100.64.0.7".into(),
            kind,
            action: action.into(),
            target: target.into(),
            result: "ok".into(),
        }
    }

    #[test]
    fn appends_and_reads_back_newest_first_by_kind() {
        let dir = tempfile::tempdir().unwrap();
        let log = Activity::open(dir.path());
        assert!(log.recent(10, None).is_empty());
        log.append(&record(Kind::Session, "unseal", "")).unwrap();
        log.append(&record(Kind::Reveal, "reveal", "acme/dev DATABASE_URL v3"))
            .unwrap();
        log.append(&record(Kind::Change, "write", "acme/dev API_KEY v1"))
            .unwrap();
        log.append(&record(
            Kind::StepUp,
            "step-up",
            "mint a read token for acme/dev",
        ))
        .unwrap();

        let all = log.recent(10, None);
        assert_eq!(
            all.iter().map(|r| r.action.as_str()).collect::<Vec<_>>(),
            ["step-up", "write", "reveal", "unseal"]
        );
        assert_eq!(log.recent(2, None).len(), 2);
        let reveals = log.recent(10, Kind::from_filter("reveals"));
        assert_eq!(reveals.len(), 1);
        assert_eq!(reveals[0].target, "acme/dev DATABASE_URL v3");
        assert_eq!(log.recent(10, Kind::from_filter("step-ups")).len(), 1);
        assert_eq!(log.recent(10, Kind::from_filter("changes")).len(), 1);
        assert!(Kind::from_filter("values").is_none());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.path().join(FILE))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn a_damaged_line_is_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let log = Activity::open(dir.path());
        log.append(&record(Kind::Reveal, "reveal", "a")).unwrap();
        std::fs::OpenOptions::new()
            .append(true)
            .open(dir.path().join(FILE))
            .unwrap()
            .write_all(b"not json\n")
            .unwrap();
        log.append(&record(Kind::Reveal, "copy", "b")).unwrap();
        assert_eq!(log.recent(10, None).len(), 2);
    }
}
