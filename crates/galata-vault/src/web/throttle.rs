//! The wait after a wrong passphrase. One counter for unlock and step-up:
//! the allow-list is a handful of people, and the guesser worth slowing is
//! one who is already past it.
//!
//! An attempt is counted as a failure before it is evaluated and cleared
//! when it succeeds, so stopping the service in the middle of a guess does
//! not buy a free one. The counter is a file in the data directory, so it
//! survives a restart. Times are wall-clock: a host whose clock is set back
//! shortens a wait, and whoever can do that has root.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::cli::fsutil::write_private;

/// The counter's file, inside the data directory.
pub const FILE: &str = "throttle";
/// No wait is longer.
const LONGEST: Duration = Duration::from_secs(15 * 60);

/// Milliseconds since the epoch.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

#[derive(Debug)]
pub struct Throttle {
    path: PathBuf,
    /// The first wait; each further failure doubles it.
    unit: Duration,
    failures: u32,
    /// No attempt is evaluated before this.
    not_before_ms: u64,
}

impl Throttle {
    /// The counter in `data_dir`, as it was left. A file that cannot be read
    /// as a counter starts at the longest wait, not at none.
    pub fn load(data_dir: &Path, unit: Duration) -> Throttle {
        let path = data_dir.join(FILE);
        let (failures, not_before_ms) = match std::fs::read_to_string(&path) {
            Ok(text) => {
                let mut parts = text.split_whitespace().map(str::parse::<u64>);
                match (parts.next(), parts.next()) {
                    (Some(Ok(f)), Some(Ok(t))) => (f.min(u64::from(u32::MAX)) as u32, t),
                    _ => (32, now_ms() + LONGEST.as_millis() as u64),
                }
            }
            Err(_) => (0, 0),
        };
        Throttle {
            path,
            unit,
            failures,
            not_before_ms,
        }
    }

    /// The wait after `failures` wrong passphrases in a row: the unit, then
    /// doubling, up to fifteen minutes.
    fn delay(&self, failures: u32) -> Duration {
        if failures == 0 {
            return Duration::ZERO;
        }
        let factor = 1u32.checked_shl(failures - 1).unwrap_or(u32::MAX);
        self.unit.saturating_mul(factor).min(LONGEST)
    }

    /// How long until an attempt will be evaluated, if it would not be now.
    pub fn wait(&self, now_ms: u64) -> Option<Duration> {
        (self.failures > 0 && now_ms < self.not_before_ms)
            .then(|| Duration::from_millis(self.not_before_ms - now_ms))
    }

    /// Wrong passphrases since the last right one.
    #[cfg(test)]
    pub fn failures(&self) -> u32 {
        self.failures
    }

    /// Start an attempt: refused with the time left if a wait is in force,
    /// otherwise counted as a failure until [`Throttle::succeeded`] says it
    /// was not. Refused, too, if the count cannot be written down.
    pub fn begin(&mut self, now_ms: u64) -> Result<(), Refused> {
        if let Some(left) = self.wait(now_ms) {
            return Err(Refused::Wait(left));
        }
        self.failures = self.failures.saturating_add(1);
        self.not_before_ms = now_ms + self.delay(self.failures).as_millis() as u64;
        self.persist().map_err(Refused::Unrecorded)
    }

    /// The attempt begun last was wrong: its wait runs from now, not from
    /// when the evaluation started, however long that took.
    pub fn failed(&mut self, now_ms: u64) {
        self.not_before_ms = now_ms + self.delay(self.failures).as_millis() as u64;
        // Already counted and written by `begin`; this only moves the time.
        let _ = self.persist();
    }

    /// The attempt begun last was right: no wait, no count.
    pub fn succeeded(&mut self) {
        self.failures = 0;
        self.not_before_ms = 0;
        // If this cannot be written the old count stands after a restart,
        // which costs the owner one wait and an attacker nothing.
        let _ = self.persist();
    }

    fn persist(&self) -> Result<(), String> {
        write_private(
            &self.path,
            format!("{} {}\n", self.failures, self.not_before_ms).as_bytes(),
        )
        .map_err(|e| format!("{e:#}"))
    }
}

/// Why an attempt was not evaluated.
#[derive(Debug)]
pub enum Refused {
    /// A wait is in force, for this much longer.
    Wait(Duration),
    /// The attempt could not be counted, so it is not made.
    Unrecorded(String),
}

/// "4 s", "2 min".
pub fn words(d: Duration) -> String {
    let s = d.as_secs_f64().ceil() as u64;
    if s >= 120 {
        format!("{} min", s.div_ceil(60))
    } else {
        format!("{} s", s.max(1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const UNIT: Duration = Duration::from_secs(1);

    #[test]
    fn the_wait_grows_and_resets() {
        let dir = tempfile::tempdir().unwrap();
        let mut t = Throttle::load(dir.path(), UNIT);
        let mut now = 1_000_000;
        assert!(t.wait(now).is_none());

        let mut waits = Vec::new();
        for _ in 0..5 {
            t.begin(now).unwrap();
            let wait = t.wait(now).unwrap();
            // A second attempt inside the wait is not evaluated or counted.
            let before = t.failures();
            assert!(matches!(t.begin(now), Err(Refused::Wait(_))));
            assert_eq!(t.failures(), before);
            waits.push(wait.as_secs());
            now += wait.as_millis() as u64;
            assert!(t.wait(now).is_none());
        }
        assert_eq!(waits, [1, 2, 4, 8, 16]);

        t.begin(now).unwrap();
        t.succeeded();
        assert_eq!(t.failures(), 0);
        assert!(t.wait(now).is_none());
        t.begin(now).unwrap();
        assert_eq!(t.wait(now).unwrap().as_secs(), 1, "it starts over");
    }

    #[test]
    fn the_wait_is_capped() {
        let dir = tempfile::tempdir().unwrap();
        let mut t = Throttle::load(dir.path(), UNIT);
        let mut now = 0;
        for _ in 0..40 {
            t.begin(now).unwrap();
            now = t.not_before_ms;
        }
        t.begin(now).unwrap();
        assert_eq!(t.wait(now).unwrap(), LONGEST);
    }

    #[test]
    fn the_wait_survives_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let now = 5_000_000;
        {
            let mut t = Throttle::load(dir.path(), UNIT);
            for i in 0..3 {
                t.begin(now + i * 10_000).unwrap();
            }
        }
        let t = Throttle::load(dir.path(), UNIT);
        assert_eq!(t.failures(), 3);
        let at = now + 20_000;
        assert_eq!(t.wait(at).unwrap().as_secs(), 4);
        assert!(t.wait(at + 4_000).is_none());

        // An attempt begun and never finished (the service was stopped
        // mid-guess) counts as a failure.
        let mut t = Throttle::load(dir.path(), UNIT);
        t.begin(at + 4_000).unwrap();
        drop(t);
        assert_eq!(Throttle::load(dir.path(), UNIT).failures(), 4);

        let mut t = Throttle::load(dir.path(), UNIT);
        t.succeeded();
        assert_eq!(Throttle::load(dir.path(), UNIT).failures(), 0);
    }

    #[test]
    fn a_damaged_counter_waits_longest() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(FILE), "garbage").unwrap();
        let t = Throttle::load(dir.path(), UNIT);
        assert!(t.wait(now_ms()).unwrap() > Duration::from_secs(14 * 60));
        assert_eq!(words(Duration::from_millis(3_200)), "4 s");
        assert_eq!(words(Duration::from_secs(600)), "10 min");
    }
}
