/*!
 * What a Node writes to stdout when it runs verbose: who connects and disconnects, handshakes, pings and
 * ID changes, each with a UTC timestamp.
 *
 * Verbose is local to a Node. It is not part of the [crate::node::NodeSettings] (users never learn it) and it can
 * be switched at any moment without disconnecting anybody. The content of messages, MACs and keys are never
 * logged, and anything a peer chose (like its ID) is escaped, so a peer can't forge lines of the log.
 */

use std::{
    fmt,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use crate::client::p2p::UserID;

/// A handle to the log of a Node. Clones share the same verbose switch.
#[derive(Clone, Debug, Default)]
pub struct NodeLog {
    verbose: Arc<AtomicBool>,
}

impl NodeLog {
    pub fn new(verbose: bool) -> Self {
        NodeLog {
            verbose: Arc::new(AtomicBool::new(verbose)),
        }
    }

    pub fn set_verbose(&self, on: bool) {
        self.verbose.store(on, Ordering::Relaxed);
    }

    pub fn is_verbose(&self) -> bool {
        self.verbose.load(Ordering::Relaxed)
    }

    /// Prints a line with the current time, only when verbose.
    pub fn info(&self, line: fmt::Arguments<'_>) {
        if self.is_verbose() {
            println!("[{}] {line}", timestamp(unix_now()));
        }
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Text that came from a peer, quoted and escaped (no newlines or control characters survive).
pub fn quoted(text: &str) -> String {
    format!("{text:?}")
}

/// A user ID as it can safely be written to the log.
pub fn id_text(id: &UserID) -> String {
    let end = id.iter().position(|b| *b == 0).unwrap_or(id.len());
    quoted(&String::from_utf8_lossy(&id[..end]))
}

/// `2026-12-16T10:00:00Z` for the given seconds since the Unix epoch.
pub fn timestamp(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rest = secs % 86_400;

    // days since 1970-01-01 to a civil date (Howard Hinnant's algorithm)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let mp = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = year_of_era + era * 400 + i64::from(month <= 2);

    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3_600,
        rest % 3_600 / 60,
        rest % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_are_utc() {
        assert_eq!(timestamp(0), "1970-01-01T00:00:00Z");
        assert_eq!(timestamp(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(timestamp(1_781_604_615), "2026-06-16T10:10:15Z");
    }

    #[test]
    fn peer_text_cannot_forge_lines() {
        let mut id = [0u8; crate::USER_ID_SIZE];
        let raw = b"a\nb\x1b[0mc";
        id[..raw.len()].copy_from_slice(raw);
        let text = id_text(&id);
        assert!(!text.contains('\n') && !text.contains('\x1b'));
        assert!(!quoted("x\r\ny").contains('\n'));
    }

    #[test]
    fn switch_is_shared_between_clones() {
        let log = NodeLog::new(false);
        let other = log.clone();
        other.set_verbose(true);
        assert!(log.is_verbose());
    }
}
