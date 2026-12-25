//! nova-core: shared foundation for every Nova crate.
//!
//! Why this exists: dependency inversion. Every higher-level crate talks to
//! shared types defined here instead of importing each other's internals, so
//! the workspace stays loosely coupled and the shield can evolve without
//! dragging the UI along.

pub mod config;
pub mod error;
pub mod events;
pub mod url_util;

pub use config::{NovaConfig, ShieldMode as ConfigShieldMode};
pub use error::{NovaError, NovaResult};

/// Nova's internal scheme (`nova://settings`, `nova://newtab`, ...).
pub const NOVA_SCHEME: &str = "nova";

/// User-Agent Nova identifies itself with for browser-level HTTP (downloads,
/// feed fetches, reputation lookups). Deliberately generic — no build
/// fingerprint leakage.
pub const GENERIC_USER_AGENT: &str = "Nova/1.0 (compatible; NovaBrowser)";

/// Convert a `chrono` timestamp into an RFC3339 string used across the DB and
/// the IPC surface. Keeping one representation avoids subtle format drift
/// between storage and UI.
pub fn timestamp_rfc3339(ts: i64) -> String {
    chrono::DateTime::from_timestamp(ts, 0)
        .map(|dt| dt.to_rfc3339())
        .unwrap_or_else(|| "1970-01-01T00:00:00+00:00".to_string())
}

/// Parse an RFC3339 string back into a unix timestamp. Returns `None` on
/// malformed input instead of panicking — logs and caches feed it directly
/// from untrusted sources.
pub fn parse_rfc3339(s: &str) -> Option<i64> {
    chrono::DateTime::parse_from_rfc3339(s).ok().map(|dt| dt.timestamp())
}

/// Relative-time helper for UI ("3m ago"). English only by design: Nova's UI
/// language is English while the app is internationalised at the feed layer.
pub fn relative_time(ts: i64, now: i64) -> String {
    let delta = now.saturating_sub(ts);
    if delta < 60 {
        "just now".into()
    } else if delta < 3600 {
        format!("{}m ago", delta / 60)
    } else if delta < 86_400 {
        format!("{}h ago", delta / 3600)
    } else {
        format!("{}d ago", delta / 86_400)
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    #[test]
    fn relative_time_buckets() {
        let now = 1_700_000_000;
        assert_eq!(relative_time(now - 30, now), "just now");
        assert_eq!(relative_time(now - 300, now), "5m ago");
        assert_eq!(relative_time(now - 7200, now), "2h ago");
        assert_eq!(relative_time(now - 3 * 86_400, now), "3d ago");
    }

    #[test]
    fn timestamp_roundtrip() {
        let ts = 1_700_000_123;
        let s = timestamp_rfc3339(ts);
        assert_eq!(parse_rfc3339(&s), Some(ts));
    }
}
