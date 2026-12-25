//! Event catalog: every `app.emit` event name + payload shape, in one
//! place, so the frontend listeners and Rust emitters can never drift.

/// A tab's visible state changed (title/url/loading/pin/mute/hibernate).
pub const TAB_UPDATED: &str = "tabs://updated";
/// A tab was created / closed / moved / activated. Payload: all tabs.
pub const TABS_SYNC: &str = "tabs://sync";
/// Download progress tick. Payload: { id, received, total, state }.
pub const DOWNLOAD_PROGRESS: &str = "downloads://progress";
/// A download finished (or failed). Payload: DownloadRecord.
pub const DOWNLOAD_DONE: &str = "downloads://done";
/// A shield verdict arrived for the current navigation.
pub const SHIELD_VERDICT: &str = "shield://verdict";
/// Content-script (L4) report produced a new verdict for a tab.
pub const SHIELD_CONTENT: &str = "shield://content";
/// Vault auto-locked after inactivity.
pub const VAULT_LOCKED: &str = "vault://locked";
/// Password typed on a domain where a saved credential exists for a
/// DIFFERENT domain — possible phishing correlation.
pub const VAULT_MISMATCH_WARNING: &str = "vault://mismatch";
/// Discover: feed refresh finished (grid can re-read from cache).
pub const DISCOVER_REFRESHED: &str = "discover://refreshed";
/// Discover: trending topics recomputed.
pub const DISCOVER_TRENDING: &str = "discover://trending";
/// Config was updated (settings screen or hot-reload of the TOML file).
pub const CONFIG_CHANGED: &str = "config://changed";
