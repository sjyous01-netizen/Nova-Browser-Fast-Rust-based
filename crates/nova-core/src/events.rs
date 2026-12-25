//! Typed event payloads for the Tauri event bus. The chrome UI subscribes to
//! these; backend crates emit them. Keeping payloads typed prevents drift
//! between emitter and consumer.

use serde::{Deserialize, Serialize};

/// Emitted after every shield verdict (allow, warn, block) so the Threat
/// Monitor dashboard renders in real time.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatEvent {
    pub timestamp: i64,
    pub url: String,
    pub host: String,
    /// Which layer produced the verdict: "L1-list", "L2-reputation",
    /// "L3-heuristic", "L4-content", "L5-download".
    pub layer: String,
    /// "block" | "warn" | "allow"
    pub action: String,
    /// Human-readable evidence shown on the block page.
    pub reason: String,
    /// Confidence 0.0–1.0.
    pub confidence: f64,
}

/// Live progress of a feed source refresh (Discover page status dots).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeedRefreshEvent {
    pub source_url: String,
    pub state: String, // "start" | "done" | "skipped" | "error"
    pub items: u32,
    pub message: String,
}

/// Download lifecycle notifications.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DownloadEventMsg {
    pub id: String,
    pub state: String, // "started" | "progress" | "paused" | "completed" | "cancelled" | "failed"
    pub received: u64,
    pub total: Option<u64>,
    pub speed_bps: Option<u64>,
}

/// Tab lifecycle events the frontend tab strip reacts to.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TabEvent {
    pub tab_id: String,
    pub event: String, // "created" | "closed" | "activated" | "moved" | "updated" | "hibernated"
    pub index: Option<usize>,
}

/// Vault lock-state changes for the toolbar icon.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultEvent {
    pub locked: bool,
    pub reason: String, // "user" | "timeout" | "unlock" | "autofill-blocked"
}

/// Shield mode switched (Strict/Balanced) — settings UI + block page obey.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShieldModeEvent {
    pub mode: String, // "strict" | "balanced"
}

/// Session was salvaged after a crash — shown once on restore.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionRestoredEvent {
    pub tabs: usize,
    pub crashed: bool,
}
