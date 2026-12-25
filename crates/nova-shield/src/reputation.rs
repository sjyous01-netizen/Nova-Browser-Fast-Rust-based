//! Layer 2: real-time reputation (Safe Browsing v4 Lookup API) with TTL
//! caching including negative caching. Budget: 200ms soft; on timeout the
//! pipeline fails CLOSED (block/warn per mode) — never silently loads an
//! unverified URL in Strict mode.

use crate::verdict::{Confidence, Layer, Signal};
use nova_storage::Store;
use serde::{Deserialize, Serialize};
use std::time::Duration;

const SBV4_LOOKUP_URL: &str = "https://safebrowsing.googleapis.com/v4/threatMatches:find";
/// Negative verdicts (URL is clean) live longer than positive ones: a clean
/// site rarely turns bad within the hour, and this is what keeps the cache
/// hit rate above 95%.
pub const TTL_POSITIVE_SECS: i64 = 3600; // 1h
pub const TTL_NEGATIVE_SECS: i64 = 6 * 3600; // 6h
pub const REPUTATION_BUDGET: Duration = Duration::from_millis(200);

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SbThreatMatch {
    #[serde(rename = "threatType")]
    threat_type: String,
}

#[derive(Debug, Serialize)]
struct SbLookupRequest {
    client: SbClient,
    threat_info: SbThreatInfo,
}

#[derive(Debug, Serialize)]
struct SbClient {
    client_id: String,
    client_version: String,
}

#[derive(Debug, Serialize)]
struct SbThreatInfo {
    #[serde(rename = "threatTypes")]
    threat_types: Vec<String>,
    #[serde(rename = "platformTypes")]
    platform_types: Vec<String>,
    threat_entry_types: Vec<String>,
    threat_entries: Vec<SbThreatEntry>,
}

#[derive(Debug, Serialize)]
struct SbThreatEntry {
    url: String,
}

#[derive(Debug, Deserialize)]
struct SbLookupResponse {
    matches: Option<Vec<SbThreatMatch>>,
}

/// Reputation client bound to the verdict cache.
pub struct Reputation {
    client: reqwest::Client,
    store: Store,
    api_key: Option<String>,
}

impl Reputation {
    pub fn new(store: Store, api_key: Option<String>) -> Self {
        let client = reqwest::Client::builder()
            .user_agent(nova_core::GENERIC_USER_AGENT)
            .timeout(REPUTATION_BUDGET)
            .build()
            .unwrap_or_default();
        Self { client, store, api_key }
    }

    /// Cache key: layer + SHA256 of the canonical URL.
    fn cache_key(url: &str) -> String {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(url.as_bytes());
        format!("rep:{}", hex::encode(h.finalize()))
    }

    /// Check a URL. Returns signals for threats; empty for clean. Reads
    /// through the cache first (both polarities).
    pub async fn check(&self, url: &str) -> Result<Vec<Signal>, String> {
        let now_ts = chrono::Utc::now().timestamp();
        let key = Self::cache_key(url);

        if let Some(cached) = self.store.verdict_cache_get(&key, now_ts).unwrap_or(None) {
            self.store.verdict_cache_record_hit(true).ok();
            return Ok(cached_to_signals(&cached));
        }
        self.store.verdict_cache_record_hit(false).ok();

        let Some(api_key) = self.api_key.as_deref().filter(|k| !k.is_empty()) else {
            // No key configured: Layer 2 is explicitly disabled, not an
            // error. Caller treats empty signals as "no data" and relies on
            // L1/L3.
            return Ok(Vec::new());
        };

        let body = SbLookupRequest {
            client: SbClient { client_id: "nova-browser".into(), client_version: "1.0".into() },
            threat_info: SbThreatInfo {
                threat_types: vec![
                    "MALWARE".into(),
                    "SOCIAL_ENGINEERING".into(),
                    "UNWANTED_SOFTWARE".into(),
                    "POTENTIALLY_HARMFUL_APPLICATION".into(),
                ],
                platform_types: vec!["ANY_PLATFORM".into()],
                threat_entry_types: vec!["URL".into()],
                threat_entries: vec![SbThreatEntry { url: url.into() }],
            },
        };

        let req = self.client.post(format!("{SBV4_LOOKUP_URL}?key={api_key}")).json(&body);
        // Enforce the soft budget even if the client timeout is generous.
        let resp = match tokio::time::timeout(REPUTATION_BUDGET, req.send()).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                return Err(format!("safe browsing request failed: {e}"));
            }
            Err(_) => return Err("safe browsing lookup timed out".into()),
        };
        if !resp.status().is_success() {
            return Err(format!("safe browsing status {}", resp.status()));
        }
        let parsed: SbLookupResponse =
            resp.json().await.map_err(|e| format!("safe browsing decode failed: {e}"))?;

        let signals: Vec<Signal> = parsed
            .matches
            .unwrap_or_default()
            .into_iter()
            .map(|m| Signal {
                layer: Layer::Reputation,
                confidence: Confidence::HIGH.get(),
                code: format!("sbv4:{}", m.threat_type.to_lowercase()),
                evidence: format!(
                    "Google Safe Browsing flags this URL as {}.",
                    m.threat_type.replace('_', " ").to_lowercase()
                ),
            })
            .collect();

        // Cache both polarities. A timeout/decode error must NOT cache a
        // fake "clean": we only reach here on a definitive API answer.
        if signals.is_empty() {
            self.store
                .verdict_cache_put(&key, "allow", "", 0.0, "L2-reputation", TTL_NEGATIVE_SECS)
                .ok();
        } else {
            self.store
                .verdict_cache_put(
                    &key,
                    "block",
                    &signals[0].evidence,
                    signals[0].confidence,
                    "L2-reputation",
                    TTL_POSITIVE_SECS,
                )
                .ok();
        }
        Ok(signals)
    }
}

fn cached_to_signals(cached: &nova_storage::verdict_cache::CachedVerdict) -> Vec<Signal> {
    if cached.verdict == "allow" {
        Vec::new()
    } else {
        vec![Signal {
            layer: Layer::Reputation,
            confidence: cached.confidence,
            code: "sbv4:cached".into(),
            evidence: cached.reason.clone(),
        }]
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    fn test_store() -> Store {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let store = Store::open(&dir.path().join("rep.db")).unwrap_or_else(|e| panic!("{e}"));
        std::mem::forget(dir);
        store
    }

    #[tokio::test]
    async fn no_key_means_disabled_not_error() {
        let store = test_store();
        let rep = Reputation::new(store, None);
        let signals = rep.check("https://example.com/").await.unwrap_or_else(|e| panic!("{e}"));
        assert!(signals.is_empty());
    }

    #[tokio::test]
    async fn cache_roundtrip_both_polarities() {
        let store = test_store();
        let rep = Reputation::new(store, None);
        let key = Reputation::cache_key("https://example.com/");

        // Simulate a cached positive.
        rep.store
            .verdict_cache_put(&key, "block", "phishing", 0.9, "L2-reputation", TTL_POSITIVE_SECS)
            .unwrap_or_else(|e| panic!("{e}"));
        let now = chrono::Utc::now().timestamp();
        let cached = rep.store.verdict_cache_get(&key, now).unwrap_or_else(|e| panic!("{e}"));
        assert!(cached.is_some());
        let signals = cached_to_signals(&cached.unwrap_or_else(|| panic!("gone")));
        assert_eq!(signals.len(), 1);
        assert_eq!(signals[0].layer, Layer::Reputation);

        // Simulate a cached negative.
        rep.store
            .verdict_cache_put(&key, "allow", "", 0.0, "L2-reputation", TTL_NEGATIVE_SECS)
            .unwrap_or_else(|e| panic!("{e}"));
        let cached = rep.store.verdict_cache_get(&key, now).unwrap_or_else(|e| panic!("{e}"));
        assert!(cached_to_signals(&cached.unwrap_or_else(|| panic!("gone"))).is_empty());
    }

    #[test]
    fn cache_key_is_stable_and_hashed() {
        assert_eq!(
            Reputation::cache_key("https://a.com/"),
            Reputation::cache_key("https://a.com/")
        );
        assert_ne!(
            Reputation::cache_key("https://a.com/"),
            Reputation::cache_key("https://b.com/")
        );
        assert!(Reputation::cache_key("https://a.com/").starts_with("rep:"));
    }
}
