//! Domain age via RDAP (Layer 3): newly-registered domains (<30 days) are
//! flagged. Results cached in the verdict cache with a 24h TTL so a domain
//! is looked up at most once a day.

use crate::verdict::{Confidence, Layer, Signal};
use nova_core::url_util::UrlInfo;
use nova_storage::Store;

const TTL_SECS: i64 = 24 * 3600;
pub const NEW_DOMAIN_DAYS: i64 = 30;

pub struct DomainAge {
    client: reqwest::Client,
    store: Store,
}

impl DomainAge {
    pub fn new(store: Store) -> Self {
        let client = reqwest::Client::builder()
            .user_agent(nova_core::GENERIC_USER_AGENT)
            .timeout(std::time::Duration::from_millis(700))
            .build()
            .unwrap_or_default();
        Self { client, store }
    }

    fn cache_key(domain: &str) -> String {
        format!("rdap:age:{domain}")
    }

    /// Check registration age of the registrable domain. Returns signals;
    /// errors (RDAP unreachable, no data) yield NO signal — domain age is
    /// evidence, not a gate, and must not block on infrastructure failure.
    pub async fn check(&self, info: &UrlInfo) -> Vec<Signal> {
        let Some(rd) = &info.registrable_domain else {
            return Vec::new();
        };
        let now_ts = chrono::Utc::now().timestamp();
        let key = Self::cache_key(rd);

        // Cached age? (positive or negative "no data")
        if let Ok(Some(cached)) = self.store.verdict_cache_get(&key, now_ts) {
            if let Ok(age_days) = cached.reason.parse::<i64>() {
                return age_signal(age_days, &cached.verdict);
            }
            return Vec::new();
        }

        // IANA bootstrap: rdap.org proxies to the right registry — one
        // well-known endpoint instead of shipping a bootstrap table.
        let url = format!("https://rdap.org/domain/{rd}");
        let Ok(resp) = self.client.get(&url).send().await else {
            return Vec::new(); // offline/timeout: no signal, not an error
        };
        if !resp.status().is_success() {
            // 404 = registry has no RDAP or domain unknown: cache "no data".
            self.store.verdict_cache_put(&key, "nodata", "0", 0.0, "L3-heuristic", TTL_SECS).ok();
            return Vec::new();
        }
        let Ok(json) = resp.json::<serde_json::Value>().await else {
            return Vec::new();
        };

        // RDAP events: [{eventAction: "registration", eventDate: "..."}]
        let reg_date = json.get("events").and_then(|e| e.as_array()).and_then(|events| {
            events
                .iter()
                .find(|ev| ev.get("eventAction").and_then(|a| a.as_str()) == Some("registration"))
                .and_then(|ev| ev.get("eventDate"))
                .and_then(|d| d.as_str())
                .map(str::to_string)
        });

        let Some(reg_date) = reg_date else {
            self.store.verdict_cache_put(&key, "nodata", "0", 0.0, "L3-heuristic", TTL_SECS).ok();
            return Vec::new();
        };
        let Ok(dt) = chrono::DateTime::parse_from_rfc3339(&reg_date) else {
            return Vec::new();
        };
        let age_days = (now_ts - dt.timestamp()) / 86_400;
        // Cache the numeric age; verdict column carries "new"/"old".
        let verdict = if age_days < NEW_DOMAIN_DAYS { "new" } else { "old" };
        self.store
            .verdict_cache_put(&key, verdict, &age_days.to_string(), 0.0, "L3-heuristic", TTL_SECS)
            .ok();
        age_signal(age_days, verdict)
    }
}

fn age_signal(age_days: i64, verdict: &str) -> Vec<Signal> {
    match verdict {
        "new" => vec![Signal {
            layer: Layer::Heuristic,
            confidence: if age_days < 7 { Confidence::MEDIUM.get() } else { 0.45 },
            code: "domain-age:new".into(),
            evidence: format!(
                "This domain was registered only {age_days} day{} ago. Most phishing sites are brand-new.",
                if age_days == 1 { "" } else { "s" }
            ),
        }],
        _ => Vec::new(),
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    #[test]
    fn age_signal_thresholds() {
        assert!(age_signal(3, "new")[0].confidence >= 0.55);
        assert!(age_signal(25, "new")[0].confidence < 0.5);
        assert!(age_signal(400, "old").is_empty());
    }

    #[tokio::test]
    async fn ip_literal_skipped() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let store = Store::open(&dir.path().join("age.db")).unwrap_or_else(|e| panic!("{e}"));
        let da = DomainAge::new(store);
        let info = UrlInfo::parse("http://192.168.0.1/x").unwrap_or_else(|e| panic!("{e}"));
        assert!(da.check(&info).await.is_empty());
    }

    #[tokio::test]
    async fn cached_age_short_circuits() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let store = Store::open(&dir.path().join("age2.db")).unwrap_or_else(|e| panic!("{e}"));
        let da = DomainAge::new(store.clone());
        let key = DomainAge::cache_key("example.com");
        // Pre-seed a cached "new" domain age of 2 days.
        store
            .verdict_cache_put(&key, "new", "2", 0.0, "L3-heuristic", TTL_SECS)
            .unwrap_or_else(|e| panic!("{e}"));
        let info = UrlInfo::parse("https://www.example.com/").unwrap_or_else(|e| panic!("{e}"));
        let sigs = da.check(&info).await;
        assert_eq!(sigs.len(), 1);
        assert_eq!(sigs[0].code, "domain-age:new");
        assert!(sigs[0].evidence.contains("2 day"));
    }
}
