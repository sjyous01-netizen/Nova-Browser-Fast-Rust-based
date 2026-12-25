//! One-click phishing reporting (block page / omnibox button). Submits to
//! PhishTank (app key optional) and Google Safe Browsing report endpoint,
//! always saving a local copy in the threat log.

use nova_storage::Store;

pub struct Reporter {
    client: reqwest::Client,
    store: Store,
    phishtank_key: Option<String>,
}

impl Reporter {
    pub fn new(store: Store, phishtank_key: Option<String>) -> Self {
        let client = reqwest::Client::builder()
            .user_agent(nova_core::GENERIC_USER_AGENT)
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .unwrap_or_default();
        Self { client, store, phishtank_key }
    }

    /// Report a URL. Local copy is written FIRST (works offline); remote
    /// submissions are best-effort and reported per-target.
    pub async fn report(&self, url: &str, host: &str) -> Vec<(String, Result<(), String>)> {
        // Local record always succeeds (unless the DB is broken).
        let entry = nova_storage::threat_log::ThreatLogEntry {
            id: 0,
            timestamp: chrono::Utc::now().timestamp(),
            url: url.to_string(),
            host: host.to_string(),
            layer: "user".into(),
            action: "reported".into(),
            reason: "reported by user".into(),
            confidence: 1.0,
        };
        let local = self.store.threat_log_insert(&entry).map(|_| ()).map_err(|e| e.to_string());
        let mut results = vec![("local".to_string(), local)];

        // Google report-abuse endpoint (keyless).
        let g = self
            .client
            .post("https://safebrowsing.google.com/safebrowsing/report_phish/")
            .form(&[("url", url)])
            .send()
            .await;
        let g: Result<(), String> = match g {
            Ok(resp) if resp.status().is_success() => Ok(()),
            Ok(resp) => Err(format!("google report rejected: {}", resp.status())),
            Err(e) => Err(e.to_string()),
        };
        results.push(("google".into(), g));

        // PhishTank submissions API (needs app key).
        if let Some(key) = self.phishtank_key.as_deref().filter(|k| !k.is_empty()) {
            let p = self
                .client
                .post("https://checkurl.phishtank.com/checkurl/")
                .form(&[("url", url), ("format", "json"), ("app_key", key)])
                .send()
                .await;
            let p: Result<(), String> = match p {
                Ok(resp) if resp.status().is_success() => Ok(()),
                Ok(resp) => Err(format!("phishtank rejected: {}", resp.status())),
                Err(e) => Err(e.to_string()),
            };
            results.push(("phishtank".into(), p));
        }
        results
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn local_copy_always_written() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let store = Store::open(&dir.path().join("r.db")).unwrap_or_else(|e| panic!("{e}"));
        let reporter = Reporter::new(store.clone(), None);
        // Offline environment: google call fails, local succeeds.
        let results = reporter.report("https://phish.example.top/", "phish.example.top").await;
        assert!(results.iter().any(|(name, r)| name == "local" && r.is_ok()), "{results:?}");
        let logged = store.threat_log_recent(5).unwrap_or_else(|e| panic!("{e}"));
        assert!(logged.iter().any(|e| e.action == "reported"));
    }
}
