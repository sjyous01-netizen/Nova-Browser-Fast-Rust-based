//! nova-shield: the zero-tolerance phishing engine.
//!
//! Pipeline order per navigation (all async, UI never blocked):
//!   0. shortener pre-expansion (bounded, best-effort)
//!   1. L1 exact lists — in-memory, <1ms, no I/O
//!   2. L2 reputation — TTL-cached cloud lookup, 200ms budget
//!
//!   3. L3 heuristics — homograph/typosquat/age/signals produce the
//!      verdict (Strict = fail-closed on any signal; Balanced thresholds)
//!   4. L4 content inspection runs post-load via injected JS
//!   5. L5 download guard runs when a download starts
//!
//! Every verdict is written to the threat log and pushed to the UI event
//! bus by the caller (nova-ui), keeping this crate UI-agnostic.

pub mod content;
pub mod download_guard;
pub mod heuristics;
pub mod lists;
pub mod report;
pub mod reputation;
pub mod verdict;

use crate::verdict::{decide_action, Action, Layer, Signal, Verdict};
use nova_core::config::{ConfigHandle, ShieldMode};
use nova_core::url_util::UrlInfo;
use nova_storage::Store;
use std::sync::Arc;
use tracing::warn;

pub use content::ContentReport;
pub use lists::{FeedUpdater, ListStore, ThreatHashes};
pub use report::Reporter;
pub use reputation::Reputation;

/// The shield: owns the list store, reputation client and helpers. Cloned
/// around as an Arc by nova-ui.
pub struct Shield {
    pub lists: Arc<ListStore>,
    pub reputation: Reputation,
    pub domain_age: heuristics::domain_age::DomainAge,
    pub store: Store,
    pub config: ConfigHandle,
    http: reqwest::Client,
}

impl Shield {
    pub fn new(store: Store, config: ConfigHandle) -> Self {
        let cfg = config.get();
        let lists = Arc::new(ListStore::new());

        // Load bundled Day-0 lists synchronously — the first navigation
        // must already be protected.
        for (name, urls) in lists::bundled_lists() {
            lists.set_list(ThreatHashes::from_urls(leak_name(name), urls));
        }

        let reputation = Reputation::new(store.clone(), cfg.api_keys.safe_browsing.clone());
        let domain_age = heuristics::domain_age::DomainAge::new(store.clone());
        let http = reqwest::Client::builder()
            .user_agent(nova_core::GENERIC_USER_AGENT)
            .timeout(std::time::Duration::from_secs(5))
            .build()
            .unwrap_or_default();

        Self { lists, reputation, domain_age, store, config, http }
    }

    /// Full pre-navigation check. `original_url` is what the user clicked;
    /// shortener expansion may replace it with the final destination.
    pub async fn check_navigation(&self, url: &str) -> Verdict {
        let cfg = self.config.get();
        let mode = cfg.shield.mode;

        // Layer 0: expand shorteners so we judge the destination.
        let effective_url = heuristics::shortener::expand(&self.http, url).await;
        let Ok(info) = UrlInfo::parse(&effective_url) else {
            // Unparseable: cannot verify ⇒ fail closed in Strict, allow in
            // Balanced (browsers must still open plain hostnames etc).
            return match mode {
                ShieldMode::Strict => blocked_unparseable(url),
                ShieldMode::Balanced => Verdict::allow(url, ""),
            };
        };

        let mut signals: Vec<Signal> = Vec::new();
        let mut impersonates: Option<String> = None;

        // ---- Layer 1: exact lists (hot path, no I/O) ----
        if let Some(list_name) = self.lists.find_hit(&effective_url) {
            signals.push(Signal {
                layer: Layer::List,
                confidence: 0.99,
                code: format!("list:{list_name}"),
                evidence: format!(
                    "This exact address appears on the {list_name} phishing/malware block list."
                ),
            });
        }

        // ---- Layer 3 pure heuristics (fast, local) ----
        signals.extend(heuristics::check_all(&info, &effective_url));
        if let Some(sig) = signals.iter().find(|s| s.code == "typosquat:brand-subdomain") {
            // Extract the brand for the block-page headline.
            let brand = sig.evidence.split('\'').nth(1).unwrap_or_default().to_string();
            if !brand.is_empty() {
                impersonates = Some(brand);
            }
        }

        // ---- Layer 2: reputation (only when L1/L3 are inconclusive) ----
        let has_strong = signals.iter().any(|s| s.confidence >= 0.8);
        if !has_strong && cfg.shield.enable_reputation_api {
            match self.reputation.check(&effective_url).await {
                Ok(rep_signals) => signals.extend(rep_signals),
                Err(e) => {
                    // Fail-closed: reputation unavailable while enabled.
                    // Strict ⇒ block; Balanced ⇒ warn interstitial.
                    warn!(%e, "reputation check failed; failing closed");
                    let conf = if mode == ShieldMode::Strict { 0.95 } else { 0.6 };
                    signals.push(Signal {
                        layer: Layer::Reputation,
                        confidence: conf,
                        code: "reputation:unavailable".into(),
                        evidence:
                            "The reputation service could not be reached, so this site could not be verified."
                                .into(),
                    });
                }
            }
        }

        // ---- Layer 3 I/O heuristic: domain age (skipped for local hosts) ----
        if cfg.shield.enable_domain_age && !info.is_ip_literal {
            signals.extend(self.domain_age.check(&info).await);
        }

        // ---- Decision ----
        // `best` = index of the strongest signal, used for the primary
        // reason shown on the interstitial.
        let (action, confidence, best) = decide_action(&signals, mode);
        let primary_reason =
            if signals.is_empty() { String::new() } else { signals[best].evidence.clone() };

        let verdict = Verdict {
            url: url.to_string(),
            effective_url: effective_url.clone(),
            host: info.host.clone(),
            action,
            signals,
            confidence,
            primary_reason,
            from_cache: false,
            impersonates,
        };

        // Log every non-allow verdict (allow visits go to history via UI).
        if verdict.action != Action::Allow {
            self.log_verdict(&verdict);
        }
        verdict
    }

    /// L4: evaluate a content report posted by the injected script. Called
    /// by nova-ui's JS bridge. Returns the verdict update for the tab.
    pub async fn check_content_report(
        &self,
        report: ContentReport,
        page_url: &str,
    ) -> Option<Verdict> {
        let signals = report.to_signals();
        if signals.is_empty() {
            return None; // password-typed events go to the vault, not here
        }
        let mode = self.config.get().shield.mode;
        let (action, confidence, _best) = decide_action(&signals, mode);
        let host = UrlInfo::parse(page_url).map(|i| i.host).unwrap_or_default();
        let verdict = Verdict {
            url: page_url.to_string(),
            effective_url: page_url.to_string(),
            host,
            action,
            signals,
            confidence,
            primary_reason: String::new(),
            from_cache: false,
            impersonates: None,
        };
        if verdict.action != Action::Allow {
            self.log_verdict(&verdict);
        }
        Some(verdict)
    }

    /// L5: download inspection entry point.
    pub async fn check_download(
        &self,
        filename: &str,
        url: &str,
    ) -> (download_guard::DownloadDecision, Vec<Signal>) {
        let host_flagged = UrlInfo::parse(url)
            .map(|i| self.store.threat_host_is_flagged(&i.host).unwrap_or(false))
            .unwrap_or(false);
        let (decision, signals) = download_guard::inspect(filename, url, host_flagged);

        // Optional VirusTotal hash check happens later (after download
        // completes) — hash is unknown upfront. Wired in nova-ui.
        if !signals.is_empty() {
            let host = UrlInfo::parse(url).map(|i| i.host).unwrap_or_default();
            let action = if decision == download_guard::DownloadDecision::Quarantine(String::new())
                || signals.iter().any(|s| s.confidence >= 0.8)
            {
                "block"
            } else {
                "warn"
            };
            let entry = nova_storage::threat_log::ThreatLogEntry {
                id: 0,
                timestamp: chrono::Utc::now().timestamp(),
                url: url.to_string(),
                host,
                layer: "L5-download".into(),
                action: action.into(),
                reason: signals[0].evidence.clone(),
                confidence: signals[0].confidence,
            };
            self.store.threat_log_insert(&entry).ok();
        }
        (decision, signals)
    }

    fn log_verdict(&self, v: &Verdict) {
        let entry = nova_storage::threat_log::ThreatLogEntry {
            id: 0,
            timestamp: chrono::Utc::now().timestamp(),
            url: v.url.clone(),
            host: v.host.clone(),
            layer: v.signals.first().map(|s| s.layer.as_str().to_string()).unwrap_or_default(),
            action: v.action.as_str().into(),
            reason: v.primary_reason.clone(),
            confidence: v.confidence,
        };
        self.store.threat_log_insert(&entry).ok();
    }

    /// Start background feed refresh (every 30 min) + initial warm.
    pub fn start_updaters(self: &Arc<Self>) {
        let updater =
            FeedUpdater::new(self.lists.clone(), self.config.get().api_keys.urlhaus.clone());
        Arc::new(updater).spawn();
    }
}

fn blocked_unparseable(url: &str) -> Verdict {
    Verdict {
        url: url.to_string(),
        effective_url: url.to_string(),
        host: String::new(),
        action: Action::Block,
        signals: vec![Signal {
            layer: Layer::Heuristic,
            confidence: 0.95,
            code: "url:unparseable".into(),
            evidence: "The address could not be parsed and verified.".into(),
        }],
        confidence: 0.95,
        primary_reason: "The address could not be parsed and verified.".into(),
        from_cache: false,
        impersonates: None,
    }
}

/// Leak a &'static str for list names coming from the bundled defs.
fn leak_name(name: &str) -> &'static str {
    match name {
        "openphish" => "openphish",
        "urlhaus" => "urlhaus",
        _ => Box::leak(name.to_string().into_boxed_str()),
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;
    use nova_core::config::{NovaConfig, ShieldMode};

    fn test_shield(mode: ShieldMode) -> Shield {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let store = Store::open(&dir.path().join("shield.db")).unwrap_or_else(|e| panic!("{e}"));
        let cfg_path = dir.path().join("nova.toml");
        let mut cfg = NovaConfig::default();
        cfg.shield.mode = mode;
        cfg.shield.enable_reputation_api = false; // offline tests
        cfg.shield.enable_domain_age = false;
        cfg.save(&cfg_path).unwrap_or_else(|e| panic!("{e}"));
        let handle = ConfigHandle::load_or_create(cfg_path).unwrap_or_else(|e| panic!("{e}"));
        std::mem::forget(dir);
        Shield::new(store, handle)
    }

    fn bundled_sample(_shield: &Shield) -> String {
        // Take a real URL from the bundled OpenPhish list.
        let lists = lists::bundled_lists();
        lists[0].1.first().cloned().unwrap_or_default()
    }

    #[tokio::test]
    async fn bundled_phish_blocked_both_modes() {
        for mode in [ShieldMode::Balanced, ShieldMode::Strict] {
            let shield = test_shield(mode);
            let sample = bundled_sample(&shield);
            assert!(!sample.is_empty());
            let v = shield.check_navigation(&sample).await;
            assert_eq!(v.action, Action::Block, "mode {mode:?} should block {sample}");
            assert!(v.primary_reason.contains("block list"));
        }
    }

    #[tokio::test]
    async fn benign_sites_allowed() {
        let shield = test_shield(ShieldMode::Balanced);
        for url in [
            "https://en.wikipedia.org/wiki/Rust_(programming_language)",
            "https://www.rust-lang.org/",
            "https://github.com/",
        ] {
            let v = shield.check_navigation(url).await;
            assert_eq!(v.action, Action::Allow, "{url} flagged: {:?}", v.signals);
        }
    }

    #[tokio::test]
    async fn typosquat_of_brand_warns_or_blocks() {
        let shield = test_shield(ShieldMode::Balanced);
        let v = shield.check_navigation("https://arnazon.com/").await;
        assert!(v.action != Action::Allow, "arnazon.com allowed: {:?}", v.signals);

        let v = shield.check_navigation("https://sbi-netbanking.verify-account.top/login").await;
        assert_eq!(v.action, Action::Block);
        assert_eq!(v.impersonates.as_deref(), Some("sbi"));
    }

    #[tokio::test]
    async fn strict_blocks_even_weak_signals() {
        let shield = test_shield(ShieldMode::Strict);
        // Unknown .xyz domain: weak TLD signal only — Balanced would allow,
        // Strict blocks (fail-closed).
        let v = shield.check_navigation("https://totally-unknown-random-thing.xyz/").await;
        assert_eq!(v.action, Action::Block);
    }

    #[tokio::test]
    async fn verdicts_logged_to_threat_log() {
        let shield = test_shield(ShieldMode::Balanced);
        let sample = bundled_sample(&shield);
        let _ = shield.check_navigation(&sample).await;
        let log = shield.store.threat_log_recent(10).unwrap_or_else(|e| panic!("{e}"));
        assert!(log.iter().any(|e| e.action == "block"));
    }

    #[tokio::test]
    async fn content_report_exfil_blocks() {
        let shield = test_shield(ShieldMode::Balanced);
        let report = ContentReport::CredentialExfil {
            page_origin: "https://evil.top".into(),
            form_origin: "https://collector.top".into(),
            form_action: "https://collector.top/p".into(),
            has_password: true,
        };
        let v = shield.check_content_report(report, "https://evil.top/login").await;
        let v = v.unwrap_or_else(|| panic!("no verdict"));
        assert_eq!(v.action, Action::Block);
    }
}
