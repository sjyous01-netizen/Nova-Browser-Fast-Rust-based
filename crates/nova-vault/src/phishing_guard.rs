//! Phishing correlation: the bridge between nova-shield and autofill.
//!
//! Rules (spec Phase 5):
//!   1. NEVER autofill into a domain flagged by nova-shield — hard refuse.
//!   2. Extra confirmation when the page origin doesn't match the domain
//!      the credential was saved for (new/unverified domains).
//!   3. When the vault has a password typed into a foreign page (L4
//!      password-typed event), warn loudly.

use nova_core::url_util::UrlInfo;
use nova_storage::Store;
use serde::{Deserialize, Serialize};

/// What the UI should do when a fill was requested on `page_url`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "kebab-case")]
pub enum AutofillDecision {
    /// Origin matches the saved domain and host is clean: fill.
    Allow { reason: String },
    /// Saved domain mismatch (e.g. saved for github.com, page is
    /// github-login.io): show extra confirm prompt.
    ConfirmMismatch { saved_domain: String, page_host: String, reason: String },
    /// Host is shield-flagged: refuse with prejudice.
    RefuseFlagged { reason: String },
    /// Vault locked / other: nothing to do.
    Refuse { reason: String },
}

pub struct PhishingGuard {
    store: Store,
}

impl PhishingGuard {
    pub fn new(store: Store) -> Self {
        Self { store }
    }

    /// Decide autofill for `saved_domain` on `page_url`.
    pub fn check(&self, saved_domain: &str, page_url: &str) -> AutofillDecision {
        let Ok(info) = UrlInfo::parse(page_url) else {
            return AutofillDecision::Refuse { reason: "unparseable page URL".into() };
        };
        // Rule 1: shield-flagged host ⇒ hard refuse.
        if self.store.threat_host_is_flagged(&info.host).unwrap_or(false) {
            return AutofillDecision::RefuseFlagged {
                reason: format!(
                    "{} was recently blocked by the Nova Shield for phishing. Autofill is disabled on this site.",
                    info.host
                ),
            };
        }
        // Rule 2: registrable domain must match the saved domain. Subdomains
        // of the SAME registrable domain are fine (login.github.com vs
        // github.com).
        let page_rd = info.registrable_domain.clone().unwrap_or_default();
        let saved = saved_domain.to_lowercase();
        let page_rd = page_rd.to_lowercase();
        if page_rd == saved || page_rd.ends_with(&format!(".{saved}")) || saved == page_rd {
            return AutofillDecision::Allow { reason: "origin matches saved domain".into() };
        }
        AutofillDecision::ConfirmMismatch {
            saved_domain: saved.clone(),
            page_host: info.host,
            reason: format!(
                "This password was saved for {saved} but you are on {page_rd}. This is how credential phishing works — double-check the address."
            ),
        }
    }

    /// A password was TYPED into a page whose origin differs from the
    /// credential's home domain (L4 password-typed correlation). Returns a
    /// warning string the UI shows immediately.
    pub fn on_password_typed(&self, page_url: &str, saved_domain: Option<&str>) -> Option<String> {
        let info = UrlInfo::parse(page_url).ok()?;
        if self.store.threat_host_is_flagged(&info.host).unwrap_or(false) {
            return Some(format!(
                "You are typing a password on {}, which Nova has flagged for phishing!",
                info.host
            ));
        }
        if let Some(saved) = saved_domain {
            let page_rd = info.registrable_domain.clone().unwrap_or_default().to_lowercase();
            if page_rd != saved.to_lowercase() {
                return Some(format!(
                    "This password belongs to {saved} but you're typing it on {page_rd}."
                ));
            }
        }
        None
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    fn setup() -> (Store, PhishingGuard) {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let store = Store::open(&dir.path().join("pg.db")).unwrap_or_else(|e| panic!("{e}"));
        std::mem::forget(dir);
        let g = PhishingGuard::new(store.clone());
        (store, g)
    }

    #[test]
    fn matching_origin_allowed() {
        let (_, g) = setup();
        match g.check("github.com", "https://github.com/login") {
            AutofillDecision::Allow { .. } => {}
            other => panic!("expected Allow, got {other:?}"),
        }
        // Subdomain of the saved domain is fine.
        match g.check("github.com", "https://login.github.com/session") {
            AutofillDecision::Allow { .. } => {}
            other => panic!("expected Allow for subdomain, got {other:?}"),
        }
    }

    #[test]
    fn mismatched_origin_needs_confirmation() {
        let (_, g) = setup();
        match g.check("github.com", "https://github-login.io/session") {
            AutofillDecision::ConfirmMismatch { saved_domain, .. } => {
                assert_eq!(saved_domain, "github.com");
            }
            other => panic!("expected ConfirmMismatch, got {other:?}"),
        }
    }

    #[test]
    fn flagged_host_refused() {
        let (store, g) = setup();
        // Seed a recent block for evil.top.
        store
            .threat_log_insert(&nova_storage::threat_log::ThreatLogEntry {
                id: 0,
                timestamp: chrono::Utc::now().timestamp(),
                url: "https://evil.top/login".into(),
                host: "evil.top".into(),
                layer: "L1-list".into(),
                action: "block".into(),
                reason: "test".into(),
                confidence: 0.99,
            })
            .unwrap_or_else(|e| panic!("{e}"));
        match g.check("github.com", "https://evil.top/github-login") {
            AutofillDecision::RefuseFlagged { .. } => {}
            other => panic!("expected RefuseFlagged, got {other:?}"),
        }
    }

    #[test]
    fn password_typed_warnings() {
        let (store, g) = setup();
        assert!(g.on_password_typed("https://github.com/login", Some("github.com")).is_none());
        assert!(g.on_password_typed("https://github.com/login", Some("gitlab.com")).is_some());

        store
            .threat_log_insert(&nova_storage::threat_log::ThreatLogEntry {
                id: 0,
                timestamp: chrono::Utc::now().timestamp(),
                url: "https://phishy.top/l".into(),
                host: "phishy.top".into(),
                layer: "L1-list".into(),
                action: "block".into(),
                reason: "t".into(),
                confidence: 0.9,
            })
            .unwrap_or_else(|e| panic!("{e}"));
        let warn = g.on_password_typed("https://phishy.top/l", None);
        assert!(warn.is_some());
    }

    #[test]
    fn junk_url_refused() {
        let (_, g) = setup();
        assert!(matches!(g.check("github.com", "::::not a url"), AutofillDecision::Refuse { .. }));
    }
}
