//! Per-site fingerprint policy: global toggle + user relax list. A relaxed
//! site gets NO farbling at all (the "site is broken? relax it" panel).

use crate::farbling::FarbleOptions;
use nova_core::config::FingerprintConfig;

#[derive(Debug, Clone)]
pub struct FingerprintPolicy {
    /// Global on/off.
    pub enabled: bool,
    /// Sites (origins) the user exempted.
    pub relaxed_origins: Vec<String>,
    options: FarbleOptions,
}

#[derive(Debug, Clone, Default)]
pub struct PerSiteOverrides {
    /// origin → relaxed
    pub relaxed: std::collections::HashMap<String, bool>,
}

impl FingerprintPolicy {
    pub fn from_config(cfg: &FingerprintConfig) -> Self {
        Self {
            enabled: cfg.enabled,
            relaxed_origins: cfg.relaxed_sites.clone(),
            options: FarbleOptions::default(),
        }
    }

    /// Effective options for one origin: None = no farbling (relaxed or
    /// globally disabled).
    pub fn options_for(&self, origin: &str) -> Option<&FarbleOptions> {
        if !self.enabled || self.is_relaxed(origin) {
            return None;
        }
        Some(&self.options)
    }

    pub fn is_relaxed(&self, origin: &str) -> bool {
        self.relaxed_origins.iter().any(|o| o.eq_ignore_ascii_case(origin))
    }

    pub fn relax(&mut self, origin: &str) {
        if !self.is_relaxed(origin) {
            self.relaxed_origins.push(origin.to_string());
        }
    }

    pub fn unrelax(&mut self, origin: &str) {
        self.relaxed_origins.retain(|o| !o.eq_ignore_ascii_case(origin));
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    #[test]
    fn policy_gates_per_site() {
        let cfg =
            FingerprintConfig { enabled: true, relaxed_sites: vec!["https://bank.com".into()] };
        let mut p = FingerprintPolicy::from_config(&cfg);
        assert!(p.options_for("https://bank.com").is_none(), "relaxed site must not be farbled");
        assert!(p.options_for("https://tracker.io").is_some());

        p.unrelax("https://bank.com");
        assert!(p.options_for("https://bank.com").is_some());

        p.relax("https://bank.com");
        assert!(p.options_for("https://bank.com").is_none());
    }

    #[test]
    fn globally_disabled_means_no_farble() {
        let cfg = FingerprintConfig { enabled: false, relaxed_sites: vec![] };
        let p = FingerprintPolicy::from_config(&cfg);
        assert!(p.options_for("https://any.site").is_none());
    }
}
