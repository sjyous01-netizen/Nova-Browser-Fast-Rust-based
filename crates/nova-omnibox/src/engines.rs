//! Search engine registry: default engines, template rendering, custom
//! engine add/remove persisted via NovaConfig.

use nova_core::config::{NovaConfig, SearchEngine};

/// Build the search URL for a query using the given engine template.
pub fn render_search_url(engine: &SearchEngine, query: &str) -> String {
    engine.template.replace("{query}", &urlencode(query))
}

/// Percent-encode exactly what a query string needs (spaces, &, =, #, +).
fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Runtime registry wrapper over the config's engine list.
pub struct SearchEngineRegistry {
    engines: Vec<SearchEngine>,
}

impl SearchEngineRegistry {
    pub fn from_config(cfg: &NovaConfig) -> Self {
        Self { engines: cfg.search_engines.clone() }
    }

    pub fn default_engine(&self) -> Option<&SearchEngine> {
        self.engines.iter().find(|e| e.is_default).or_else(|| self.engines.first())
    }

    pub fn engines(&self) -> &[SearchEngine] {
        &self.engines
    }

    pub fn set_default(&mut self, name: &str) -> bool {
        let mut found = false;
        for e in &mut self.engines {
            e.is_default = e.name.eq_ignore_ascii_case(name);
            found |= e.is_default;
        }
        found
    }

    pub fn add(&mut self, engine: SearchEngine) {
        // Replacing an engine with the same name keeps ordering stable.
        self.engines.retain(|e| !e.name.eq_ignore_ascii_case(&engine.name));
        self.engines.push(engine);
    }

    pub fn remove(&mut self, name: &str) {
        self.engines.retain(|e| !e.name.eq_ignore_ascii_case(name));
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    #[test]
    fn renders_search_url() {
        let e = SearchEngine {
            name: "Test".into(),
            template: "https://t.search/?q={query}".into(),
            suggest_url: None,
            is_default: true,
        };
        assert_eq!(render_search_url(&e, "rust lang"), "https://t.search/?q=rust%20lang");
        assert_eq!(render_search_url(&e, "a&b=c"), "https://t.search/?q=a%26b%3Dc");
    }

    #[test]
    fn registry_default_and_set() {
        let cfg = NovaConfig::default().with_default_engines();
        let mut reg = SearchEngineRegistry::from_config(&cfg);
        assert_eq!(reg.default_engine().map(|e| e.name.clone()), Some("DuckDuckGo".into()));
        assert!(reg.set_default("Google"));
        assert_eq!(reg.default_engine().map(|e| e.name.clone()), Some("Google".into()));
        // Unknown engine: no default change (nothing marked).
        assert!(!reg.set_default("Nonexistent"));
        reg.remove("Google");
        assert!(reg.engines().iter().all(|e| e.name != "Google"));
    }
}
