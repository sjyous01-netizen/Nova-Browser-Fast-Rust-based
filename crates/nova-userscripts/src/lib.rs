//! nova-userscripts: per-site userscript/userstyle manager.
//! Scripts live as files under the data dir; `@match` patterns decide
//! injection. Styles inject as <style>, scripts as init scripts.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserScript {
    pub id: String,
    pub name: String,
    /// `@match` patterns (glob-like: https://*.example.com/*).
    pub matches: Vec<String>,
    pub enabled: bool,
    pub is_style: bool,
    pub code: String,
}

impl UserScript {
    /// Does this script apply to the URL? Supports the common subset of
    /// userscript match patterns: scheme://host/path with * wildcards.
    pub fn applies_to(&self, url: &str) -> bool {
        self.enabled && self.matches.iter().any(|m| pattern_matches(m, url))
    }
}

/// Userscript `@match` subset: `<scheme>://<host><path>`, `*` in host
/// matches subdomains, `*` in path matches anything.
pub fn pattern_matches(pattern: &str, url: &str) -> bool {
    // Pattern: scheme://host/path (path may contain *). Split manually —
    // keep it simple and robust rather than fancy.
    let Some((scheme_part, rest)) = pattern.split_once("://") else {
        return false;
    };
    let (pat_host, pat_path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let Ok(parsed) = url::Url::parse(url) else {
        return false;
    };
    let scheme_ok = parsed.scheme().eq_ignore_ascii_case(scheme_part) || scheme_part == "*";
    let host = parsed.host_str().unwrap_or_default().to_lowercase();
    let pat_host = pat_host.to_lowercase();
    let host_ok = if let Some(suffix) = pat_host.strip_prefix("*.") {
        host == suffix || host.ends_with(&format!(".{suffix}"))
    } else if pat_host == "*" {
        true
    } else {
        host == pat_host
    };
    scheme_ok && host_ok && glob_path_match(pat_path, parsed.path())
}

fn glob_path_match(pattern: &str, path: &str) -> bool {
    // Only the trailing `/*` wildcard form is common; handle exact + prefix.
    if let Some(prefix) = pattern.strip_suffix('*') {
        path.starts_with(prefix.trim_end_matches('/'))
            || path == prefix.trim_end_matches('/')
            || prefix == "/"
            || path.starts_with(prefix)
    } else {
        pattern == path || pattern == "/"
    }
}

pub struct UserScriptManager {
    dir: PathBuf,
    scripts: parking_lot::RwLock<Vec<UserScript>>,
}

impl UserScriptManager {
    pub fn new(dir: PathBuf) -> Self {
        std::fs::create_dir_all(&dir).ok();
        let scripts = Self::load_from(&dir);
        Self { dir, scripts: parking_lot::RwLock::new(scripts) }
    }

    fn load_from(dir: &PathBuf) -> Vec<UserScript> {
        let mut out = Vec::new();
        if let Ok(entries) = std::fs::read_dir(dir) {
            for e in entries.flatten() {
                if e.path().extension().and_then(|x| x.to_str()) == Some("json") {
                    if let Ok(text) = std::fs::read_to_string(e.path()) {
                        if let Ok(s) = serde_json::from_str::<UserScript>(&text) {
                            out.push(s);
                        }
                    }
                }
            }
        }
        out
    }

    pub fn add(&self, script: UserScript) {
        let path = self.dir.join(format!("{}.json", script.id));
        if let Ok(json) = serde_json::to_string_pretty(&script) {
            let _ = std::fs::write(path, json);
        }
        self.scripts.write().push(script);
    }

    pub fn remove(&self, id: &str) {
        self.scripts.write().retain(|s| s.id != id);
        let _ = std::fs::remove_file(self.dir.join(format!("{id}.json")));
    }

    pub fn set_enabled(&self, id: &str, enabled: bool) {
        let mut scripts = self.scripts.write();
        if let Some(s) = scripts.iter_mut().find(|s| s.id == id) {
            s.enabled = enabled;
            let path = self.dir.join(format!("{id}.json"));
            if let Ok(json) = serde_json::to_string_pretty(s) {
                let _ = std::fs::write(path, json);
            }
        }
    }

    pub fn all(&self) -> Vec<UserScript> {
        self.scripts.read().clone()
    }

    /// Scripts that should be injected into `url`.
    pub fn for_url(&self, url: &str) -> Vec<UserScript> {
        self.scripts.read().iter().filter(|s| s.applies_to(url)).cloned().collect()
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    fn script(matches: &[&str]) -> UserScript {
        UserScript {
            id: "t".into(),
            name: "t".into(),
            matches: matches.iter().map(|s| s.to_string()).collect(),
            enabled: true,
            is_style: false,
            code: String::new(),
        }
    }

    #[test]
    fn match_patterns() {
        let s = script(&["https://*.example.com/*"]);
        assert!(s.applies_to("https://a.example.com/page"));
        assert!(s.applies_to("https://example.com/page"));
        assert!(!s.applies_to("https://notexample.com/"));

        let exact = script(&["https://github.com/"]);
        assert!(exact.applies_to("https://github.com/"));
        assert!(!exact.applies_to("https://gitlab.com/"));

        let all = script(&["https://*/*"]);
        assert!(all.applies_to("https://anything.org/x"));
    }

    #[test]
    fn disabled_never_applies() {
        let mut s = script(&["https://example.com/*"]);
        s.enabled = false;
        assert!(!s.applies_to("https://example.com/"));
    }

    #[test]
    fn manager_crud() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let m = UserScriptManager::new(dir.path().to_path_buf());
        let mut s = script(&["https://example.com/*"]);
        s.id = "s1".into();
        m.add(s);
        assert_eq!(m.all().len(), 1);
        assert_eq!(m.for_url("https://example.com/x").len(), 1);

        m.set_enabled("s1", false);
        assert_eq!(m.for_url("https://example.com/x").len(), 0);

        m.remove("s1");
        assert!(m.all().is_empty());

        // Persisted: a new manager sees saved scripts.
        let mut s2 = script(&["https://a.com/*"]);
        s2.id = "s2".into();
        m.add(s2);
        let m2 = UserScriptManager::new(dir.path().to_path_buf());
        assert_eq!(m2.all().len(), 1);
        std::mem::forget(dir);
    }
}
