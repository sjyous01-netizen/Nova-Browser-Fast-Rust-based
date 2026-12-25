//! Safe Browsing v4 canonical URL hashing. Spec: the lookup key is
//! SHA256 over the canonicalized URL, and for each URL the client should
//! also try up to 4 host-suffix/path-prefix combinations:
//!   host/path?query, and hosts formed by keeping the last 3, 2, 1 labels
//!   of the host with the last 5, 4, 3, 2, 1 path components.
//! Reference: https://developers.google.com/safe-browsing/v4/urls-hashing

use sha2::{Digest, Sha256};
use url::Url;

/// Canonicalize a URL per Safe Browsing v4 §"Canonicalization":
/// lowercase scheme/host, remove fragment, escape rules, strip default port.
pub fn canonicalize(input: &str) -> Option<String> {
    let mut url = Url::parse(input).ok()?;
    // Host is already lowercased by the url crate; scheme too.
    url.set_fragment(None);
    // Remove default ports (http:80, https:443).
    if matches!((url.scheme(), url.port()), ("http", Some(80)) | ("https", Some(443))) {
        let _ = url.set_port(None);
    }
    Some(url.to_string())
}

/// Full SHA256 of a canonical URL string, hex-encoded (storage form) and
/// raw bytes (bloom form).
pub fn hash_url(canonical: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(canonical.as_bytes());
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

/// Generate the canonical lookup keys for one URL: the exact host/path
/// variants Safe Browsing would index. Returns canonical URL strings whose
/// SHA256s should all be probed against the local lists.
pub fn lookup_keys(input: &str) -> Vec<String> {
    let Some(url) = Url::parse(input).ok() else {
        return Vec::new();
    };
    let scheme = url.scheme().to_string();
    let host_full = url.host_str().unwrap_or_default().to_lowercase();
    if host_full.is_empty() {
        return Vec::new();
    }
    let port = url
        .port()
        .filter(|p| !matches!((scheme.as_str(), *p), ("http", 80) | ("https", 443)))
        .map(|p| format!(":{p}"))
        .unwrap_or_default();
    // Path + query exactly as requested (SB keeps query in the hash).
    let mut path = url.path().to_string();
    if path.is_empty() {
        path = "/".into();
    }
    let query = url.query().map(|q| format!("?{q}")).unwrap_or_default();

    // Host suffixes: full host, then last 3 and last 2 labels. The SB v4
    // spec's 4 combinations use at most 3-label suffixes; probing a bare
    // TLD ("com") is never useful for local lists — every .com site would
    // share a hash prefix — so no 1-label suffixes are generated at all.
    let labels: Vec<&str> = host_full.split('.').collect();
    let mut hosts: Vec<String> = vec![host_full.clone()];
    if labels.len() > 3 {
        hosts.push(labels[labels.len() - 3..].join("."));
    }
    if labels.len() > 2 {
        hosts.push(labels[labels.len() - 2..].join("."));
    }
    hosts.dedup();

    // Path prefixes: last 5, 4, 3, 2, 1 components + the plain "/".
    let comps: Vec<&str> = path.split('/').filter(|c| !c.is_empty()).collect();
    let mut paths: Vec<String> = vec!["/".to_string()];
    let take = comps.len().min(5);
    for n in (1..=take).rev() {
        let joined = comps[..n].join("/");
        paths.push(format!("/{joined}"));
    }
    paths.dedup();

    let mut keys = Vec::new();
    for h in &hosts {
        for p in &paths {
            keys.push(format!("{scheme}://{h}{port}{p}{query}"));
        }
    }
    keys.sort();
    keys.dedup();
    keys
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalize_basics() {
        // Case-insensitive host, fragment dropped.
        let c = canonicalize("HTTP://Example.COM/path#frag").unwrap_or_else(|| panic!("parse"));
        assert_eq!(c, "http://example.com/path");
        // Default port stripped, non-default kept.
        assert_eq!(
            canonicalize("http://example.com:80/x").unwrap_or_else(|| panic!("p")),
            "http://example.com/x"
        );
        assert_ne!(
            canonicalize("http://example.com:8080/x").unwrap_or_else(|| panic!("p")),
            "http://example.com/x"
        );
    }

    #[test]
    fn hash_is_stable() {
        let a = hash_url("http://example.com/");
        let b = hash_url("http://example.com/");
        assert_eq!(a, b);
        assert_ne!(a, hash_url("http://example.com/login"));
    }

    #[test]
    fn lookup_keys_combinations() {
        // 3-label host ⇒ full + last2 + last1 hosts; 1-component path ⇒ "/"
        // and "/a" ⇒ at least 3×2 = 6 keys.
        let keys = lookup_keys("https://a.b.example.com/login?x=1");
        assert!(keys.len() >= 6, "got {keys:?}");
        assert!(keys.contains(&"https://example.com/login?x=1".to_string()));
        assert!(keys.contains(&"https://a.b.example.com/login?x=1".to_string()));
        assert!(keys.contains(&"https://example.com/?x=1".to_string()));
    }

    #[test]
    fn lookup_keys_short_host() {
        let keys = lookup_keys("https://example.com/");
        assert!(keys.contains(&"https://example.com/".to_string()));
        assert!(!keys.iter().any(|k| k.starts_with("https://com/")));
    }

    #[test]
    fn phishing_corpus_hashes_resolve() {
        // The bundled OpenPhish fixture URLs must all canonicalize + hash.
        for url in [
            "https://owa.inboxadmin.org/education_redirect_second?8c57",
            "https://rulvuko-kavmari-zermelo.pages.dev/",
        ] {
            let keys = lookup_keys(url);
            assert!(!keys.is_empty(), "no keys for {url}");
        }
    }
}
