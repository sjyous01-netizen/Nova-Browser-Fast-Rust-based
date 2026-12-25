//! URL / domain helpers shared by shield heuristics, omnibox classification
//! and feed link checks. One canonical implementation avoids the classic bug
//! where two layers disagree about what "the host" of a URL is.

use crate::error::{NovaError, NovaResult};
use url::Url;

/// A parsed URL plus the derived domain facts the shield needs. Pre-computing
/// these once per navigation keeps the hot path allocation-light.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlInfo {
    pub url: Url,
    /// Lowercased host (percent-decoded), empty for weird URLs.
    pub host: String,
    /// eTLD+1 (example: `example.co.uk`) when derivable.
    pub registrable_domain: Option<String>,
    /// True when the host is a raw IP literal (v4 or v6).
    pub is_ip_literal: bool,
    /// Port if explicitly present and non-default.
    pub explicit_port: Option<u16>,
    pub scheme: String,
    pub path: String,
    pub query: Option<String>,
}

impl UrlInfo {
    pub fn parse(input: &str) -> NovaResult<Self> {
        let url = Url::parse(input).map_err(|e| NovaError::InvalidUrl(e.to_string()))?;
        Self::from_url(url)
    }

    pub fn from_url(url: Url) -> NovaResult<Self> {
        let host = url.host_str().unwrap_or_default().to_lowercase();
        if host.is_empty() {
            return Err(NovaError::InvalidUrl("URL has no host".into()));
        }
        let is_ip_literal =
            host.trim_matches(|c| c == '[' || c == ']').parse::<std::net::IpAddr>().is_ok();
        let explicit_port = url.port().filter(|p| !is_default_port(url.scheme(), *p));
        let registrable_domain = if is_ip_literal { None } else { registrable_domain_of(&host) };
        Ok(Self {
            scheme: url.scheme().to_string(),
            path: url.path().to_string(),
            query: url.query().map(|q| q.to_string()),
            url,
            host,
            registrable_domain,
            is_ip_literal,
            explicit_port,
        })
    }

    /// Origin string (`scheme://host[:port]`) for cross-origin comparisons in
    /// Layer 4 content inspection.
    pub fn origin(&self) -> String {
        let mut s = format!("{}://{}", self.scheme, self.host);
        if let Some(p) = self.explicit_port {
            s.push_str(&format!(":{p}"));
        }
        s
    }
}

fn is_default_port(scheme: &str, port: u16) -> bool {
    matches!((scheme, port), ("http", 80) | ("https", 443))
}

/// Derive the registrable domain (eTLD+1) using a compact embedded snapshot
/// of the Public Suffix List. We embed instead of calling `publicsuffix`
/// crate with a runtime fetch to keep the hot path I/O-free.
pub fn registrable_domain_of(host: &str) -> Option<String> {
    let host = host.trim_end_matches('.').to_lowercase();
    if host.is_empty() || host.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return None;
    }
    // Find the longest public suffix that matches the tail of the host.
    // Exact suffix (e.g. "co.uk") consumes those labels; a wildcard entry
    // ("*.uk" matching "example.uk") means the suffix is the wildcard minus
    // its "*" label — the label BEFORE it belongs to the registrable domain.
    let mut best: Option<usize> = None; // number of labels in the suffix
    let n = labels.len();
    for i in 0..n {
        let candidate = labels[i..].join(".");
        let suffix_len = if PSL.contains(candidate.as_str()) {
            Some(n - i)
        } else if i + 1 < n {
            let wildcard = format!("*.{}", labels[i + 1..].join("."));
            // Wildcard: the "*" label belongs to the registrable domain, so
            // the effective suffix is one label shorter than the match.
            PSL.contains(wildcard.as_str()).then_some(n - i - 1)
        } else {
            None
        };
        // PSL rule: the LONGEST matching suffix wins — never shrink `best`.
        if suffix_len.is_some_and(|len| best.is_none_or(|b| len > b)) {
            best = suffix_len;
        }
    }
    let suffix_len = best.unwrap_or(1);
    if labels.len() <= suffix_len {
        return None;
    }
    Some(labels[labels.len() - suffix_len - 1..].join("."))
}

/// Compact PSL snapshot covering the suffixes that matter for phishing
/// analysis. Not exhaustive by design — a wrong eTLD+1 only weakens one
/// heuristic signal, never blocks a legitimate site on its own.
static PSL: once_cell::sync::Lazy<std::collections::HashSet<&'static str>> =
    once_cell::sync::Lazy::new(|| {
        [
            // Multi-part public suffixes
            "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk", "sch.uk", "co.jp", "or.jp",
            "ne.jp", "ac.jp", "go.jp", "com.au", "net.au", "org.au", "edu.au", "gov.au", "co.in",
            "net.in", "org.in", "firm.in", "gen.in", "ind.in", "ac.in", "edu.in", "res.in",
            "gov.in", "nic.in", "co.nz", "net.nz", "org.nz", "com.br", "net.br", "org.br",
            "gov.br", "com.cn", "net.cn", "org.cn", "gov.cn", "com.mx", "org.mx", "net.mx",
            "co.za", "net.za", "org.za", "web.za", "com.sg", "net.sg", "org.sg", "edu.sg",
            "gov.sg", "com.hk", "net.hk", "org.hk", "edu.hk", "gov.hk", "co.kr", "or.kr", "ne.kr",
            "re.kr", "go.kr", "com.tw", "net.tw", "org.tw", "edu.tw", "gov.tw", "com.tr", "net.tr",
            "org.tr", "gov.tr", "com.ar", "net.ar", "org.ar", "gov.ar", "com.co", "net.co",
            "org.co", "com.ng", "net.ng", "org.ng", "edu.ng", "gov.ng", "com.pk", "net.pk",
            "org.pk", "edu.pk", "gov.pk", "com.bd", "net.bd", "org.bd", "edu.bd", "gov.bd",
            "com.ph", "net.ph", "org.ph", "edu.ph", "gov.ph", "com.my", "net.my", "org.my",
            "edu.my", "gov.my", "com.sa", "net.sa", "org.sa", "edu.sa", "gov.sa", "com.ae",
            "net.ae", "org.ae", "edu.ae", "gov.ae", "com.eg", "net.eg", "org.eg", "gov.eg",
            "com.ru", "net.ru", "org.ru", "com.ua", "net.ua", "org.ua", "gov.ua", "com.vn",
            "net.vn", "org.vn", "gov.vn", "com.id", "net.id", "org.id", "go.id", "ac.id", "com.pl",
            "net.pl", "org.pl", "co.il", "net.il", "org.il", "ac.il", "gov.il", "com.pt", "org.pt",
            "com.es", "org.es", "nom.es", "com.gr", "net.gr", "org.gr", "com.it", "net.it",
            "org.it", "com.de", "net.de", "org.de", "com.fr", "net.fr", "org.fr", "com.nl",
            "net.nl", "org.nl", "com.se", "net.se", "org.se", "com.ch", "net.ch", "org.ch",
            "com.at", "net.at", "org.at", "com.be", "net.be", "org.be", "com.dk", "net.dk",
            "org.dk", "com.fi", "net.fi", "org.fi", "com.no", "net.no", "org.no", "gov.in",
            "gov.uk", "gov.au", "gov.cn", "gov.br", "gov.jp", // Generic suffixes
            "com", "net", "org", "edu", "gov", "mil", "int", "io", "ai", "app", "dev", "co", "me",
            "xyz", "top", "tk", "ml", "ga", "cf", "gq", "info", "biz", "online", "site", "website",
            "space", "live", "life", "shop", "store", "tech", "club", "fun", "icu", "cyou",
            "monster", "rest", "bar", "pw", "cc", "tv", "fm", "am", "sh", "io", "gg", "link",
            "click", "vip", "work", "fit", "pro", "biz", "name", "mobi", "asia", "cat", "jobs",
            "post", "tel", "travel", "xxx", "aero", "ar", "bo", "cl", "py", "pe", "ec", "ve", "uy",
            "py", "br", "mx", "gt", "sv", "hn", "ni", "cr", "pa", "cu", "do", "in", "id", "th",
            "my", "sg", "ph", "vn", "kh", "la", "mm", "bn", "pk", "bd", "lk", "np", "bt", "mv",
            "cn", "jp", "kr", "tw", "hk", "mo", "mn", "au", "nz", "ru", "by", "ua", "kz", "uz",
            "tr", "az", "ge", "am", "il", "sa", "ae", "qa", "kw", "bh", "om", "jo", "lb", "iq",
            "ir", "sy", "ye", "eg", "ma", "dz", "tn", "ly", "sd", "ke", "tz", "ug", "gh", "ng",
            "za", "zm", "zw", "mw", "mz", "ao", "na", "bw", "de", "fr", "it", "es", "pt", "nl",
            "be", "lu", "at", "ch", "dk", "no", "se", "fi", "is", "ie", "gb", "uk", "pl", "cz",
            "sk", "hu", "ro", "bg", "gr", "hr", "si", "rs", "ba", "mk", "al", "me", "md", "lt",
            "lv", "ee", "by", "us", "ca", "mx",
        ]
        .into_iter()
        .collect()
    });

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    #[test]
    fn parses_basic_url() {
        let info = UrlInfo::parse("https://www.example.co.uk:8443/path?q=1")
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(info.host, "www.example.co.uk");
        assert_eq!(info.registrable_domain.as_deref(), Some("example.co.uk"));
        assert_eq!(info.explicit_port, Some(8443));
        assert!(!info.is_ip_literal);
    }

    #[test]
    fn ip_literal_detection() {
        let info = UrlInfo::parse("http://192.168.1.5/login").unwrap_or_else(|e| panic!("{e}"));
        assert!(info.is_ip_literal);
        assert!(info.registrable_domain.is_none());
    }

    #[test]
    fn default_ports_are_implicit() {
        let info = UrlInfo::parse("https://example.com:443/x").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(info.explicit_port, None);
    }

    #[test]
    fn registrable_domain_cases() {
        assert_eq!(registrable_domain_of("a.b.example.com"), Some("example.com".into()));
        assert_eq!(registrable_domain_of("example.co.uk"), Some("example.co.uk".into()));
        assert_eq!(registrable_domain_of("sub.example.co.uk"), Some("example.co.uk".into()));
        assert_eq!(registrable_domain_of("example.com"), Some("example.com".into()));
        assert_eq!(registrable_domain_of("localhost"), None);
        assert_eq!(registrable_domain_of("127.0.0.1"), None);
    }
}
