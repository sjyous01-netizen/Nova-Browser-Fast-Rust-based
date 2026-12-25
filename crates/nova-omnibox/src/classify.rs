//! URL vs search classification. Runs on every keystroke; keep it pure
//! and allocation-light.

use nova_core::url_util::UrlInfo;

/// What the user typed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputType {
    /// Treated as a URL — navigate to it (scheme added when missing).
    Url(String),
    /// Treated as a web search for the given query.
    Search(String),
    /// An internal page (nova://settings, nova://newtab, ...).
    Internal(String),
    /// Empty input.
    Empty,
}

/// Classify raw omnibox input.
///
/// Priority order (matches user expectations from other browsers):
///   1. empty
///   2. nova:// internal pages
///   3. known-scheme URLs (http/https/file) — explicit
///   4. "host-like" text: has a dot + valid TLD-ish label, no spaces
///   5. localhost / IP literal
///   6. everything else = search
pub fn classify(input: &str) -> InputType {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return InputType::Empty;
    }
    let lower = trimmed.to_lowercase();

    // Internal pages: accept nova://x and the bare-word shortcuts that the
    // UI registers (settings, newtab).
    if lower.starts_with("nova://") {
        return InputType::Internal(trimmed.to_string());
    }

    // Explicit scheme → URL (http, https, file, about for power users).
    if lower.starts_with("http://") || lower.starts_with("https://") || lower.starts_with("file://")
    {
        return InputType::Url(trimmed.to_string());
    }

    // Spaces mean search, always (hosts can't contain spaces).
    if trimmed.contains(' ') {
        return InputType::Search(trimmed.to_string());
    }

    // localhost and IP literals navigate.
    if lower == "localhost" || lower.starts_with("localhost:") {
        return InputType::Url(format!("http://{trimmed}"));
    }
    if trimmed.split(':').next().unwrap_or_default().parse::<std::net::IpAddr>().is_ok() {
        return InputType::Url(format!("http://{trimmed}"));
    }

    // host-like: authority may carry a port; anything after '/' is path.
    let authority = trimmed.split('/').next().unwrap_or(trimmed);
    let (host_part, port_part) = split_host_port(authority);
    if host_part.contains('.') && valid_tld_label(host_part) {
        if let Some(port) = port_part {
            if port.parse::<u16>().is_err() {
                return InputType::Search(trimmed.to_string());
            }
        }
        // A bare "example.com/path" navigates; scheme defaulted to https
        // for safety (modern web).
        return InputType::Url(format!("https://{trimmed}"));
    }

    InputType::Search(trimmed.to_string())
}

fn split_host_port(s: &str) -> (&str, Option<&str>) {
    match s.rsplit_once(':') {
        // IPv6 literals contain many colons; they were handled above.
        Some((host, port)) if !host.contains(':') => (host, Some(port)),
        _ => (s, None),
    }
}

/// The final label must be 2+ alphanumeric chars (ASCII or punycode).
fn valid_tld_label(host: &str) -> bool {
    host.rsplit('.')
        .next()
        .unwrap_or_default()
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-')
        && host.rsplit('.').next().unwrap_or_default().len() >= 2
}

/// Normalize a classified URL for navigation: add scheme, strip whitespace.
pub fn normalize_url(input: &str) -> Option<String> {
    match classify(input) {
        InputType::Url(u) => UrlInfo::parse(&u).ok().map(|_| u),
        InputType::Internal(p) => Some(p),
        _ => None,
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    #[test]
    fn classification_matrix() {
        let cases: Vec<(&str, InputType)> = vec![
            ("", InputType::Empty),
            ("nova://settings", InputType::Internal("nova://settings".into())),
            ("https://example.com", InputType::Url("https://example.com".into())),
            ("http://a.com/x?y=1", InputType::Url("http://a.com/x?y=1".into())),
            ("example.com", InputType::Url("https://example.com".into())),
            ("example.com/path", InputType::Url("https://example.com/path".into())),
            ("example.com:8080/x", InputType::Url("https://example.com:8080/x".into())),
            ("localhost", InputType::Url("http://localhost".into())),
            ("localhost:3000", InputType::Url("http://localhost:3000".into())),
            ("192.168.1.1", InputType::Url("http://192.168.1.1".into())),
            ("rust lang book", InputType::Search("rust lang book".into())),
            ("what is 2+2", InputType::Search("what is 2+2".into())),
            ("hello", InputType::Search("hello".into())),
            ("example.com:bad-port", InputType::Search("example.com:bad-port".into())),
        ];
        for (input, expected) in cases {
            assert_eq!(classify(input), expected, "input: {input:?}");
        }
    }

    #[test]
    fn search_with_url_words() {
        // A search that mentions a domain but has spaces stays a search.
        assert_eq!(
            classify("example.com login page"),
            InputType::Search("example.com login page".into())
        );
    }

    #[test]
    fn normalize_keeps_internal() {
        assert_eq!(normalize_url("nova://newtab").as_deref(), Some("nova://newtab"));
        assert_eq!(normalize_url("example.com").as_deref(), Some("https://example.com"));
        assert_eq!(normalize_url("plain words"), None);
    }
}
