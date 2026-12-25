//! Remaining Layer-3 signals: IP literals, non-standard ports, shorteners,
//! suspicious URL shapes, and login-page-on-mismatched-domain hints. These
//! are cheap pure checks — no I/O.

use crate::lists::feeds::SHORTENERS;
use crate::verdict::{Confidence, Layer, Signal};
use nova_core::url_util::UrlInfo;

pub fn check(info: &UrlInfo, full_url: &str) -> Vec<Signal> {
    let mut signals = Vec::new();

    // 1) IP-literal URL: common for throwaway phishing hosting.
    if info.is_ip_literal {
        // Private/local IPs (dev servers) get a softer signal than public.
        let is_private = info
            .host
            .trim_matches(|c| c == '[' || c == ']')
            .parse::<std::net::IpAddr>()
            .map(|ip| ip.is_loopback() || is_private(ip))
            .unwrap_or(false);
        signals.push(Signal {
            layer: Layer::Heuristic,
            confidence: if is_private { 0.3 } else { Confidence::MEDIUM.get() },
            code: "signal:ip-literal".into(),
            evidence: format!(
                "This site is addressed by a raw IP address ({}) instead of a domain name — typical of throwaway phishing hosts.",
                info.host
            ),
        });
    }

    // 2) Non-standard port (anything not 80/443 on http/https).
    if let Some(port) = info.explicit_port {
        signals.push(Signal {
            layer: Layer::Heuristic,
            confidence: 0.4,
            code: "signal:nonstandard-port".into(),
            evidence: format!(
                "This site is served on the unusual port {port}. Legitimate sites almost always use the standard ports."
            ),
        });
    }

    // 3) Known URL shortener: the actual destination is hidden. The
    // pipeline expands shorteners before calling the shield, so seeing one
    // here means the chain couldn't be expanded (loop/limit) — suspicious.
    if is_shortener(&info.host) {
        signals.push(Signal {
            layer: Layer::Heuristic,
            confidence: Confidence::MEDIUM.get(),
            code: "signal:shortener".into(),
            evidence: format!(
                "This link hides its destination behind the URL shortener {}. It could lead anywhere.",
                info.host
            ),
        });
    }

    // 4) Credential keywords in the path of a non-HTTPS URL.
    if info.scheme == "http"
        && full_url.to_lowercase().split(&['/', '-', '_', '.'][..]).any(|tok| {
            matches!(
                tok,
                "login" | "signin" | "verify" | "account" | "password" | "secure" | "update"
            )
        })
    {
        signals.push(Signal {
            layer: Layer::Heuristic,
            confidence: Confidence::MEDIUM.get(),
            code: "signal:credentials-over-http".into(),
            evidence:
                "This page looks like a login form but is not using HTTPS — anything you type would travel unencrypted."
                .into(),
        });
    }

    // 5) Excessive subdomain depth (5+ labels): "secure.login.verify.bank.auth.example.top".
    let labels = info.host.split('.').count();
    if labels >= 5 {
        signals.push(Signal {
            layer: Layer::Heuristic,
            confidence: 0.4,
            code: "signal:subdomain-depth".into(),
            evidence: format!(
                "The address contains an unusually deep chain of {labels} subdomains, a common trick to bury the real domain name."
            ),
        });
    }

    // 6) '@' in the URL (userinfo trick: https://google.com@evil.top/).
    // The url crate puts userinfo in `username`; if present while a
    // lookalike domain follows, flag it.
    if !info.url.username().is_empty() {
        signals.push(Signal {
            layer: Layer::Heuristic,
            confidence: Confidence::HIGH.get(),
            code: "signal:url-userinfo".into(),
            evidence: format!(
                "The address embeds '{}' before an '@' sign — the browser will actually visit {}, which may not be what the link displays.",
                info.url.username(),
                info.host
            ),
        });
    }

    signals
}

fn is_shortener(host: &str) -> bool {
    SHORTENERS.iter().any(|s| host == *s || host.ends_with(&format!(".{s}")))
}

fn is_private(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 10 || o[0] == 172 && (16..=31).contains(&o[1]) || o[0] == 192 && o[2] == 168
        }
        std::net::IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00, // fc00::/7 ULA
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    fn sigs_for(url: &str) -> Vec<Signal> {
        let info = UrlInfo::parse(url).unwrap_or_else(|e| panic!("{e}"));
        check(&info, url)
    }

    fn codes(sigs: &[Signal]) -> Vec<&str> {
        sigs.iter().map(|s| s.code.as_str()).collect()
    }

    #[test]
    fn ip_literal_flagged() {
        let sigs = sigs_for("http://203.0.113.7/login");
        assert!(codes(&sigs).contains(&"signal:ip-literal"));
        // localhost softer confidence
        let local = sigs_for("http://127.0.0.1:8080/");
        let ip_sig = local
            .iter()
            .find(|s| s.code == "signal:ip-literal")
            .unwrap_or_else(|| panic!("missing"));
        assert!(ip_sig.confidence < 0.5);
    }

    #[test]
    fn port_flagged() {
        assert!(codes(&sigs_for("https://example.com:8443/")).contains(&"signal:nonstandard-port"));
        assert!(!codes(&sigs_for("https://example.com/")).contains(&"signal:nonstandard-port"));
    }

    #[test]
    fn shortener_flagged() {
        assert!(codes(&sigs_for("https://bit.ly/abc123")).contains(&"signal:shortener"));
        assert!(!codes(&sigs_for("https://example.com/")).contains(&"signal:shortener"));
    }

    #[test]
    fn http_login_flagged() {
        assert!(
            codes(&sigs_for("http://example.com/login")).contains(&"signal:credentials-over-http")
        );
        assert!(!codes(&sigs_for("https://example.com/login"))
            .contains(&"signal:credentials-over-http"));
    }

    #[test]
    fn deep_subdomains_flagged() {
        let sigs = sigs_for("https://secure.login.verify.auth.bank.example.top/");
        assert!(codes(&sigs).contains(&"signal:subdomain-depth"));
    }

    #[test]
    fn userinfo_trick_flagged() {
        let sigs = sigs_for("https://google.com@evil.top/");
        assert!(codes(&sigs).contains(&"signal:url-userinfo"));
        assert!(sigs[0].evidence.contains("evil.top"));
    }

    #[test]
    fn clean_url_no_signals() {
        assert!(sigs_for("https://en.wikipedia.org/wiki/Rust").is_empty());
    }
}
