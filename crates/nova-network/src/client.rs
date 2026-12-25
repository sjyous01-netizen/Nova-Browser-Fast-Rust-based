//! Shared reqwest client factory. One client per purpose (shield / feeds /
//! downloads) with consistent UA, timeouts and proxy policy.

use nova_core::config::{DohProvider, NetworkConfig};
use std::time::Duration;

/// Build the standard Nova HTTP client.
/// - rustls only (no OpenSSL) per project constraint
/// - HTTP/2 enabled
/// - generic UA (no fingerprint leakage)
/// - optional proxy from config
pub fn build_client(net: &NetworkConfig) -> reqwest::Client {
    let mut builder = reqwest::Client::builder()
        .user_agent(nova_core::GENERIC_USER_AGENT)
        .timeout(Duration::from_secs(30))
        .connect_timeout(Duration::from_secs(10))
        .pool_max_idle_per_host(4);

    if let Some(proxy_url) = net.proxy.as_deref().filter(|p| !p.is_empty()) {
        match reqwest::Proxy::all(proxy_url) {
            Ok(mut p) => {
                // Bypass list: comma-joined host suffixes that go direct
                // (reqwest's NoProxy parses that form).
                if !net.proxy_bypass.is_empty() {
                    let list = net.proxy_bypass.join(",");
                    if let Some(np) = reqwest::NoProxy::from_string(&list) {
                        p = p.no_proxy(Some(np));
                    }
                }
                builder = builder.proxy(p);
            }
            Err(e) => {
                tracing::warn!(%e, proxy = proxy_url, "invalid proxy URL; going direct");
            }
        }
    }
    builder.build().unwrap_or_default()
}

/// Map DohProvider to its resolver endpoint. `Auto` picks Cloudflare (best
/// global anycast coverage) but the choice is user-overridable in settings.
pub fn doh_endpoint(provider: DohProvider) -> &'static str {
    match provider {
        DohProvider::Cloudflare | DohProvider::Auto => "https://cloudflare-dns.com/dns-query",
        DohProvider::Quad9 => "https://dns.quad9.net:5053/dns-query",
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    #[test]
    fn builds_client_with_defaults() {
        let net = NetworkConfig::default();
        let c = build_client(&net);
        // A built client is usable (can't assert much without network, but
        // it must not be the disabled placeholder).
        let req = c.get("https://example.invalid/");
        assert!(format!("{req:?}").contains("example.invalid"));
    }

    #[test]
    fn doh_endpoints_valid() {
        assert!(doh_endpoint(DohProvider::Cloudflare).starts_with("https://"));
        assert!(doh_endpoint(DohProvider::Quad9).contains("quad9"));
        assert_eq!(doh_endpoint(DohProvider::Auto), doh_endpoint(DohProvider::Cloudflare));
    }

    #[test]
    fn bad_proxy_falls_back_to_direct() {
        let net = NetworkConfig { proxy: Some("::::not a url".into()), ..NetworkConfig::default() };
        let _c = build_client(&net); // must not panic
    }
}
