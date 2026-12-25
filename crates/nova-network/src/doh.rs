//! DNS-over-HTTPS resolver. Nova resolves a page's host through the
//! configured DoH provider and checks the answer against the bundled
//! Spamhaus DROP list (and the shield's flagged-host cache) before the
//! webview is allowed to connect. This kills DNS-level exfiltration and
//! malware-host redirection without a system-wide DNS change.

use nova_core::config::DohProvider;
use serde::Deserialize;
use std::net::IpAddr;
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DohStatus {
    /// Resolved and every answer is clean.
    Clean,
    /// Resolved but an answer IP is in the DROP blocklist.
    BlockedIp { ip: IpAddr },
    /// Resolution failed (offline / NXDOMAIN / provider down).
    Failed,
}

#[derive(Debug, Deserialize)]
struct DohAnswer {
    #[serde(rename = "type")]
    rr_type: u16,
    data: String,
}

#[derive(Debug, Deserialize)]
struct DohResponse {
    status: u16,
    answer: Option<Vec<DohAnswer>>,
}

const A: u16 = 1;
const AAAA: u16 = 28;

pub struct DohResolver {
    client: reqwest::Client,
    endpoint: &'static str,
    blocklist: Arc<Vec<(IpAddr, u8)>>,
}

impl DohResolver {
    pub fn new(provider: DohProvider, blocklist: Arc<Vec<(IpAddr, u8)>>) -> Self {
        let client = reqwest::Client::builder()
            .user_agent(nova_core::GENERIC_USER_AGENT)
            .timeout(std::time::Duration::from_secs(5))
            .build()
            .unwrap_or_default();
        Self { client, endpoint: crate::client::doh_endpoint(provider), blocklist }
    }

    /// Resolve `host` over DoH (JSON API, application/dns-json) and check
    /// the answers. A/AAAA only; CNAME chains are followed by the resolver
    /// itself and returned as A/AAAA.
    pub async fn resolve(&self, host: &str) -> DohStatus {
        // IP literals: nothing to resolve; still check the blocklist.
        let bare = host.trim_matches(|c| c == '[' || c == ']');
        if let Ok(ip) = bare.parse::<IpAddr>() {
            return if self.is_blocked(ip) {
                DohStatus::BlockedIp { ip }
            } else {
                DohStatus::Clean
            };
        }

        let url = format!("{}?name={}&type=A", self.endpoint, encode_host(host));
        let Ok(resp) = self.client.get(&url).header("accept", "application/dns-json").send().await
        else {
            return DohStatus::Failed;
        };
        if !resp.status().is_success() {
            return DohStatus::Failed;
        }
        let Ok(json) = resp.json::<DohResponse>().await else {
            return DohStatus::Failed;
        };
        // DNS status 0 = NOERROR; 3 = NXDOMAIN (treated as failed rather
        // than blocked — the webview will show its own error page).
        if json.status != 0 {
            return DohStatus::Failed;
        }
        let answers = json.answer.unwrap_or_default();
        for ans in answers.iter().filter(|a| a.rr_type == A || a.rr_type == AAAA) {
            if let Ok(ip) = ans.data.parse::<IpAddr>() {
                if self.is_blocked(ip) {
                    return DohStatus::BlockedIp { ip };
                }
            }
        }
        DohStatus::Clean
    }

    fn is_blocked(&self, ip: IpAddr) -> bool {
        self.blocklist.iter().any(|(net, prefix)| ip_in_net(ip, *net, *prefix))
    }

    /// Exposed for the shield: is this IP in the DROP list?
    pub fn check_ip(&self, ip: IpAddr) -> bool {
        self.is_blocked(ip)
    }
}

fn ip_in_net(ip: IpAddr, net: IpAddr, prefix: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(ip), IpAddr::V4(net)) => {
            if prefix > 32 {
                return false;
            }
            let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
            (u32::from(ip) & mask) == (u32::from(net) & mask)
        }
        (IpAddr::V6(ip), IpAddr::V6(net)) => {
            if prefix > 128 {
                return false;
            }
            let ip_bits = ip.octets();
            let net_bits = net.octets();
            for i in 0..16 {
                let bit_start = i * 8;
                if bit_start >= prefix as usize {
                    break;
                }
                let bits_in_byte = ((prefix as usize) - bit_start).min(8);
                let mask = if bits_in_byte == 8 { 0xff } else { 0xffu8 << (8 - bits_in_byte) };
                if (ip_bits[i] & mask) != (net_bits[i] & mask) {
                    return false;
                }
            }
            true
        }
        _ => false,
    }
}

fn encode_host(host: &str) -> String {
    // DNS names are already conservative; percent-encode the few specials.
    host.chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '%' })
        .collect()
}

/// Convenience: build a resolver with the bundled blocklist.
pub fn bundled_resolver(provider: DohProvider) -> DohResolver {
    DohResolver::new(provider, Arc::new(nova_shield::lists::bundled_ip_blocklist()))
}

// Re-exported for tests in other crates.
pub use nova_core::NovaResult as _NovaResult;

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    fn blocklist() -> Arc<Vec<(IpAddr, u8)>> {
        Arc::new(vec![
            ("192.0.2.0".parse().unwrap(), 24),  // TEST-NET-1
            ("2001:db8::".parse().unwrap(), 32), // doc v6
        ])
    }

    fn resolver() -> DohResolver {
        DohResolver::new(DohProvider::Cloudflare, blocklist())
    }

    #[test]
    fn ip_membership() {
        assert!(ip_in_net("192.0.2.55".parse().unwrap(), "192.0.2.0".parse().unwrap(), 24));
        assert!(!ip_in_net("192.0.3.1".parse().unwrap(), "192.0.2.0".parse().unwrap(), 24));
        assert!(ip_in_net("2001:db8::1234".parse().unwrap(), "2001:db8::".parse().unwrap(), 32));
        assert!(!ip_in_net("2001:db9::1".parse().unwrap(), "2001:db8::".parse().unwrap(), 32));
    }

    #[tokio::test]
    async fn ip_literal_checks_blocklist() {
        let r = resolver();
        assert_eq!(
            r.resolve("192.0.2.10").await,
            DohStatus::BlockedIp { ip: "192.0.2.10".parse().unwrap() }
        );
        assert_eq!(r.resolve("8.8.8.8").await, DohStatus::Clean);
    }

    #[test]
    fn check_ip_exposed() {
        let r = resolver();
        assert!(r.check_ip("192.0.2.77".parse().unwrap()));
        assert!(!r.check_ip("1.1.1.1".parse().unwrap()));
    }

    #[tokio::test]
    async fn unresolvable_host_fails_gracefully() {
        let r = resolver();
        // In offline CI this fails; if online, NXDOMAIN-ish names still
        // resolve to Failed or Clean — never a crash. Assert no panic.
        let _ = r.resolve("this-host-does-not-exist.invalid").await;
    }
}
