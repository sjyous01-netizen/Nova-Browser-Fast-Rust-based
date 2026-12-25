//! Feed parsers + the background updater. Lists ship bundled (Day-0
//! protection) and refresh every 30 minutes with delta-style full-file
//! fetches (OpenPhish community feed is small; URLhaus now needs an
//! Auth-Key so it is optional at runtime and absent from the bundle).

use crate::lists::store::{ListStore, ThreatHashes};
use std::time::Duration;
use tracing::{info, warn};

/// Static list identity. The `name` string is what `find_hit` returns and
/// what the Threat Monitor shows, so it lives here, once.
pub struct FeedDef {
    pub name: &'static str,
    pub urls: &'static [&'static str],
}

pub const OPENPHISH: FeedDef =
    FeedDef { name: "openphish", urls: &["https://openphish.com/feed.txt"] };

pub const URLHAUS: FeedDef = FeedDef {
    name: "urlhaus",
    // New abuse.ch API requires an Auth-Key header; kept as a runtime
    // option via `FeedDef::with_auth` in the updater.
    urls: &["https://urlhaus.abuse.ch/api/v1/urls/text/"],
};

/// Parse a plain-text feed (one URL per line) into owned URLs.
pub fn parse_plain_lines(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with(';'))
        .filter(|l| l.starts_with("http://") || l.starts_with("https://"))
        .map(str::to_string)
        .collect()
}

/// Parse Spamhaus DROP format: "1.2.3.0/24 ; SBLxxxx ; date".
/// Returns the CIDR network as a (ip, prefix) pair for DoH answer checks.
pub fn parse_drop_networks(text: &str) -> Vec<(std::net::IpAddr, u8)> {
    text.lines()
        .filter_map(|line| {
            let first = line.split(';').next()?.trim();
            let (ip, prefix) = first.split_once('/')?;
            let ip: std::net::IpAddr = ip.parse().ok()?;
            let prefix: u8 = prefix.parse().ok()?;
            Some((ip, prefix))
        })
        .collect()
}

/// Everything bundled into the binary. Rebuilt at startup into the live
/// `ListStore`, so the very first navigation is already protected.
pub fn bundled_lists() -> Vec<(&'static str, Vec<String>)> {
    let openphish: Vec<String> = parse_plain_lines(include_str!("../../assets/openphish.txt"));
    vec![(OPENPHISH.name, openphish)]
}

/// IP blocklist (Spamhaus DROP) bundled for DoH result checks.
pub fn bundled_ip_blocklist() -> Vec<(std::net::IpAddr, u8)> {
    parse_drop_networks(include_str!("../../assets/spamhaus_drop.txt"))
}

/// Top-domains snapshot (Cisco Umbrella top-200k) for typosquat distance
/// checks. Parsed once, lazily; ~200k lines parse in a few ms.
pub fn bundled_top_domains() -> Vec<String> {
    static TOP: once_cell::sync::Lazy<Vec<String>> = once_cell::sync::Lazy::new(|| {
        include_str!("../../assets/umbrella_top200k.csv")
            .lines()
            .filter_map(|l| {
                let domain = l.split(',').nth(1)?.trim();
                (!domain.is_empty()).then(|| domain.to_string())
            })
            .collect()
    });
    TOP.clone()
}

/// Curated brand list for impersonation + typosquat detection. These are
/// the domains users actually get phished against.
pub const BRANDS: &[(&str, &[&str])] = &[
    ("google", &["google.com", "gmail.com"]),
    ("apple", &["apple.com", "icloud.com"]),
    ("microsoft", &["microsoft.com", "live.com", "outlook.com", "office.com"]),
    ("amazon", &["amazon.com", "amazon.in", "amazon.co.uk"]),
    ("facebook", &["facebook.com", "meta.com"]),
    ("instagram", &["instagram.com"]),
    ("whatsapp", &["whatsapp.com"]),
    ("netflix", &["netflix.com"]),
    ("paypal", &["paypal.com"]),
    ("ebay", &["ebay.com"]),
    ("twitter", &["twitter.com", "x.com"]),
    ("linkedin", &["linkedin.com"]),
    ("github", &["github.com"]),
    ("dropbox", &["dropbox.com"]),
    ("adobe", &["adobe.com"]),
    ("sbi", &["sbi.co.in", "onlinesbi.sbi"]),
    ("hdfc", &["hdfcbank.com"]),
    ("icici", &["icicibank.com"]),
    ("axis", &["axisbank.com"]),
    ("kotak", &["kotak.com"]),
    ("pnb", &["pnbindia.in"]),
    ("bankofindia", &["bankofindia.co.in"]),
    ("canarabank", &["canarabank.com"]),
    ("unionbank", &["unionbankofindia.co.in"]),
    ("indianbank", &["indianbank.in"]),
    ("airtel", &["airtel.in"]),
    ("jio", &["jio.com"]),
    ("bsnl", &["bsnl.co.in"]),
    ("irctc", &["irctc.co.in"]),
    ("lic", &["licindia.in"]),
    ("gst", &["gst.gov.in"]),
    ("income tax", &["incometax.gov.in"]),
    ("chase", &["chase.com"]),
    ("wellsfargo", &["wellsfargo.com"]),
    ("bankofamerica", &["bankofamerica.com"]),
    ("citibank", &["citibank.com", "citi.com"]),
    ("hsbc", &["hsbc.com"]),
    ("barclays", &["barclays.co.uk"]),
    ("lloyds", &["lloydsbank.com"]),
    ("santander", &["santander.co.uk"]),
    ("revolut", &["revolut.com"]),
    ("binance", &["binance.com"]),
    ("coinbase", &["coinbase.com"]),
    ("metamask", &["metamask.io"]),
    ("steam", &["steampowered.com"]),
    ("roblox", &["roblox.com"]),
    ("discord", &["discord.com"]),
    ("zoom", &["zoom.us"]),
    ("dhl", &["dhl.com"]),
    ("fedex", &["fedex.com"]),
    ("ups", &["ups.com"]),
    ("usps", &["usps.com"]),
];

/// URL shorteners we pre-expand before checking (Layer 3 signal).
pub const SHORTENERS: &[&str] = &[
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "adf.ly",
    "cutt.ly",
    "rebrand.ly",
    "shorturl.at",
    "rb.gy",
    "lnkd.in",
    "s.id",
    "tiny.cc",
    "bit.do",
    "v.gd",
    "clc.to",
    "shorte.st",
    "bl.ink",
    "t.ly",
    "trib.al",
    "flip.it",
    "cutt.us",
    "gg.gg",
    "ity.im",
    "qr.ae",
];

/// Background updater: fetch feeds every 30 minutes and hot-swap lists.
/// Runs inside tokio; failures log and retry next cycle (feed downtime must
/// never take the shield down — bundled lists keep protecting).
pub struct FeedUpdater {
    client: reqwest::Client,
    store: std::sync::Arc<ListStore>,
    defs: Vec<FeedDef>,
    auth_key: Option<String>,
}

impl FeedUpdater {
    pub fn new(store: std::sync::Arc<ListStore>, auth_key: Option<String>) -> Self {
        let client = reqwest::Client::builder()
            .user_agent(nova_core::GENERIC_USER_AGENT)
            .timeout(Duration::from_secs(30))
            .build()
            .unwrap_or_default();
        Self { client, store, defs: vec![OPENPHISH, URLHAUS], auth_key }
    }

    /// One refresh pass over all feeds. Returns (list_name, urls_added).
    pub async fn refresh_once(&self) -> Vec<(&'static str, usize)> {
        let mut results = Vec::new();
        for def in &self.defs {
            let mut urls = Vec::new();
            for feed_url in def.urls {
                match self.fetch_text(feed_url).await {
                    Ok(text) => urls.extend(parse_plain_lines(&text)),
                    Err(e) => warn!(feed = def.name, %e, "feed fetch failed; keeping old list"),
                }
            }
            if !urls.is_empty() {
                let n = urls.len();
                self.store.set_list(ThreatHashes::from_urls(def.name, urls));
                info!(feed = def.name, count = n, "threat list updated");
                results.push((def.name, n));
            }
        }
        results
    }

    async fn fetch_text(&self, url: &str) -> Result<String, reqwest::Error> {
        let mut req = self.client.get(url);
        if url.starts_with("https://urlhaus.abuse.ch/") {
            if let Some(key) = &self.auth_key {
                req = req.header("Auth-Key", key);
            }
        }
        let resp = req.send().await?;
        let resp = resp.error_for_status()?;
        resp.text().await
    }

    /// Spawn the eternal 30-minute loop (called once from nova-ui).
    pub fn spawn(self: std::sync::Arc<Self>) {
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(30 * 60));
            // First tick fires immediately: warm the lists at startup.
            loop {
                ticker.tick().await;
                let _ = self.refresh_once().await;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_openphish_parses() {
        let lists = bundled_lists();
        assert_eq!(lists.len(), 1);
        assert!(lists[0].1.len() > 50, "expected real feed, got {}", lists[0].1.len());
        let store = ListStore::new();
        store.set_list(ThreatHashes::from_urls(lists[0].0, lists[0].1.clone()));
        // A real OpenPhish URL from the bundle must hit.
        let sample = &lists[0].1[0];
        assert_eq!(store.find_hit(sample), Some("openphish"));
        assert_eq!(store.find_hit("https://www.wikipedia.org/"), None);
    }

    #[test]
    fn drop_networks_parse() {
        let nets = bundled_ip_blocklist();
        assert!(!nets.is_empty());
        for (ip, prefix) in &nets {
            let max = if ip.is_ipv4() { 32 } else { 128 };
            assert!(*prefix <= max, "bad prefix {prefix} for {ip}");
        }
    }

    #[test]
    fn top_domains_loaded() {
        let domains = bundled_top_domains();
        assert!(domains.len() > 100_000, "got {}", domains.len());
        assert!(domains.iter().take(1000).any(|d| d == "apple.com"));
    }

    #[test]
    fn parse_lines_filters_junk() {
        let text = "# comment\n;another\nhttps://a.com\nhttp://b.com\njunk\n\n";
        let urls = parse_plain_lines(text);
        assert_eq!(urls, vec!["https://a.com", "http://b.com"]);
    }
}
