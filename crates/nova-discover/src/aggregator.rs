//! Feed aggregation: parse via feed-rs, conditional GET (ETag/If-Modified-
//! Since), max 6 concurrent fetches, dedup by GUID/URL hash, shield-check
//! every item URL (flagged ⇒ source auto-removed + threat-logged).

use nova_core::url_util::UrlInfo;
use nova_storage::feed::FeedItem;
use nova_storage::Store;
use sha2::{Digest, Sha256};
use std::sync::Arc;

pub struct Aggregator {
    pub client: reqwest::Client,
    pub store: Store,
    pub shield: Option<Arc<nova_shield::Shield>>,
}

fn guid_for(url: &str) -> String {
    let mut h = Sha256::new();
    h.update(url.trim_end_matches('/').as_bytes());
    hex::encode(h.finalize())[..32].to_string()
}

impl Aggregator {
    /// Refresh every due source (15-min cadence decided by the caller's
    /// scheduler). Jittered start, ≤6 concurrent fetches.
    pub async fn refresh_all(&self) -> (usize, usize) {
        let due = self.store.feed_sources_due(14 * 60).unwrap_or_default();
        if due.is_empty() {
            return (0, 0);
        }
        let sem = Arc::new(tokio::sync::Semaphore::new(6));
        let mut handles = Vec::new();
        for src in due {
            let permit = sem.clone().acquire_owned().await.ok();
            let this_self = AggregatorHandle {
                client: self.client.clone(),
                store: self.store.clone(),
                shield: self.shield.clone(),
            };
            handles.push(tokio::spawn(async move {
                let _permit = permit;
                this_self.refresh_one(src).await
            }));
        }
        let mut total = 0;
        let mut ok_count = 0;
        for h in handles {
            if let Ok(n) = h.await {
                total += n;
                ok_count += 1;
            }
        }
        (ok_count, total)
    }
}

/// Cloneable handle for the spawned tasks.
struct AggregatorHandle {
    client: reqwest::Client,
    store: Store,
    shield: Option<Arc<nova_shield::Shield>>,
}

impl AggregatorHandle {
    async fn refresh_one(&self, src: nova_storage::feed::FeedSource) -> usize {
        let mut req = self.client.get(&src.url).header(
            "accept",
            "application/rss+xml, application/atom+xml, application/xml, text/xml",
        );
        if !src.etag.is_empty() {
            req = req.header(reqwest::header::ETAG, &src.etag);
        }
        if !src.last_modified.is_empty() {
            req = req.header(reqwest::header::IF_MODIFIED_SINCE, &src.last_modified);
        }
        let resp = match req.send().await {
            Ok(r) => r,
            Err(_) => {
                self.store.feed_source_update_fetch_state(&src.url, "", "", "error").ok();
                return 0;
            }
        };
        if resp.status() == reqwest::StatusCode::NOT_MODIFIED {
            self.store
                .feed_source_update_fetch_state(&src.url, &src.etag, &src.last_modified, "ok")
                .ok();
            return 0;
        }
        if !resp.status().is_success() {
            self.store.feed_source_update_fetch_state(&src.url, "", "", "error").ok();
            return 0;
        }
        let etag = resp
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        let lm = resp
            .headers()
            .get(reqwest::header::LAST_MODIFIED)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        let body = match resp.text().await {
            Ok(b) => b,
            Err(_) => {
                self.store.feed_source_update_fetch_state(&src.url, "", "", "error").ok();
                return 0;
            }
        };
        let feed = match feed_rs::parser::parse(body.as_bytes()) {
            Ok(f) => f,
            Err(_) => {
                self.store.feed_source_update_fetch_state(&src.url, "", "", "error").ok();
                return 0;
            }
        };
        let now = chrono::Utc::now().timestamp();
        let mut inserted = 0;
        for entry in feed.entries {
            let Some(link) = entry.links.first() else { continue };
            let url = link.href.clone();
            if url.is_empty() || !url.starts_with("http") {
                continue;
            }

            // FULL SHIELD INTEGRATION: flag ⇒ drop item + auto-remove source.
            if let Some(shield) = &self.shield {
                let verdict = shield.check_navigation(&url).await;
                if verdict.is_blocked() {
                    self.store.feed_source_flag_and_remove(&src.url).ok();
                    let entry = nova_storage::threat_log::ThreatLogEntry {
                        id: 0,
                        timestamp: now,
                        url: src.url.clone(),
                        host: UrlInfo::parse(&src.url).map(|i| i.host).unwrap_or_default(),
                        layer: "feed".into(),
                        action: "block".into(),
                        reason: format!(
                            "feed source served a flagged URL: {}",
                            verdict.primary_reason
                        ),
                        confidence: verdict.confidence,
                    };
                    self.store.threat_log_insert(&entry).ok();
                    return 0;
                }
            }

            let title = entry.title.map(|t| t.content).unwrap_or_default();
            let summary = entry.summary.map(|s| s.content).unwrap_or_default();
            // Strip HTML tags from the summary for search/indexing.
            let summary = strip_html(&summary);
            // feed-rs 3.x MediaObject.content: Vec<MediaContent>, each
            // with a url field. Take the first image-ish URL.
            let image = entry
                .media
                .iter()
                .flat_map(|m| m.content.iter())
                .filter_map(|c| c.url.as_ref())
                .map(|u| u.to_string())
                .next()
                .unwrap_or_default();
            let item = FeedItem {
                id: 0,
                guid: guid_for(&url),
                url,
                title,
                summary,
                source_name: src.name.clone(),
                source_url: src.url.clone(),
                category: src.category.clone(),
                image_url: image,
                published_at: entry.published.map(|p| p.timestamp()).unwrap_or(now),
                fetched_at: now,
                read: false,
                read_later: false,
            };
            if self.store.feed_item_insert(&item).unwrap_or(false) {
                inserted += 1;
            }
        }
        self.store.feed_source_update_fetch_state(&src.url, &etag, &lm, "ok").ok();
        inserted
    }
}

fn strip_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_tag = false;
    for c in s.chars() {
        match c {
            '<' => in_tag = true,
            '>' => in_tag = false,
            c if !in_tag => out.push(c),
            _ => {}
        }
    }
    out
}

/// One-shot convenience for nova-ui startup + scheduler.
pub async fn refresh_all(
    store: &Store,
    client: &reqwest::Client,
    shield: Option<Arc<nova_shield::Shield>>,
) -> (usize, usize) {
    let agg = Aggregator { client: client.clone(), store: store.clone(), shield };
    agg.refresh_all().await
}

/// Seed the DB with registry sources (idempotent upsert) — runs at startup.
pub fn seed_registry_sources(
    store: &Store,
    country: &str,
    custom: &[nova_core::config::CustomFeedSource],
) {
    for def in crate::registry::feeds_for_country(country, custom) {
        let src = nova_storage::feed::FeedSource {
            id: 0,
            url: def.url,
            name: def.name,
            category: def.category,
            country: def.country,
            origin: "registry".into(),
            enabled: true,
            etag: String::new(),
            last_modified: String::new(),
            last_fetch: 0,
            last_status: String::new(),
            failure_count: 0,
        };
        store.feed_source_upsert(&src).ok();
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    #[test]
    fn guid_stable_and_normalizes_trailing_slash() {
        assert_eq!(guid_for("https://a.com/x"), guid_for("https://a.com/x/"));
        assert_ne!(guid_for("https://a.com/x"), guid_for("https://a.com/y"));
    }

    #[test]
    fn html_stripped() {
        assert_eq!(strip_html("<p>Hello <b>world</b></p>"), "Hello world");
    }

    #[test]
    fn seeds_registry_into_store() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let store = Store::open(&dir.path().join("a.db")).unwrap_or_else(|e| panic!("{e}"));
        std::mem::forget(dir);
        seed_registry_sources(&store, "IN", &[]);
        let sources = store.feed_sources_all().unwrap_or_else(|e| panic!("{e}"));
        assert!(!sources.is_empty());
        assert!(store.feed_sources_due(900).unwrap_or_else(|e| panic!("{e}")).len() > 5);
    }
}
