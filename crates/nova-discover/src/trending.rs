//! Trending: Signal A (Google Trends RSS) + Signal B (local virality via
//! title-similarity clustering). Works offline on Signal B alone.

use nova_storage::feed::FeedItem;
use nova_storage::Store;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrendingItem {
    pub title: String,
    /// "trends" (Signal A) | "covered" (Signal B) | "both".
    pub origin: String,
    /// For Signal B: how many independent sources covered it.
    pub source_count: usize,
    pub url: String,
    pub traffic: String,
    pub score: f64,
}

/// Signal B: cluster items from the last 24h by title token Jaccard ≥ 0.5;
/// clusters with >1 independent source rank by (coverage, freshness).
pub fn compute_trending(store: &Store, now: i64, limit: usize) -> Vec<TrendingItem> {
    let since = now - 86_400;
    let items = store.feed_items_recent_all(since).unwrap_or_default();
    if items.is_empty() {
        return Vec::new();
    }

    // Pre-tokenize (normalized: lowercase alphanumerics).
    let tokenized: Vec<(HashSet<String>, &FeedItem)> =
        items.iter().map(|it| (tokenize(&it.title), it)).collect();

    // Union-find clustering by Jaccard similarity.
    let n = tokenized.len();
    let mut parent: Vec<usize> = (0..n).collect();
    fn find(p: &mut Vec<usize>, i: usize) -> usize {
        if p[i] == i {
            i
        } else {
            let r = find(p, p[i]);
            p[i] = r;
            r
        }
    }
    for i in 0..n {
        for j in (i + 1)..n {
            let (a, b) = (&tokenized[i].0, &tokenized[j].0);
            let inter = a.intersection(b).count();
            let union = a.len() + b.len() - inter;
            if union > 0 && inter as f64 / union as f64 >= 0.5 {
                let ri = find(&mut parent, i);
                let rj = find(&mut parent, j);
                if ri != rj {
                    parent[ri] = rj;
                }
            }
        }
    }

    // Aggregate clusters: titles, sources, best (freshest) URL.
    let mut clusters: HashMap<usize, Vec<&FeedItem>> = HashMap::new();
    for (i, item) in tokenized.iter().enumerate() {
        let root = find(&mut parent, i);
        clusters.entry(root).or_default().push(item.1);
    }

    // Signal A: cached trends topics (already fetched by the scheduler).
    let country = match store.geo_get(now) {
        Ok(Some(g)) => g.country,
        _ => "GLOBAL".to_string(),
    };
    let mut trends: HashSet<String> = HashSet::new();
    for t in store.trending_for_country(&country, 20).unwrap_or_default() {
        let joined: String = tokenize(&t.title).into_iter().collect::<Vec<_>>().join(" ");
        trends.insert(joined);
    }

    let mut out: Vec<TrendingItem> = clusters
        .into_values()
        .filter_map(|members| {
            if members.is_empty() {
                return None;
            }
            let sources: HashSet<&str> = members.iter().map(|m| m.source_url.as_str()).collect();
            let source_count = sources.len();
            // Freshness: newest item in the cluster.
            let newest = members.iter().max_by_key(|m| m.published_at)?;
            let age_hours = ((now - newest.published_at).max(0) / 3600) as f64;
            // Freshness decay: half-life 6h.
            let decay = 0.5f64.powf(age_hours / 6.0);
            let title = newest.title.clone();
            let norm_title = tokenize(&title).into_iter().collect::<Vec<_>>().join(" ");
            let is_trend = trends.contains(&norm_title);
            // Score: coverage dominates, freshness multiplies.
            let score = source_count as f64 * decay * if is_trend { 1.5 } else { 1.0 };
            // Only multi-source clusters or trend matches are "trending".
            if source_count < 2 && !is_trend {
                return None;
            }
            Some(TrendingItem {
                title,
                origin: if is_trend { "trends".into() } else { "covered".into() },
                source_count,
                url: newest.url.clone(),
                traffic: String::new(),
                score,
            })
        })
        .collect();
    out.sort_by(|a, b| b.score.partial_cmp(&a.score).unwrap_or(std::cmp::Ordering::Equal));
    out.truncate(limit);
    out
}

fn tokenize(s: &str) -> HashSet<String> {
    s.to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| t.len() > 2)
        .map(str::to_string)
        .collect()
}

/// Signal A fetch: Google Trends RSS for a geo (parsed like any feed).
pub async fn fetch_trends(store: &Store, client: &reqwest::Client, country: &str) -> usize {
    let url = format!("https://trends.google.com/trending/rss?geo={country}");
    let Ok(resp) = client.get(&url).send().await else { return 0 };
    if !resp.status().is_success() {
        return 0;
    }
    let Ok(body) = resp.text().await else {
        return 0;
    };
    let Ok(feed) = feed_rs::parser::parse(body.as_bytes()) else {
        return 0;
    };
    let now = chrono::Utc::now().timestamp();
    let topics: Vec<nova_storage::trending::TrendingTopic> = feed
        .entries
        .into_iter()
        .map(|e| nova_storage::trending::TrendingTopic {
            title: e.title.map(|t| t.content).unwrap_or_default(),
            country: country.to_string(),
            approx_traffic: String::new(),
            picture_url: String::new(),
            news_item_url: e.links.first().map(|l| l.href.clone()).unwrap_or_default(),
            fetched_at: now,
        })
        .collect();
    let n = topics.len();
    store.trending_replace(country, &topics).ok();
    n
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    fn store_with_items() -> Store {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let store = Store::open(&dir.path().join("t.db")).unwrap_or_else(|e| panic!("{e}"));
        std::mem::forget(dir);
        let now = chrono::Utc::now().timestamp();
        // Two sources covering the same story → cluster.
        for (src, title) in [
            ("https://a.com/rss", "Nova Browser hits one million downloads"),
            ("https://b.com/rss", "Nova Browser hits 1 million downloads today"),
            ("https://c.com/rss", "Unrelated story about gardening tips"),
        ] {
            store
                .feed_item_insert(&FeedItem {
                    id: 0,
                    guid: format!("{src}-1"),
                    url: format!("https://item.{}", src.trim_start_matches("https://")),
                    title: title.into(),
                    summary: String::new(),
                    source_name: src.into(),
                    source_url: src.into(),
                    category: "top".into(),
                    image_url: String::new(),
                    published_at: now - 600,
                    fetched_at: now,
                    read: false,
                    read_later: false,
                })
                .unwrap_or_else(|e| panic!("{e}"));
        }
        store
    }

    #[test]
    fn clusters_multi_source_stories() {
        let store = store_with_items();
        let now = chrono::Utc::now().timestamp();
        let trending = compute_trending(&store, now, 10);
        assert!(!trending.is_empty(), "expected the 2-source story to trend");
        assert_eq!(trending[0].source_count, 2);
        assert!(trending[0].title.contains("Nova Browser"));
        assert_eq!(trending[0].origin, "covered");
    }

    #[test]
    fn empty_feed_no_crash() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let store = Store::open(&dir.path().join("e.db")).unwrap_or_else(|e| panic!("{e}"));
        std::mem::forget(dir);
        assert!(compute_trending(&store, chrono::Utc::now().timestamp(), 10).is_empty());
    }
}
