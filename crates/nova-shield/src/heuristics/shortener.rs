//! URL shortener pre-expansion (Layer 3 prerequisite): follow redirects for
//! known shorteners so the shield judges the FINAL destination, not the
//! wrapper. Bounded to 5 hops.

use crate::lists::feeds::SHORTENERS;
use nova_core::url_util::UrlInfo;
use std::future::Future;
use std::pin::Pin;

pub const MAX_HOPS: usize = 5;

/// If `url` is a known shortener link, expand it (GET, no body processing).
/// On any failure return the original — the shield then flags the
/// unexpanded shortener itself (fail-visible, never fail-open).
pub async fn expand(client: &reqwest::Client, url: &str) -> String {
    let Ok(info) = UrlInfo::parse(url) else {
        return url.to_string();
    };
    if !SHORTENERS.contains(&info.host.as_str()) {
        return url.to_string(); // not a shortener: nothing to do
    }
    match expand_chain(client, url, 0).await {
        Some(final_url) => final_url,
        None => url.to_string(),
    }
}

type BoxFut<'a> = Pin<Box<dyn Future<Output = Option<String>> + Send + 'a>>;

/// Recursive hop follower. reqwest's built-in redirect following is
/// disabled per-request is not needed here: we ask for each hop manually
/// because a redirect to ANOTHER shortener must keep expanding.
fn expand_chain<'a>(client: &'a reqwest::Client, url: &'a str, depth: usize) -> BoxFut<'a> {
    Box::pin(async move {
        if depth >= MAX_HOPS {
            return None; // chain too long: suspicious by itself
        }
        let resp =
            client.get(url).timeout(std::time::Duration::from_millis(500)).send().await.ok()?;
        let status = resp.status();
        if status.is_redirection() || status.is_success() {
            if let Some(loc) = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
            {
                let next = absolutize(url, &loc);
                let Ok(next_info) = UrlInfo::parse(&next) else {
                    return Some(next);
                };
                if SHORTENERS.contains(&next_info.host.as_str()) {
                    return expand_chain(client, &next, depth + 1).await;
                }
                return Some(next);
            }
            // 200 without Location: the shortener serves an HTML page;
            // treat the original as final (content inspection will see it).
            return Some(url.to_string());
        }
        None
    })
}

/// Resolve a possibly-relative Location header against the request URL.
fn absolutize(base: &str, location: &str) -> String {
    if location.starts_with("http://") || location.starts_with("https://") {
        location.to_string()
    } else if let Ok(base_url) = url::Url::parse(base) {
        match base_url.join(location) {
            Ok(joined) => joined.to_string(),
            Err(_) => location.to_string(),
        }
    } else {
        location.to_string()
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    #[test]
    fn absolutize_relative_and_absolute() {
        assert_eq!(absolutize("https://bit.ly/x", "https://evil.top/a"), "https://evil.top/a");
        assert_eq!(absolutize("https://bit.ly/x", "/go/here"), "https://bit.ly/go/here");
    }

    #[tokio::test]
    async fn non_shortener_passthrough() {
        let client = reqwest::Client::new();
        let out = expand(&client, "https://example.com/page").await;
        assert_eq!(out, "https://example.com/page");
    }

    #[test]
    fn shortener_hosts_recognized() {
        for h in ["bit.ly", "t.co", "cutt.ly"] {
            assert!(SHORTENERS.contains(&h));
        }
    }
}
