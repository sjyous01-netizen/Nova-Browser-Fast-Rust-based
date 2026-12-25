//! Google Trends RSS topics cache (Trending Signal A).

use crate::Store;
use nova_core::NovaResult;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrendingTopic {
    pub title: String,
    pub country: String,
    pub approx_traffic: String,
    pub picture_url: String,
    pub news_item_url: String,
    pub fetched_at: i64,
}

impl Store {
    /// Replace all topics for a country with a fresh batch.
    pub fn trending_replace(&self, country: &str, topics: &[TrendingTopic]) -> NovaResult<()> {
        self.write(|c| {
            let tx = c.unchecked_transaction().map_err(nova_err)?;
            tx.execute(
                "DELETE FROM trending_topics WHERE country = ?1",
                rusqlite::params![country],
            )
            .map_err(nova_err)?;
            for t in topics {
                tx.execute(
                    "INSERT OR IGNORE INTO trending_topics
                     (title, country, approx_traffic, picture_url, news_item_url, fetched_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    rusqlite::params![
                        t.title,
                        t.country,
                        t.approx_traffic,
                        t.picture_url,
                        t.news_item_url,
                        now()
                    ],
                )
                .map_err(nova_err)?;
            }
            tx.commit().map_err(nova_err)?;
            Ok(())
        })
    }

    pub fn trending_for_country(
        &self,
        country: &str,
        limit: u32,
    ) -> NovaResult<Vec<TrendingTopic>> {
        self.read(|c| {
            let mut stmt = c
                .prepare(
                    "SELECT title, country, approx_traffic, picture_url, news_item_url, fetched_at
                     FROM trending_topics WHERE country = ?1 ORDER BY id LIMIT ?2",
                )
                .map_err(nova_err)?;
            let rows = stmt
                .query_map(rusqlite::params![country, limit], |r| {
                    Ok(TrendingTopic {
                        title: r.get(0)?,
                        country: r.get(1)?,
                        approx_traffic: r.get(2)?,
                        picture_url: r.get(3)?,
                        news_item_url: r.get(4)?,
                        fetched_at: r.get(5)?,
                    })
                })
                .map_err(nova_err)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(nova_err)
        })
    }
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

fn nova_err(e: rusqlite::Error) -> nova_core::NovaError {
    nova_core::NovaError::Storage(e.to_string())
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    #[test]
    fn trending_replace_and_read() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let s = Store::open(&dir.path().join("tr.db")).unwrap_or_else(|e| panic!("{e}"));
        std::mem::forget(dir);
        let topics = vec![
            TrendingTopic {
                title: "AI Chips".into(),
                country: "IN".into(),
                approx_traffic: "500K+".into(),
                picture_url: String::new(),
                news_item_url: String::new(),
                fetched_at: 0,
            },
            TrendingTopic {
                title: "Quantum Test".into(),
                country: "IN".into(),
                approx_traffic: "200K+".into(),
                picture_url: String::new(),
                news_item_url: String::new(),
                fetched_at: 0,
            },
        ];
        s.trending_replace("IN", &topics).unwrap_or_else(|e| panic!("{e}"));
        let back = s.trending_for_country("IN", 10).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(back.len(), 2);
        assert_eq!(back[0].title, "AI Chips");

        // Replace wipes old rows.
        s.trending_replace("IN", &topics[..1]).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(s.trending_for_country("IN", 10).unwrap_or_else(|e| panic!("{e}")).len(), 1);
    }
}
