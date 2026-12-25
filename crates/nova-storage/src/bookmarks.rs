//! Bookmarks: folders, tags, search. Used by the bookmark manager page and
//! read-later (Discover saves into a dedicated folder).

use crate::Store;
use nova_core::NovaResult;
use rusqlite::Connection;
use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BookmarkFolder {
    pub id: i64,
    pub name: String,
    pub parent_id: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Bookmark {
    pub id: i64,
    pub url: String,
    pub title: String,
    pub folder_id: Option<i64>,
    pub tags: Vec<String>,
    pub created: i64,
}

pub const READ_LATER_FOLDER: &str = "Read Later";

impl Store {
    pub fn bookmark_folders(&self) -> NovaResult<Vec<BookmarkFolder>> {
        self.read(|c| {
            let mut stmt = c
                .prepare("SELECT id, name, parent_id FROM bookmark_folders ORDER BY name")
                .map_err(nova_err)?;
            let rows = stmt
                .query_map([], |r| {
                    Ok(BookmarkFolder { id: r.get(0)?, name: r.get(1)?, parent_id: r.get(2)? })
                })
                .map_err(nova_err)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(nova_err)
        })
    }

    /// Create (or return the existing) folder by name under `parent`.
    pub fn bookmark_folder_ensure(&self, name: &str, parent: Option<i64>) -> NovaResult<i64> {
        self.write(|c| {
            if let Some(id) = c
                .query_row(
                    "SELECT id FROM bookmark_folders WHERE name = ?1 AND parent_id IS ?2",
                    rusqlite::params![name, parent],
                    |r| r.get::<_, i64>(0),
                )
                .optional()
                .map_err(nova_err)?
            {
                return Ok(id);
            }
            c.execute(
                "INSERT INTO bookmark_folders (name, parent_id, created) VALUES (?1, ?2, ?3)",
                rusqlite::params![name, parent, now()],
            )
            .map_err(nova_err)?;
            Ok(c.last_insert_rowid())
        })
    }

    pub fn bookmark_add(
        &self,
        url: &str,
        title: &str,
        folder: Option<i64>,
        tags: &[String],
    ) -> NovaResult<i64> {
        self.write(|c| {
            c.execute(
                "INSERT INTO bookmarks (url, title, folder_id, tags, created) VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(url) DO UPDATE SET title = excluded.title, folder_id = excluded.folder_id, tags = excluded.tags",
                rusqlite::params![url, title, folder, serde_json::to_string(tags).unwrap_or_else(|_| "[]".into()), now()],
            )
            .map_err(nova_err)?;
            Ok(c.last_insert_rowid())
        })
    }

    pub fn bookmark_remove(&self, id: i64) -> NovaResult<()> {
        self.write(|c| {
            c.execute("DELETE FROM bookmarks WHERE id = ?1", rusqlite::params![id])
                .map(|_| ())
                .map_err(nova_err)
        })
    }

    pub fn bookmarks_all(&self) -> NovaResult<Vec<Bookmark>> {
        self.read(|c| list_bookmarks(c, None, 10_000))
    }

    pub fn bookmarks_by_folder(&self, folder_id: i64) -> NovaResult<Vec<Bookmark>> {
        self.read(|c| list_bookmarks(c, Some(folder_id), 10_000))
    }

    /// Search bookmarks by title/URL/tag substring.
    pub fn bookmarks_search(&self, q: &str) -> NovaResult<Vec<Bookmark>> {
        let pat = format!("%{q}%");
        self.read(|c| {
            let mut stmt = c
                .prepare(
                    "SELECT id, url, title, folder_id, tags, created FROM bookmarks
                     WHERE title LIKE ?1 OR url LIKE ?1 OR tags LIKE ?1 ORDER BY created DESC",
                )
                .map_err(nova_err)?;
            let rows = stmt.query_map(rusqlite::params![pat], row_to_bookmark).map_err(nova_err)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(nova_err)
        })
    }

    pub fn bookmark_by_url(&self, url: &str) -> NovaResult<Option<Bookmark>> {
        self.read(|c| {
            c.query_row(
                "SELECT id, url, title, folder_id, tags, created FROM bookmarks WHERE url = ?1",
                rusqlite::params![url],
                row_to_bookmark,
            )
            .optional()
            .map_err(nova_err)
        })
    }

    /// Save a feed item into the Read Later folder (Discover integration).
    pub fn read_later_save(&self, url: &str, title: &str) -> NovaResult<i64> {
        let folder = self.bookmark_folder_ensure(READ_LATER_FOLDER, None)?;
        self.bookmark_add(url, title, Some(folder), &["read-later".to_string()])
    }

    pub fn read_later_list(&self) -> NovaResult<Vec<Bookmark>> {
        let folder = self.bookmark_folders()?.into_iter().find(|f| f.name == READ_LATER_FOLDER);
        match folder {
            Some(f) => self.bookmarks_by_folder(f.id),
            None => Ok(Vec::new()),
        }
    }
}

fn list_bookmarks(c: &Connection, folder: Option<i64>, limit: u32) -> NovaResult<Vec<Bookmark>> {
    let mut stmt = c
        .prepare(
            "SELECT id, url, title, folder_id, tags, created FROM bookmarks
             WHERE (?1 IS NULL OR folder_id = ?1) ORDER BY created DESC LIMIT ?2",
        )
        .map_err(nova_err)?;
    let rows =
        stmt.query_map(rusqlite::params![folder, limit], row_to_bookmark).map_err(nova_err)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(nova_err)
}

fn row_to_bookmark(r: &rusqlite::Row<'_>) -> rusqlite::Result<Bookmark> {
    let tags_json: String = r.get(4)?;
    Ok(Bookmark {
        id: r.get(0)?,
        url: r.get(1)?,
        title: r.get(2)?,
        folder_id: r.get(3)?,
        tags: serde_json::from_str(&tags_json).unwrap_or_default(),
        created: r.get(5)?,
    })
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

    fn store() -> Store {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let store = Store::open(&dir.path().join("b.db")).unwrap_or_else(|e| panic!("{e}"));
        std::mem::forget(dir);
        store
    }

    #[test]
    fn folders_tags_search_readlater() {
        let s = store();
        let tech = s.bookmark_folder_ensure("Tech", None).unwrap_or_else(|e| panic!("{e}"));
        s.bookmark_add("https://rust-lang.org", "Rust", Some(tech), &["lang".into()])
            .unwrap_or_else(|e| panic!("{e}"));
        s.bookmark_add("https://news.ycombinator.com", "HN", Some(tech), &["news".into()])
            .unwrap_or_else(|e| panic!("{e}"));

        assert_eq!(s.bookmarks_all().unwrap_or_else(|e| panic!("{e}")).len(), 2);
        assert_eq!(s.bookmarks_search("rust").unwrap_or_else(|e| panic!("{e}")).len(), 1);
        assert_eq!(s.bookmarks_search("lang").unwrap_or_else(|e| panic!("{e}")).len(), 1);

        s.read_later_save("https://example.com/article", "Article")
            .unwrap_or_else(|e| panic!("{e}"));
        let rl = s.read_later_list().unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(rl.len(), 1);
        assert_eq!(rl[0].title, "Article");
    }
}
