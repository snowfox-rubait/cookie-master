use crate::config::get_db_path;
use anyhow::Result;
use base64::{engine::general_purpose, Engine as _};
use rusqlite::{params, Connection};

#[derive(Debug)]
pub struct CookieProfile {
    pub id: i64,
    pub site: String,
    pub profile: String,
    pub encrypted_cookies: Vec<u8>,
    pub created_at: String,
}

/// Returned by save_profile to tell the caller whether a row was inserted or updated.
#[derive(Debug, PartialEq)]
pub enum SaveAction {
    Inserted,
    Updated,
}

/// Ensure the schema exists. Safe to call on every DB open — IF NOT EXISTS is idempotent.
/// This means the table is always present regardless of whether `init` was run first.
fn ensure_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS cookies (
            id                INTEGER PRIMARY KEY AUTOINCREMENT,
            site              TEXT NOT NULL,
            profile           TEXT NOT NULL,
            encrypted_cookies BLOB NOT NULL,
            created_at        TEXT NOT NULL DEFAULT (datetime('now')),
            UNIQUE(site, profile)
        );",
    )?;
    Ok(())
}

/// Open a connection and guarantee the schema is present.
fn open_db() -> Result<Connection> {
    let db_path = get_db_path()?;
    // Ensure the config directory exists (mirrors what config::save_config does).
    if let Some(parent) = db_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let conn = Connection::open(&db_path)?;
    ensure_schema(&conn)?;
    Ok(conn)
}

pub fn init_db() -> Result<()> {
    // Now just a thin wrapper — open_db already does everything.
    open_db()?;
    Ok(())
}

pub fn list_profiles() -> Result<Vec<CookieProfile>> {
    let conn = open_db()?;

    let mut stmt = conn.prepare(
        "SELECT id, site, profile, encrypted_cookies, created_at
         FROM cookies ORDER BY site, profile",
    )?;

    let profiles = stmt
        .query_map([], |row| {
            Ok(CookieProfile {
                id: row.get(0)?,
                site: row.get(1)?,
                profile: row.get(2)?,
                encrypted_cookies: row.get(3)?,
                created_at: row.get(4)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    Ok(profiles)
}

pub fn get_profile(id: i64) -> Result<CookieProfile> {
    let conn = open_db()?;

    let profile = conn.query_row(
        "SELECT id, site, profile, encrypted_cookies, created_at FROM cookies WHERE id = ?1",
        params![id],
        |row| {
            Ok(CookieProfile {
                id: row.get(0)?,
                site: row.get(1)?,
                profile: row.get(2)?,
                encrypted_cookies: row.get(3)?,
                created_at: row.get(4)?,
            })
        },
    )?;

    Ok(profile)
}

/// Insert a new profile or update the encrypted_cookies blob if (site, profile) already exists.
/// Returns SaveAction::Inserted or SaveAction::Updated so the caller can log appropriately.
pub fn save_profile(site: &str, profile: &str, encrypted_cookies_b64: &str) -> Result<SaveAction> {
    let conn = open_db()?;

    let encrypted_bytes = general_purpose::STANDARD.decode(encrypted_cookies_b64)?;

    // Check whether the (site, profile) pair already exists
    let exists: bool = conn.query_row(
        "SELECT COUNT(*) FROM cookies WHERE site = ?1 AND profile = ?2",
        params![site, profile],
        |row| row.get::<_, i64>(0),
    )? > 0;

    if exists {
        conn.execute(
            "UPDATE cookies
             SET encrypted_cookies = ?1, created_at = datetime('now')
             WHERE site = ?2 AND profile = ?3",
            params![encrypted_bytes, site, profile],
        )?;
        Ok(SaveAction::Updated)
    } else {
        conn.execute(
            "INSERT INTO cookies (site, profile, encrypted_cookies) VALUES (?1, ?2, ?3)",
            params![site, profile, encrypted_bytes],
        )?;
        Ok(SaveAction::Inserted)
    }
}

pub fn delete_profile(id: i64) -> Result<bool> {
    let conn = open_db()?;

    let rows_affected = conn.execute("DELETE FROM cookies WHERE id = ?1", params![id])?;
    Ok(rows_affected > 0)
}

pub fn rename_profile(id: i64, new_profile: &str) -> Result<bool> {
    let conn = open_db()?;

    let rows_affected = conn.execute(
        "UPDATE cookies SET profile = ?1 WHERE id = ?2",
        params![new_profile, id],
    )?;
    Ok(rows_affected > 0)
}
