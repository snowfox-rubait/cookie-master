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
    list_profiles_with_conn(&open_db()?)
}

/// `list_profiles` on a given connection (tests use an in-memory database).
fn list_profiles_with_conn(conn: &Connection) -> Result<Vec<CookieProfile>> {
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
    get_profile_with_conn(&open_db()?, id)
}

/// `get_profile` on a given connection.
fn get_profile_with_conn(conn: &Connection, id: i64) -> Result<CookieProfile> {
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
    save_profile_with_conn(&open_db()?, site, profile, encrypted_cookies_b64)
}

/// `save_profile` on a given connection.
fn save_profile_with_conn(
    conn: &Connection,
    site: &str,
    profile: &str,
    encrypted_cookies_b64: &str,
) -> Result<SaveAction> {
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
    delete_profile_with_conn(&open_db()?, id)
}

/// `delete_profile` on a given connection.
fn delete_profile_with_conn(conn: &Connection, id: i64) -> Result<bool> {
    let rows_affected = conn.execute("DELETE FROM cookies WHERE id = ?1", params![id])?;
    Ok(rows_affected > 0)
}

pub fn rename_profile(id: i64, new_profile: &str) -> Result<bool> {
    rename_profile_with_conn(&open_db()?, id, new_profile)
}

/// `rename_profile` on a given connection.
fn rename_profile_with_conn(conn: &Connection, id: i64, new_profile: &str) -> Result<bool> {
    let rows_affected = conn.execute(
        "UPDATE cookies SET profile = ?1 WHERE id = ?2",
        params![new_profile, id],
    )?;
    Ok(rows_affected > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Fake ciphertext only: these bytes are never decrypted.
    const FAKE_A: &[u8] = b"fake-ciphertext-a";
    const FAKE_B: &[u8] = b"fake-ciphertext-b";

    fn memory_db() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        ensure_schema(&conn).unwrap();
        conn
    }

    fn b64(bytes: &[u8]) -> String {
        general_purpose::STANDARD.encode(bytes)
    }

    fn rows(conn: &Connection) -> Vec<(String, String, Vec<u8>)> {
        list_profiles_with_conn(conn)
            .unwrap()
            .into_iter()
            .map(|p| (p.site, p.profile, p.encrypted_cookies))
            .collect()
    }

    #[test]
    fn ensure_schema_is_idempotent() {
        let conn = memory_db();
        ensure_schema(&conn).unwrap();
        assert!(rows(&conn).is_empty());
    }

    #[test]
    fn save_inserts_a_new_profile() {
        let conn = memory_db();
        let action = save_profile_with_conn(&conn, "example.com", "Default", &b64(FAKE_A)).unwrap();
        assert_eq!(action, SaveAction::Inserted);
        assert_eq!(
            rows(&conn),
            vec![("example.com".into(), "Default".into(), FAKE_A.to_vec())]
        );
    }

    #[test]
    fn save_same_site_and_profile_updates_in_place() {
        let conn = memory_db();
        save_profile_with_conn(&conn, "example.com", "Default", &b64(FAKE_A)).unwrap();
        let id = list_profiles_with_conn(&conn).unwrap()[0].id;

        let action = save_profile_with_conn(&conn, "example.com", "Default", &b64(FAKE_B)).unwrap();
        assert_eq!(action, SaveAction::Updated);

        let all = list_profiles_with_conn(&conn).unwrap();
        assert_eq!(all.len(), 1, "no duplicate row");
        assert_eq!(all[0].id, id, "same row, same id");
        assert_eq!(all[0].encrypted_cookies, FAKE_B);
    }

    #[test]
    fn same_profile_name_on_another_site_is_a_new_row() {
        let conn = memory_db();
        save_profile_with_conn(&conn, "example.com", "Default", &b64(FAKE_A)).unwrap();
        let action = save_profile_with_conn(&conn, "example.org", "Default", &b64(FAKE_B)).unwrap();
        assert_eq!(action, SaveAction::Inserted);
        assert_eq!(list_profiles_with_conn(&conn).unwrap().len(), 2);
    }

    #[test]
    fn save_rejects_a_payload_that_is_not_base64() {
        let conn = memory_db();
        assert!(save_profile_with_conn(&conn, "example.com", "Default", "not base64 !!").is_err());
        assert!(rows(&conn).is_empty(), "nothing is stored");
    }

    #[test]
    fn list_is_sorted_by_site_then_profile() {
        let conn = memory_db();
        for (site, profile) in [
            ("example.org", "Work"),
            ("example.com", "Work"),
            ("example.org", "Default"),
            ("example.com", "Default"),
        ] {
            save_profile_with_conn(&conn, site, profile, &b64(FAKE_A)).unwrap();
        }
        let order: Vec<(String, String)> =
            rows(&conn).into_iter().map(|(s, p, _)| (s, p)).collect();
        assert_eq!(
            order,
            vec![
                ("example.com".into(), "Default".into()),
                ("example.com".into(), "Work".into()),
                ("example.org".into(), "Default".into()),
                ("example.org".into(), "Work".into()),
            ]
        );
    }

    #[test]
    fn get_returns_the_row_by_id_and_errors_for_an_unknown_id() {
        let conn = memory_db();
        save_profile_with_conn(&conn, "example.com", "Default", &b64(FAKE_A)).unwrap();
        let id = list_profiles_with_conn(&conn).unwrap()[0].id;

        let got = get_profile_with_conn(&conn, id).unwrap();
        assert_eq!(
            (got.site.as_str(), got.profile.as_str()),
            ("example.com", "Default")
        );
        assert_eq!(got.encrypted_cookies, FAKE_A);
        assert!(!got.created_at.is_empty());

        assert!(get_profile_with_conn(&conn, id + 100).is_err());
    }

    #[test]
    fn delete_removes_the_row_and_reports_whether_it_existed() {
        let conn = memory_db();
        save_profile_with_conn(&conn, "example.com", "Default", &b64(FAKE_A)).unwrap();
        save_profile_with_conn(&conn, "example.com", "Work", &b64(FAKE_B)).unwrap();
        let id = list_profiles_with_conn(&conn).unwrap()[0].id;

        assert!(delete_profile_with_conn(&conn, id).unwrap());
        assert!(
            !delete_profile_with_conn(&conn, id).unwrap(),
            "already gone"
        );
        assert_eq!(
            rows(&conn),
            vec![("example.com".into(), "Work".into(), FAKE_B.to_vec())]
        );
    }

    #[test]
    fn rename_changes_only_the_profile_name() {
        let conn = memory_db();
        save_profile_with_conn(&conn, "example.com", "Default", &b64(FAKE_A)).unwrap();
        let id = list_profiles_with_conn(&conn).unwrap()[0].id;

        assert!(rename_profile_with_conn(&conn, id, "Personal").unwrap());
        let got = get_profile_with_conn(&conn, id).unwrap();
        assert_eq!(
            (got.site.as_str(), got.profile.as_str()),
            ("example.com", "Personal")
        );
        assert_eq!(got.encrypted_cookies, FAKE_A);

        assert!(
            !rename_profile_with_conn(&conn, id + 100, "Other").unwrap(),
            "unknown id"
        );
    }

    #[test]
    fn rename_onto_an_existing_site_profile_pair_fails_and_changes_nothing() {
        let conn = memory_db();
        save_profile_with_conn(&conn, "example.com", "Default", &b64(FAKE_A)).unwrap();
        save_profile_with_conn(&conn, "example.com", "Work", &b64(FAKE_B)).unwrap();
        let work = list_profiles_with_conn(&conn).unwrap()[1].id;

        assert!(rename_profile_with_conn(&conn, work, "Default").is_err());
        let names: Vec<String> = rows(&conn).into_iter().map(|(_, p, _)| p).collect();
        assert_eq!(names, vec!["Default".to_string(), "Work".to_string()]);
    }
}
