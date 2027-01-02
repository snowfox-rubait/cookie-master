use crate::config::{
    ensure_private_dir, ensure_private_file, get_db_path, tighten_private_file,
};
use anyhow::Result;
use base64::{engine::general_purpose, Engine as _};
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};

#[derive(Debug)]
pub struct CookieProfile {
    pub id: i64,
    pub site: String,
    pub profile: String,
    pub encrypted_cookies: Vec<u8>,
    pub created_at: String,
    /// Per-install identity sent by the extension; `None` for legacy rows
    /// saved by an extension that predates it (#13).
    pub unique_id: Option<String>,
    /// Key the blob was encrypted to (`config::key_id_for`). `None` for
    /// rows saved before key ids existed; those belong to whatever key
    /// was current then, and rotation re-encrypts them like the rest.
    pub key_id: Option<String>,
}

impl CookieProfile {
    /// Short form of `unique_id` (first 8 hex chars) used to tell rows that
    /// share a site and profile name apart in `list` and the TUI.
    pub fn short_id(&self) -> Option<&str> {
        self.unique_id.as_deref().map(|u| &u[..8.min(u.len())])
    }

    /// Profile name as shown in `list` and the TUI: with the install's short
    /// id appended when the row has one, e.g. `Default [1a2b3c4d]`.
    pub fn display_profile(&self) -> String {
        match self.short_id() {
            Some(short) => format!("{} [{}]", self.profile, short),
            None => self.profile.clone(),
        }
    }
}

/// True when `id` is a canonical lowercase UUID (`8-4-4-4-12` hex digits),
/// the form `crypto.randomUUID()` produces. The jar never trusts an
/// arbitrary string as an install identity.
pub fn is_valid_unique_id(id: &str) -> bool {
    id.len() == 36
        && id.char_indices().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == '-',
            _ => c.is_ascii_digit() || ('a'..='f').contains(&c),
        })
}

/// Returned by save_profile to tell the caller whether a row was inserted or updated.
#[derive(Debug, PartialEq)]
pub enum SaveAction {
    Inserted,
    Updated,
}

const CREATE_TABLE: &str = "CREATE TABLE IF NOT EXISTS cookies (
            id                INTEGER PRIMARY KEY AUTOINCREMENT,
            site              TEXT NOT NULL,
            profile           TEXT NOT NULL,
            encrypted_cookies BLOB NOT NULL,
            created_at        TEXT NOT NULL DEFAULT (datetime('now')),
            unique_id         TEXT,
            key_id            TEXT
        );";

/// Rows are unique per (site, install) when the extension sent an install
/// id, and per (site, profile) for legacy rows without one, so an old
/// extension keeps today's one-row-per-name behaviour.
const CREATE_INDEXES: &str = "
        CREATE UNIQUE INDEX IF NOT EXISTS cookies_site_unique_id
            ON cookies(site, unique_id) WHERE unique_id IS NOT NULL;
        CREATE UNIQUE INDEX IF NOT EXISTS cookies_site_profile_legacy
            ON cookies(site, profile) WHERE unique_id IS NULL;";

/// Ensure the schema exists and is current. Safe to call on every DB open:
/// creating is IF NOT EXISTS, and the migration only runs on a table that
/// still has the pre-#13 shape (no `unique_id` column).
fn ensure_schema(conn: &Connection) -> Result<()> {
    let table_exists: bool = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'cookies'",
            [],
            |_| Ok(()),
        )
        .optional()?
        .is_some();
    if table_exists && !has_column(conn, "cookies", "unique_id")? {
        migrate_add_unique_id(conn)?;
    }
    if table_exists && !has_column(conn, "cookies", "key_id")? {
        // Plain ADD COLUMN is enough here (unlike unique_id, no inline
        // UNIQUE constraint to rebuild around). Legacy rows keep NULL.
        conn.execute_batch("ALTER TABLE cookies ADD COLUMN key_id TEXT;")?;
    }
    conn.execute_batch(CREATE_TABLE)?;
    conn.execute_batch(CREATE_INDEXES)?;
    Ok(())
}

fn has_column(conn: &Connection, table: &str, column: &str) -> Result<bool> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let names = stmt
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(names.iter().any(|n| n == column))
}

/// Rebuild a pre-#13 table (which had `UNIQUE(site, profile)` inline, so it
/// cannot be altered in place) into the current shape in one transaction.
/// Row ids are copied explicitly: `cookie-jar use <id>` and saved numeric
/// ids elsewhere must keep pointing at the same cookies. The AUTOINCREMENT
/// counter is carried over too, so a deleted id is never handed out again.
fn migrate_add_unique_id(conn: &Connection) -> Result<()> {
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
    let seq: Option<i64> = tx
        .query_row(
            "SELECT seq FROM sqlite_sequence WHERE name = 'cookies'",
            [],
            |row| row.get(0),
        )
        .optional()?;
    tx.execute_batch("ALTER TABLE cookies RENAME TO cookies_pre_unique_id;")?;
    tx.execute_batch(CREATE_TABLE)?;
    tx.execute_batch(
        "INSERT INTO cookies (id, site, profile, encrypted_cookies, created_at, unique_id, key_id)
         SELECT id, site, profile, encrypted_cookies, created_at, NULL, NULL
         FROM cookies_pre_unique_id;
         DROP TABLE cookies_pre_unique_id;",
    )?;
    if let Some(seq) = seq {
        tx.execute(
            "UPDATE sqlite_sequence SET seq = max(seq, ?1) WHERE name = 'cookies'",
            params![seq],
        )?;
    }
    tx.execute_batch(CREATE_INDEXES)?;
    tx.commit()?;
    Ok(())
}

/// Open a connection and guarantee the schema is present.
fn open_db() -> Result<Connection> {
    open_db_at(&get_db_path()?)
}

/// `open_db` on a given path. The config directory is 0700 and jar.db is
/// created 0600 before SQLite opens it (SQLite would otherwise create it
/// with default, world-readable permissions); an existing jar.db from a
/// pre-fix install is tightened first. The 0700 directory also covers
/// SQLite's -journal/-wal/-shm sidecars.
fn open_db_at(db_path: &std::path::Path) -> Result<Connection> {
    if let Some(parent) = db_path.parent() {
        ensure_private_dir(parent)?;
    }
    ensure_private_file(db_path)?;
    for suffix in ["-journal", "-wal", "-shm"] {
        let mut sidecar = db_path.as_os_str().to_owned();
        sidecar.push(suffix);
        tighten_private_file(std::path::Path::new(&sidecar))?;
    }
    let conn = Connection::open(db_path)?;
    // The listener and the CLI can open the jar at the same time; wait for a
    // writer instead of failing at once with SQLITE_BUSY.
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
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
        "SELECT id, site, profile, encrypted_cookies, created_at, unique_id, key_id
         FROM cookies ORDER BY site, profile, id",
    )?;

    let profiles = stmt
        .query_map([], |row| {
            Ok(CookieProfile {
                id: row.get(0)?,
                site: row.get(1)?,
                profile: row.get(2)?,
                encrypted_cookies: row.get(3)?,
                created_at: row.get(4)?,
                unique_id: row.get(5)?,
                key_id: row.get(6)?,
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
        "SELECT id, site, profile, encrypted_cookies, created_at, unique_id, key_id
         FROM cookies WHERE id = ?1",
        params![id],
        |row| {
            Ok(CookieProfile {
                id: row.get(0)?,
                site: row.get(1)?,
                profile: row.get(2)?,
                encrypted_cookies: row.get(3)?,
                created_at: row.get(4)?,
                unique_id: row.get(5)?,
                key_id: row.get(6)?,
            })
        },
    )?;

    Ok(profile)
}

/// Store a save from the extension and say whether a row was inserted or
/// updated (the caller logs it).
///
/// With a `unique_id` (an extension install's identity, #13) the row is
/// keyed by `(site, unique_id)`: the install updates its own row, otherwise
/// claims the one legacy row with the same site and profile name if it is
/// still unclaimed, otherwise inserts a row of its own. Two installs that
/// share a profile name therefore never overwrite each other. Without one
/// (an older extension) the legacy `(site, profile)` behaviour is kept.
pub fn save_profile(
    site: &str,
    profile: &str,
    unique_id: Option<&str>,
    key_id: Option<&str>,
    encrypted_cookies_b64: &str,
) -> Result<SaveAction> {
    save_profile_with_conn(
        &open_db()?,
        site,
        profile,
        unique_id,
        key_id,
        encrypted_cookies_b64,
    )
}

/// `save_profile` on a given connection.
fn save_profile_with_conn(
    conn: &Connection,
    site: &str,
    profile: &str,
    unique_id: Option<&str>,
    key_id: Option<&str>,
    encrypted_cookies_b64: &str,
) -> Result<SaveAction> {
    if let Some(uid) = unique_id {
        anyhow::ensure!(is_valid_unique_id(uid), "invalid unique_id");
    }
    let encrypted_bytes = general_purpose::STANDARD.decode(encrypted_cookies_b64)?;

    // IMMEDIATE takes the write lock before the first read, so two installs
    // racing for one legacy row are serialised: one claims it, the other
    // then finds it claimed and inserts.
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
    let action = match unique_id {
        Some(uid) => {
            let own = tx.execute(
                "UPDATE cookies
                 SET encrypted_cookies = ?1, key_id = ?2, created_at = datetime('now')
                 WHERE site = ?3 AND unique_id = ?4",
                params![encrypted_bytes, key_id, site, uid],
            )?;
            let claimed = own == 0
                && tx.execute(
                    "UPDATE cookies
                     SET encrypted_cookies = ?1, unique_id = ?2, key_id = ?3, created_at = datetime('now')
                     WHERE site = ?4 AND profile = ?5 AND unique_id IS NULL",
                    params![encrypted_bytes, uid, key_id, site, profile],
                )? == 1;
            if own == 1 || claimed {
                SaveAction::Updated
            } else {
                tx.execute(
                    "INSERT INTO cookies (site, profile, encrypted_cookies, unique_id, key_id)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![site, profile, encrypted_bytes, uid, key_id],
                )?;
                SaveAction::Inserted
            }
        }
        None => {
            let updated = tx.execute(
                "UPDATE cookies
                 SET encrypted_cookies = ?1, key_id = ?2, created_at = datetime('now')
                 WHERE site = ?3 AND profile = ?4 AND unique_id IS NULL",
                params![encrypted_bytes, key_id, site, profile],
            )?;
            if updated == 1 {
                SaveAction::Updated
            } else {
                tx.execute(
                    "INSERT INTO cookies (site, profile, encrypted_cookies, key_id) VALUES (?1, ?2, ?3, ?4)",
                    params![site, profile, encrypted_bytes, key_id],
                )?;
                SaveAction::Inserted
            }
        }
    };
    tx.commit()?;
    Ok(action)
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

/// Replace every row's ciphertext + key_id in ONE transaction (rotation).
/// Either all rows move to the new key or none do; there is no state where
/// half the jar needs the old key and half the new.
pub fn replace_all_encrypted(rows: &[(i64, Vec<u8>)], key_id: &str) -> Result<()> {
    replace_all_encrypted_with_conn(&open_db()?, rows, key_id)
}

fn replace_all_encrypted_with_conn(
    conn: &Connection,
    rows: &[(i64, Vec<u8>)],
    key_id: &str,
) -> Result<()> {
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
    for (id, blob) in rows {
        let n = tx.execute(
            "UPDATE cookies SET encrypted_cookies = ?1, key_id = ?2 WHERE id = ?3",
            params![blob, key_id, id],
        )?;
        anyhow::ensure!(n == 1, "profile {id} vanished during rotation");
    }
    tx.commit()?;
    Ok(())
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
        let action =
            save_profile_with_conn(&conn, "example.com", "Default", None, None, &b64(FAKE_A)).unwrap();
        assert_eq!(action, SaveAction::Inserted);
        assert_eq!(
            rows(&conn),
            vec![("example.com".into(), "Default".into(), FAKE_A.to_vec())]
        );
    }

    #[test]
    fn save_same_site_and_profile_updates_in_place() {
        let conn = memory_db();
        save_profile_with_conn(&conn, "example.com", "Default", None, None, &b64(FAKE_A)).unwrap();
        let id = list_profiles_with_conn(&conn).unwrap()[0].id;

        let action =
            save_profile_with_conn(&conn, "example.com", "Default", None, None, &b64(FAKE_B)).unwrap();
        assert_eq!(action, SaveAction::Updated);

        let all = list_profiles_with_conn(&conn).unwrap();
        assert_eq!(all.len(), 1, "no duplicate row");
        assert_eq!(all[0].id, id, "same row, same id");
        assert_eq!(all[0].encrypted_cookies, FAKE_B);
    }

    #[test]
    fn same_profile_name_on_another_site_is_a_new_row() {
        let conn = memory_db();
        save_profile_with_conn(&conn, "example.com", "Default", None, None, &b64(FAKE_A)).unwrap();
        let action =
            save_profile_with_conn(&conn, "example.org", "Default", None, None, &b64(FAKE_B)).unwrap();
        assert_eq!(action, SaveAction::Inserted);
        assert_eq!(list_profiles_with_conn(&conn).unwrap().len(), 2);
    }

    #[test]
    fn save_rejects_a_payload_that_is_not_base64() {
        let conn = memory_db();
        assert!(
            save_profile_with_conn(&conn, "example.com", "Default", None, None, "not base64 !!").is_err()
        );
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
            save_profile_with_conn(&conn, site, profile, None, None, &b64(FAKE_A)).unwrap();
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
        save_profile_with_conn(&conn, "example.com", "Default", None, None, &b64(FAKE_A)).unwrap();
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
        save_profile_with_conn(&conn, "example.com", "Default", None, None, &b64(FAKE_A)).unwrap();
        save_profile_with_conn(&conn, "example.com", "Work", None, None, &b64(FAKE_B)).unwrap();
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
        save_profile_with_conn(&conn, "example.com", "Default", None, None, &b64(FAKE_A)).unwrap();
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
        save_profile_with_conn(&conn, "example.com", "Default", None, None, &b64(FAKE_A)).unwrap();
        save_profile_with_conn(&conn, "example.com", "Work", None, None, &b64(FAKE_B)).unwrap();
        let work = list_profiles_with_conn(&conn).unwrap()[1].id;

        assert!(rename_profile_with_conn(&conn, work, "Default").is_err());
        let names: Vec<String> = rows(&conn).into_iter().map(|(_, p, _)| p).collect();
        assert_eq!(names, vec!["Default".to_string(), "Work".to_string()]);
    }

    // ── per-install identity (#13) ──────────────────────────────────────────

    // Dummy install ids in the shape crypto.randomUUID() produces.
    const ID_A: &str = "aaaaaaaa-1111-4111-8111-111111111111";
    const ID_B: &str = "bbbbbbbb-2222-4222-8222-222222222222";

    fn save(conn: &Connection, uid: Option<&str>, fake: &[u8]) -> SaveAction {
        save_profile_with_conn(conn, "example.com", "Default", uid, None, &b64(fake)).unwrap()
    }

    #[test]
    fn two_installs_with_the_same_profile_name_get_two_rows() {
        let conn = memory_db();
        assert_eq!(save(&conn, Some(ID_A), FAKE_A), SaveAction::Inserted);
        assert_eq!(save(&conn, Some(ID_B), FAKE_B), SaveAction::Inserted);

        let all = list_profiles_with_conn(&conn).unwrap();
        assert_eq!(all.len(), 2, "neither install overwrote the other");
        let blobs: Vec<(Option<String>, Vec<u8>)> = all
            .into_iter()
            .map(|p| (p.unique_id, p.encrypted_cookies))
            .collect();
        assert!(blobs.contains(&(Some(ID_A.into()), FAKE_A.to_vec())));
        assert!(blobs.contains(&(Some(ID_B.into()), FAKE_B.to_vec())));
    }

    #[test]
    fn an_install_saving_again_updates_its_own_row() {
        let conn = memory_db();
        save(&conn, Some(ID_A), FAKE_A);
        save(&conn, Some(ID_B), FAKE_A);
        let id_a = list_profiles_with_conn(&conn)
            .unwrap()
            .into_iter()
            .find(|p| p.unique_id.as_deref() == Some(ID_A))
            .unwrap()
            .id;

        assert_eq!(save(&conn, Some(ID_A), FAKE_B), SaveAction::Updated);
        let got = get_profile_with_conn(&conn, id_a).unwrap();
        assert_eq!(got.encrypted_cookies, FAKE_B, "same row id, new blob");
        assert_eq!(list_profiles_with_conn(&conn).unwrap().len(), 2);
    }

    #[test]
    fn renaming_keeps_the_install_identity() {
        let conn = memory_db();
        save(&conn, Some(ID_A), FAKE_A);
        let id = list_profiles_with_conn(&conn).unwrap()[0].id;
        assert!(rename_profile_with_conn(&conn, id, "Personal").unwrap());

        assert_eq!(save(&conn, Some(ID_A), FAKE_B), SaveAction::Updated);
        let all = list_profiles_with_conn(&conn).unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].id, id);
        assert_eq!(all[0].encrypted_cookies, FAKE_B);
    }

    #[test]
    fn first_install_claims_the_legacy_row_and_the_second_inserts() {
        let conn = memory_db();
        save(&conn, None, FAKE_A);
        let legacy_id = list_profiles_with_conn(&conn).unwrap()[0].id;

        assert_eq!(save(&conn, Some(ID_A), FAKE_B), SaveAction::Updated);
        let claimed = get_profile_with_conn(&conn, legacy_id).unwrap();
        assert_eq!(claimed.unique_id.as_deref(), Some(ID_A), "claimed in place");
        assert_eq!(claimed.encrypted_cookies, FAKE_B);

        assert_eq!(save(&conn, Some(ID_B), FAKE_A), SaveAction::Inserted);
        let all = list_profiles_with_conn(&conn).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(
            get_profile_with_conn(&conn, legacy_id)
                .unwrap()
                .encrypted_cookies,
            FAKE_B,
            "the second install did not overwrite the claimed row"
        );
    }

    #[test]
    fn two_installs_racing_for_one_legacy_row_make_one_claim_and_one_insert() {
        let path = std::env::temp_dir().join(format!(
            "cookie-jar-race-{}-{:?}.db",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_file(&path);
        let open = |p: &std::path::Path| {
            let conn = Connection::open(p).unwrap();
            conn.busy_timeout(std::time::Duration::from_secs(5))
                .unwrap();
            ensure_schema(&conn).unwrap();
            conn
        };
        let conn = open(&path);
        save(&conn, None, FAKE_A);
        let legacy_id = list_profiles_with_conn(&conn).unwrap()[0].id;

        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let handles: Vec<_> = [ID_A, ID_B]
            .into_iter()
            .map(|uid| {
                let (path, barrier) = (path.clone(), barrier.clone());
                std::thread::spawn(move || {
                    let conn = open(&path);
                    barrier.wait();
                    save(&conn, Some(uid), FAKE_B)
                })
            })
            .collect();
        let mut actions: Vec<SaveAction> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        actions.sort_by_key(|a| *a == SaveAction::Updated);
        assert_eq!(actions, vec![SaveAction::Inserted, SaveAction::Updated]);

        let all = list_profiles_with_conn(&conn).unwrap();
        assert_eq!(all.len(), 2);
        assert!(all.iter().all(|p| p.unique_id.is_some()));
        assert!(all.iter().any(|p| p.id == legacy_id), "legacy row id kept");
        drop(conn);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_save_without_an_install_id_keeps_the_legacy_behaviour() {
        let conn = memory_db();
        save(&conn, Some(ID_A), FAKE_A);
        assert_eq!(save(&conn, None, FAKE_A), SaveAction::Inserted);
        assert_eq!(save(&conn, None, FAKE_B), SaveAction::Updated);

        let all = list_profiles_with_conn(&conn).unwrap();
        assert_eq!(
            all.len(),
            2,
            "the old extension never touches an install's row"
        );
        let id_row = all.iter().find(|p| p.unique_id.is_some()).unwrap();
        assert_eq!(id_row.encrypted_cookies, FAKE_A);
    }

    #[test]
    fn a_malformed_install_id_is_rejected_and_nothing_is_stored() {
        let conn = memory_db();
        for bad in [
            "",
            "not-a-uuid",
            "AAAAAAAA-1111-4111-8111-111111111111",
            "aaaaaaaa1111-4111-8111-1111111111111",
            "aaaaaaaa-1111-4111-8111-11111111111g",
            "aaaaaaaa-1111-4111-8111-1111111111111",
        ] {
            assert!(!is_valid_unique_id(bad), "{bad:?}");
            assert!(
                save_profile_with_conn(&conn, "example.com", "Default", Some(bad), None, &b64(FAKE_A))
                    .is_err(),
                "{bad:?}"
            );
        }
        assert!(is_valid_unique_id(ID_A));
        assert!(rows(&conn).is_empty());
    }

    #[test]
    fn display_profile_adds_the_short_install_id() {
        let conn = memory_db();
        save(&conn, Some(ID_A), FAKE_A);
        save(&conn, None, FAKE_B);
        let mut shown: Vec<String> = list_profiles_with_conn(&conn)
            .unwrap()
            .iter()
            .map(CookieProfile::display_profile)
            .collect();
        shown.sort();
        assert_eq!(shown, vec!["Default", "Default [aaaaaaaa]"]);
    }

    /// A jar created before #13, with gaps in its ids (a deleted row) and
    /// fixed timestamps, so the test can see that nothing is renumbered.
    #[test]
    fn save_stores_key_id_and_update_replaces_it() {
        let conn = memory_db();
        save_profile_with_conn(&conn, "example.com", "Default", None, Some("key-one"), &b64(FAKE_A))
            .unwrap();
        assert_eq!(
            list_profiles_with_conn(&conn).unwrap()[0].key_id.as_deref(),
            Some("key-one")
        );
        save_profile_with_conn(&conn, "example.com", "Default", None, Some("key-two"), &b64(FAKE_B))
            .unwrap();
        let all = list_profiles_with_conn(&conn).unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].key_id.as_deref(), Some("key-two"));
    }

    #[test]
    fn legacy_db_without_key_id_migrates_with_null() {
        // Post-#13 shape: unique_id present, key_id absent.
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE cookies (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                site TEXT NOT NULL, profile TEXT NOT NULL,
                encrypted_cookies BLOB NOT NULL,
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                unique_id TEXT
            );
            INSERT INTO cookies (site, profile, encrypted_cookies)
            VALUES ('example.com', 'Default', X'0102');",
        )
        .unwrap();
        ensure_schema(&conn).unwrap();
        ensure_schema(&conn).unwrap(); // idempotent
        let all = list_profiles_with_conn(&conn).unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].key_id, None, "legacy row backfills as NULL");
        assert_eq!(all[0].encrypted_cookies, vec![1, 2]);
    }

    #[test]
    fn replace_all_encrypted_moves_every_row_atomically() {
        let conn = memory_db();
        save_profile_with_conn(&conn, "example.com", "Default", None, Some("old"), &b64(FAKE_A))
            .unwrap();
        save_profile_with_conn(&conn, "example.org", "Default", None, None, &b64(FAKE_A)).unwrap();
        let ids: Vec<i64> = list_profiles_with_conn(&conn)
            .unwrap()
            .iter()
            .map(|p| p.id)
            .collect();
        let rows: Vec<(i64, Vec<u8>)> = ids.iter().map(|id| (*id, FAKE_B.to_vec())).collect();
        replace_all_encrypted_with_conn(&conn, &rows, "new").unwrap();
        for p in list_profiles_with_conn(&conn).unwrap() {
            assert_eq!(p.encrypted_cookies, FAKE_B);
            assert_eq!(p.key_id.as_deref(), Some("new"));
        }
        // A vanished id aborts the whole transaction: nothing changes.
        let bad = vec![(ids[0], FAKE_A.to_vec()), (ids[0] + 100, FAKE_A.to_vec())];
        assert!(replace_all_encrypted_with_conn(&conn, &bad, "newer").is_err());
        for p in list_profiles_with_conn(&conn).unwrap() {
            assert_eq!(p.encrypted_cookies, FAKE_B, "rolled back");
            assert_eq!(p.key_id.as_deref(), Some("new"));
        }
    }

    fn pre_13_db() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE cookies (
                id                INTEGER PRIMARY KEY AUTOINCREMENT,
                site              TEXT NOT NULL,
                profile           TEXT NOT NULL,
                encrypted_cookies BLOB NOT NULL,
                created_at        TEXT NOT NULL DEFAULT (datetime('now')),
                UNIQUE(site, profile)
            );
            INSERT INTO cookies (id, site, profile, encrypted_cookies, created_at) VALUES
                (1, 'example.com', 'Default', x'66616b6531', '2026-01-01 10:00:00'),
                (3, 'example.org', 'Work',    x'66616b6533', '2026-02-02 11:00:00'),
                (7, 'example.net', 'Default', x'66616b6537', '2026-03-03 12:00:00');
            UPDATE sqlite_sequence SET seq = 9 WHERE name = 'cookies';",
        )
        .unwrap();
        conn
    }

    /// (id, site, profile, encrypted_cookies, created_at, unique_id)
    type Row = (i64, String, String, Vec<u8>, String, Option<String>);

    fn snapshot(conn: &Connection) -> Vec<Row> {
        list_profiles_with_conn(conn)
            .unwrap()
            .into_iter()
            .map(|p| {
                (
                    p.id,
                    p.site,
                    p.profile,
                    p.encrypted_cookies,
                    p.created_at,
                    p.unique_id,
                )
            })
            .collect()
    }

    #[test]
    fn migration_keeps_ids_blobs_and_timestamps() {
        let conn = pre_13_db();
        ensure_schema(&conn).unwrap();
        assert!(has_column(&conn, "cookies", "unique_id").unwrap());

        let mut got = snapshot(&conn);
        got.sort();
        assert_eq!(
            got,
            vec![
                (
                    1,
                    "example.com".into(),
                    "Default".into(),
                    b"fake1".to_vec(),
                    "2026-01-01 10:00:00".into(),
                    None
                ),
                (
                    3,
                    "example.org".into(),
                    "Work".into(),
                    b"fake3".to_vec(),
                    "2026-02-02 11:00:00".into(),
                    None
                ),
                (
                    7,
                    "example.net".into(),
                    "Default".into(),
                    b"fake7".to_vec(),
                    "2026-03-03 12:00:00".into(),
                    None
                ),
            ]
        );

        // The AUTOINCREMENT counter came along: a deleted id is never reused.
        save_profile_with_conn(&conn, "example.edu", "Default", None, None, &b64(FAKE_A)).unwrap();
        let new_id = list_profiles_with_conn(&conn)
            .unwrap()
            .into_iter()
            .find(|p| p.site == "example.edu")
            .unwrap()
            .id;
        assert_eq!(new_id, 10);
    }

    #[test]
    fn migration_runs_once_and_keeps_the_legacy_rule() {
        let conn = pre_13_db();
        ensure_schema(&conn).unwrap();
        let before = snapshot(&conn);
        ensure_schema(&conn).unwrap();
        assert_eq!(snapshot(&conn), before, "second open is a no-op");

        // Legacy rows are still one per (site, profile)...
        let dup = conn.execute(
            "INSERT INTO cookies (site, profile, encrypted_cookies) VALUES ('example.com', 'Default', x'00')",
            [],
        );
        assert!(dup.is_err());
        // ...and the first install to save claims the migrated row in place.
        assert_eq!(
            save_profile_with_conn(&conn, "example.com", "Default", Some(ID_A), None, &b64(FAKE_A))
                .unwrap(),
            SaveAction::Updated
        );
        assert_eq!(
            get_profile_with_conn(&conn, 1)
                .unwrap()
                .unique_id
                .as_deref(),
            Some(ID_A)
        );
    }
}
