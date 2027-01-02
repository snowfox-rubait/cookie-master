use anyhow::{Context, Result};
use base64::{engine::general_purpose, Engine as _};
use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

/// On-disk config. encrypted_private_key is stored as base64 so the JSON
/// is human-readable (not an array of integers).
/// A password-wrapped identity that is not the current one: either the
/// incoming key of an in-progress rotation (`pending_rotation`) or the
/// outgoing key kept until rotation fully commits (`previous_identity`).
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct WrappedIdentity {
    pub public_key: String,
    pub encrypted_private_key_b64: String,
}

impl WrappedIdentity {
    pub fn encrypted_private_key_bytes(&self) -> Result<Vec<u8>> {
        Ok(general_purpose::STANDARD.decode(&self.encrypted_private_key_b64)?)
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Config {
    pub public_key: String,
    /// Base64-encoded age-encrypted private key (password-wrapped).
    pub encrypted_private_key_b64: String,
    /// Shared secret token for authenticating the browser extension.
    /// Stored as a plain hex string — it is not a password, just a random token.
    pub listener_token: String,
    /// Incoming identity of an unfinished `cookie-jar rotate`. While this is
    /// set the listener refuses to start and re-running `rotate` finishes
    /// (or safely redoes) the migration. Absent in pre-rotation configs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_rotation: Option<WrappedIdentity>,
    /// Outgoing identity, kept only between the DB commit and the final
    /// config write of a rotation, then retired (removed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_identity: Option<WrappedIdentity>,
}

/// Stable short identifier for a public key: first 16 hex chars of its
/// SHA-256. Derived, never stored in config, so legacy jars get one for
/// free and it can never disagree with the key it names.
pub fn key_id_for(public_key: &str) -> String {
    hex::encode(Sha256::digest(public_key.as_bytes()))[..16].to_string()
}

impl Config {
    pub fn encrypted_private_key_bytes(&self) -> Result<Vec<u8>> {
        Ok(general_purpose::STANDARD.decode(&self.encrypted_private_key_b64)?)
    }

    pub fn key_id(&self) -> String {
        key_id_for(&self.public_key)
    }
}

pub fn get_config_dir() -> Result<PathBuf> {
    let proj_dirs = ProjectDirs::from("com", "rubait", "CookieJar")
        .ok_or_else(|| anyhow::anyhow!("Could not determine project directories"))?;
    Ok(proj_dirs.config_dir().to_path_buf())
}

pub fn get_db_path() -> Result<PathBuf> {
    let config_dir = get_config_dir()?;
    Ok(config_dir.join("jar.db"))
}

fn get_config_path() -> Result<PathBuf> {
    let config_dir = get_config_dir()?;
    Ok(config_dir.join("config.json"))
}

// ─── private on-disk permissions ─────────────────────────────────────────────
//
// config.json holds the plaintext listener token and the password-wrapped
// private key; jar.db holds the encrypted cookie blobs. Neither may be
// readable by other local users, so on Unix the config directory is 0700
// and both files are 0600, set at creation time (never created
// world-readable with content and chmodded afterwards). Installs created
// before this fix are tightened on load/init/listen. Non-Unix platforms
// keep the OS default ACL behaviour.

/// Create the config directory (0700 on Unix) if needed and tighten an
/// existing one. Ancestors (e.g. `~/.config`) keep their default modes;
/// only the app's own directory is made private.
pub(crate) fn ensure_private_dir(dir: &Path) -> Result<()> {
    if let Some(parent) = dir.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .with_context(|| format!("Failed to create '{}'", parent.display()))?;
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        match fs::DirBuilder::new().mode(0o700).create(dir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("Failed to create '{}'", dir.display()))
            }
        }
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("Failed to restrict permissions on '{}'", dir.display()))?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)
            .with_context(|| format!("Failed to create '{}'", dir.display()))?;
    }
    Ok(())
}

/// Tighten an existing regular file to 0600 on Unix. Missing paths and
/// non-files are left alone (the caller reports those in its own terms).
pub(crate) fn tighten_private_file(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(path) {
            if meta.is_file() {
                fs::set_permissions(path, fs::Permissions::from_mode(0o600)).with_context(
                    || format!("Failed to restrict permissions on '{}'", path.display()),
                )?;
            }
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Tighten everything an existing install may have left world-readable:
/// the config directory, config.json, jar.db and SQLite sidecars.
/// No-op for paths that do not exist yet.
pub(crate) fn tighten_existing_install(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(dir) {
            if meta.is_dir() {
                fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).with_context(
                    || format!("Failed to restrict permissions on '{}'", dir.display()),
                )?;
            }
        }
    }
    for name in [
        "config.json",
        "config.json.tmp",
        "jar.db",
        "jar.db-journal",
        "jar.db-wal",
        "jar.db-shm",
    ] {
        tighten_private_file(&dir.join(name))?;
    }
    Ok(())
}

/// Create a new empty file that is 0600 from the moment it exists, so
/// secret content is never written into a world-readable file. A stale
/// file (or symlink) at `path` is unlinked first and creation is
/// exclusive, so a planted symlink is never followed.
pub(crate) fn create_private_file(path: &Path) -> Result<fs::File> {
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(e).with_context(|| format!("Failed to remove '{}'", path.display()))
        }
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options
        .open(path)
        .with_context(|| format!("Failed to create '{}'", path.display()))?;
    // The creation mode is still masked by umask; pin it exactly while the
    // file is still empty, before any content is written.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .with_context(|| format!("Failed to restrict permissions on '{}'", path.display()))?;
    }
    Ok(file)
}

/// Make sure `path` exists as a 0600 file without truncating it, so
/// SQLite never gets to create jar.db with default (world-readable)
/// permissions, and an existing jar.db is tightened before it is opened.
pub(crate) fn ensure_private_file(path: &Path) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let _file = options
        .open(path)
        .with_context(|| format!("Failed to create '{}'", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        _file
            .set_permissions(fs::Permissions::from_mode(0o600))
            .with_context(|| format!("Failed to restrict permissions on '{}'", path.display()))?;
    }
    Ok(())
}

/// Generate a cryptographically secure random 32-byte hex token.
/// Uses OsRng — works on Linux, macOS, and Windows without /dev/urandom.
pub fn generate_token() -> String {
    use rand::RngCore;
    use rand::rngs::OsRng;
    let mut buf = [0u8; 32];
    OsRng.fill_bytes(&mut buf);
    buf.iter().map(|b| format!("{:02x}", b)).collect()
}

pub fn save_config(
    public_key: String,
    encrypted_private_key: Vec<u8>,
    listener_token: String,
) -> Result<()> {
    let config = Config {
        public_key,
        encrypted_private_key_b64: general_purpose::STANDARD.encode(&encrypted_private_key),
        listener_token,
        pending_rotation: None,
        previous_identity: None,
    };
    save_config_obj(&config)
}

/// Write the whole config atomically: temp file in the same directory,
/// fsync, rename over the old file, fsync the directory. A crash leaves
/// either the old or the new config, never a torn one — rotation's
/// crash-safety argument depends on this. The temp file is 0600 from
/// creation, so the token and wrapped key are never world-readable, and
/// the rename carries those permissions onto config.json.
pub fn save_config_obj(config: &Config) -> Result<()> {
    save_config_obj_to(config, &get_config_path()?)
}

fn save_config_obj_to(config: &Config, config_path: &Path) -> Result<()> {
    if let Some(parent) = config_path.parent() {
        ensure_private_dir(parent)?;
    }
    let tmp_path = config_path.with_extension("json.tmp");
    {
        let mut tmp = create_private_file(&tmp_path)?;
        tmp.write_all(serde_json::to_string_pretty(config)?.as_bytes())?;
        tmp.sync_all()?;
    }
    fs::rename(&tmp_path, config_path)?;
    #[cfg(unix)]
    if let Some(parent) = config_path.parent() {
        fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}

pub fn load_config() -> Result<Config> {
    load_config_from(&get_config_path()?)
}

fn load_config_from(config_path: &Path) -> Result<Config> {
    // Every command that loads the config (init check, listen, unlock,
    // rotate, …) first tightens an install created before the 0600 fix.
    if let Some(parent) = config_path.parent() {
        tighten_existing_install(parent)?;
    }
    if !config_path.exists() {
        anyhow::bail!(
            "Cookie Jar not initialized. Run `cookie-jar init` first."
        );
    }
    let json = fs::read_to_string(config_path)?;
    Ok(serde_json::from_str(&json)?)
}

#[cfg(all(test, unix))]
mod permission_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Mutex;

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    fn set_mode(path: &Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "cookie-jar-perms-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn dummy_config() -> Config {
        Config {
            public_key: "age1dummy".to_string(),
            encrypted_private_key_b64: general_purpose::STANDARD.encode(b"dummy"),
            listener_token: "dummy-listener-token".to_string(),
            pending_rotation: None,
            previous_identity: None,
        }
    }

    /// Serialises the one test that mutates HOME/XDG_CONFIG_HOME.
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    struct EnvRestore(Vec<(&'static str, Option<String>)>);

    impl Drop for EnvRestore {
        fn drop(&mut self) {
            for (key, value) in &self.0 {
                match value {
                    Some(value) => std::env::set_var(key, value),
                    None => std::env::remove_var(key),
                }
            }
        }
    }

    /// The init sequence (save_config + init_db, as handle_init runs it)
    /// in a temp HOME must leave dir 0700 and both files 0600, and a
    /// later load (the listen path) must re-tighten a loosened install.
    #[test]
    fn init_in_temp_home_creates_private_dir_and_files_and_load_retightens() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let home = temp_dir("home");
        let _restore = EnvRestore(vec![
            ("HOME", std::env::var("HOME").ok()),
            ("XDG_CONFIG_HOME", std::env::var("XDG_CONFIG_HOME").ok()),
        ]);
        std::env::set_var("HOME", &home);
        std::env::set_var("XDG_CONFIG_HOME", home.join(".config"));

        save_config(
            "age1dummy".to_string(),
            b"dummy-wrapped-key".to_vec(),
            "dummy-listener-token".to_string(),
        )
        .unwrap();
        crate::db::init_db().unwrap();

        let dir = get_config_dir().unwrap();
        assert_eq!(mode(&dir), 0o700, "config dir");
        assert_eq!(mode(&dir.join("config.json")), 0o600, "config.json");
        assert_eq!(mode(&dir.join("jar.db")), 0o600, "jar.db");

        // Simulate a pre-fix install, then load as `listen` does first.
        set_mode(&dir, 0o755);
        set_mode(&dir.join("config.json"), 0o644);
        set_mode(&dir.join("jar.db"), 0o644);
        let loaded = load_config().unwrap();
        assert_eq!(loaded.listener_token, "dummy-listener-token");
        assert_eq!(mode(&dir), 0o700, "config dir re-tightened on load");
        assert_eq!(mode(&dir.join("config.json")), 0o600, "config re-tightened");
        assert_eq!(mode(&dir.join("jar.db")), 0o600, "jar.db re-tightened");

        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn save_replaces_stale_world_readable_tmp_without_following_symlink() {
        let base = temp_dir("tmp");
        let dir = base.join("cookiejar");
        ensure_private_dir(&dir).unwrap();
        assert_eq!(mode(&dir), 0o700);

        // A stale tmp left world-readable, and then a planted symlink:
        // neither may end up holding (or receiving) the config content
        // with loose permissions.
        let victim = base.join("victim.txt");
        fs::write(&victim, "untouched").unwrap();
        std::os::unix::fs::symlink(&victim, dir.join("config.json.tmp")).unwrap();

        save_config_obj_to(&dummy_config(), &dir.join("config.json")).unwrap();

        assert_eq!(fs::read_to_string(&victim).unwrap(), "untouched");
        assert_eq!(mode(&dir.join("config.json")), 0o600);
        assert!(!dir.join("config.json.tmp").exists(), "tmp renamed away");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn ensure_private_file_tightens_existing_without_truncating() {
        let base = temp_dir("dbfile");
        let db = base.join("jar.db");
        fs::write(&db, "existing rows").unwrap();
        set_mode(&db, 0o644);

        ensure_private_file(&db).unwrap();

        assert_eq!(mode(&db), 0o600);
        assert_eq!(fs::read_to_string(&db).unwrap(), "existing rows");

        let _ = fs::remove_dir_all(&base);
    }
}
