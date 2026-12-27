use anyhow::Result;
use base64::{engine::general_purpose, Engine as _};
use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::path::PathBuf;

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
/// crash-safety argument depends on this.
pub fn save_config_obj(config: &Config) -> Result<()> {
    let config_path = get_config_path()?;
    if let Some(parent) = config_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp_path = config_path.with_extension("json.tmp");
    {
        let mut tmp = fs::File::create(&tmp_path)?;
        tmp.write_all(serde_json::to_string_pretty(config)?.as_bytes())?;
        tmp.sync_all()?;
    }
    fs::rename(&tmp_path, &config_path)?;
    #[cfg(unix)]
    if let Some(parent) = config_path.parent() {
        fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}

pub fn load_config() -> Result<Config> {
    let config_path = get_config_path()?;
    if !config_path.exists() {
        anyhow::bail!(
            "Cookie Jar not initialized. Run `cookie-jar init` first."
        );
    }
    let json = fs::read_to_string(config_path)?;
    Ok(serde_json::from_str(&json)?)
}
