use age::secrecy::ExposeSecret;
use age::{x25519, Encryptor};
use anyhow::{bail, Context, Result};
use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, Method, StatusCode},
    routing::post,
    Router,
};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use hex;
use rpassword::read_password;
use serde::Deserialize;
use std::io::{Read, Write};
use std::sync::Arc;
use tower_http::cors::{AllowHeaders, CorsLayer};

use crate::{config, db};

pub use clap::{Parser, Subcommand};

#[derive(Parser, Debug)]
#[command(author, version, about = "Cookie Jar — secure in-memory cookie management")]
#[command(propagate_version = true)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Initialize the cookie jar: set master password, generate keys.
    Init,

    /// List all stored cookie profiles.
    List,

    /// Decrypt and stream a cookie profile to stdout.
    ///
    /// Requires running `cookie-jar unlock` first.
    ///
    /// Examples:
    ///   cookie-jar use 3                                        # standard output
    ///   cookie-jar use 3 | yt-dlp --cookies - "https://..."     # stdin pipe
    ///   yt-dlp --cookies <(cookie-jar use 3) "https://..."     # process substitution
    Use {
        /// The ID of the cookie profile to use (from `list`).
        id: i64,
    },

    /// Export decrypted cookie profile(s) to Netscape .txt files on disk.
    ///
    /// Requires running `cookie-jar unlock` first.
    ///
    /// Examples:
    ///   cookie-jar export 3                   # export profile ID 3
    ///   cookie-jar export --all               # export every profile
    ///   cookie-jar export 3 --out ~/cookies/  # custom output directory
    Export {
        /// Profile ID to export (omit if using --all).
        id: Option<i64>,
        /// Export all profiles.
        #[arg(long)]
        all: bool,
        /// Output directory (defaults to current directory).
        #[arg(long)]
        out: Option<String>,
    },

    /// Unlock the cookie jar temporarily (for 1 minute) by entering the master password.
    Unlock,

    /// Check for updates and install the latest version automatically.
    Update,

    /// Start the local listener server for the browser extension.
    Listen,

    /// Print the listener auth token to paste into the browser extension.
    Token,

    /// Print the public key to paste into the browser extension.
    #[command(name = "pubkey")]
    Pubkey,

    /// Delete a stored cookie profile.
    Delete {
        /// The ID of the profile to delete.
        id: i64,
    },

    /// Rename a cookie profile.
    Rename {
        /// The ID of the profile to rename.
        id: i64,
        /// The new profile name.
        name: String,
    },

    /// Interactive TUI for managing stored cookie profiles.
    Tui,
}

// ─── listen ──────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct SavePayload {
    site: String,
    profile: String,
    encrypted_cookies: String,
    /// The extension install's identity (#13). Absent from extensions that
    /// predate it, which then save through the legacy (site, profile) path.
    #[serde(default)]
    unique_id: Option<String>,
}

#[derive(Deserialize, serde::Serialize)]
struct UnlockPayload {
    decrypted_private_key: String,
}

#[derive(serde::Serialize, Deserialize)]
struct UnlockResponse {
    status: String,
}

#[derive(Deserialize, serde::Serialize)]
struct DecryptPayload {
    encrypted_cookies: String,
}

#[derive(serde::Serialize, Deserialize)]
struct DecryptResponse {
    decrypted_cookies: String,
}

struct UnlockedState {
    key: x25519::Identity,
    expires_at: std::time::Instant,
}

struct ListenerState {
    token: String,
    unlocked: tokio::sync::RwLock<Option<UnlockedState>>,
}

/// Compute HMAC-SHA256(key=token, msg=body) and return lowercase hex.
fn compute_hmac(token: &str, body: &[u8]) -> String {
    type HmacSha256 = Hmac<Sha256>;
    let mut mac = HmacSha256::new_from_slice(token.as_bytes())
        .expect("HMAC accepts keys of any length");
    mac.update(body);
    hex::encode(mac.finalize().into_bytes())
}

async fn save_handler(
    State(state): State<Arc<ListenerState>>,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, String) {
    // ── 1. Bearer token check ────────────────────────────────────────────────
    let auth = headers
        .get("Authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let expected_bearer = format!("Bearer {}", state.token);
    if auth != expected_bearer {
        eprintln!("🚫  Rejected request — missing or invalid Bearer token.");
        return (StatusCode::UNAUTHORIZED, "Unauthorized".to_string());
    }

    // ── 2. HMAC-SHA256 signature check ───────────────────────────────────────
    // Extension sends: X-Signature: <hex(HMAC-SHA256(token, raw_json_body))>
    let provided_sig = headers
        .get("X-Signature")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    let expected_sig = compute_hmac(&state.token, &body);

    // Constant-time comparison to prevent timing attacks
    if !constant_time_eq(provided_sig.as_bytes(), expected_sig.as_bytes()) {
        eprintln!("🚫  Rejected request — HMAC signature mismatch.");
        return (StatusCode::UNAUTHORIZED, "Invalid signature".to_string());
    }

    // ── 3. Parse and store ───────────────────────────────────────────────────
    let payload: SavePayload = match serde_json::from_slice(&body) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("🔥  Failed to parse body: {}", e);
            return (StatusCode::BAD_REQUEST, e.to_string());
        }
    };

    if let Some(uid) = payload.unique_id.as_deref() {
        if !db::is_valid_unique_id(uid) {
            eprintln!("🚫  Rejected save — unique_id is not a lowercase UUID.");
            return (StatusCode::BAD_REQUEST, "Invalid unique_id".to_string());
        }
    }

    match db::save_profile(
        &payload.site,
        &payload.profile,
        payload.unique_id.as_deref(),
        &payload.encrypted_cookies,
    ) {
        Ok(action) => {
            let verb = if action == db::SaveAction::Updated { "Updated" } else { "Saved" };
            println!("✅  {} : {} / {}", verb, payload.site, payload.profile);
            (StatusCode::OK, verb.to_string())
        }
        Err(e) => {
            eprintln!("🔥  Failed to save: {}", e);
            (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
        }
    }
}

async fn unlock_handler(
    State(state): State<Arc<ListenerState>>,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, String) {
    let auth = headers
        .get("Authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let expected_bearer = format!("Bearer {}", state.token);
    if auth != expected_bearer {
        return (StatusCode::UNAUTHORIZED, "Unauthorized".to_string());
    }

    let provided_sig = headers
        .get("X-Signature")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    let expected_sig = compute_hmac(&state.token, &body);

    if !constant_time_eq(provided_sig.as_bytes(), expected_sig.as_bytes()) {
        return (StatusCode::UNAUTHORIZED, "Invalid signature".to_string());
    }

    let payload: UnlockPayload = match serde_json::from_slice(&body) {
        Ok(p) => p,
        Err(e) => return (StatusCode::BAD_REQUEST, e.to_string()),
    };

    let key: x25519::Identity = match payload.decrypted_private_key.parse() {
        Ok(k) => k,
        Err(_) => return (StatusCode::BAD_REQUEST, "Invalid private key format".to_string()),
    };

    let expires_at = std::time::Instant::now() + std::time::Duration::from_secs(60);

    {
        let mut lock = state.unlocked.write().await;
        *lock = Some(UnlockedState { key, expires_at });
    }

    println!("🔓  Cookie Jar unlocked via CLI for 1 minute.");

    let state_clone = state.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        let mut lock = state_clone.unlocked.write().await;
        if let Some(ref current) = *lock {
            if std::time::Instant::now() >= current.expires_at {
                *lock = None;
                println!("🔒  Cookie Jar locked automatically (1 minute elapsed).");
            }
        }
    });

    let resp = UnlockResponse { status: "Unlocked".to_string() };
    (StatusCode::OK, serde_json::to_string(&resp).unwrap())
}

async fn decrypt_handler(
    State(state): State<Arc<ListenerState>>,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, String) {
    use base64::{engine::general_purpose, Engine as _};

    let auth = headers
        .get("Authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let expected_bearer = format!("Bearer {}", state.token);
    if auth != expected_bearer {
        return (StatusCode::UNAUTHORIZED, "Unauthorized".to_string());
    }

    let provided_sig = headers
        .get("X-Signature")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    let expected_sig = compute_hmac(&state.token, &body);

    if !constant_time_eq(provided_sig.as_bytes(), expected_sig.as_bytes()) {
        return (StatusCode::UNAUTHORIZED, "Invalid signature".to_string());
    }

    let payload: DecryptPayload = match serde_json::from_slice(&body) {
        Ok(p) => p,
        Err(e) => return (StatusCode::BAD_REQUEST, e.to_string()),
    };

    let lock = state.unlocked.read().await;
    let unlocked = match &*lock {
        Some(u) => u,
        None => return (StatusCode::PRECONDITION_FAILED, "Locked".to_string()),
    };

    if std::time::Instant::now() >= unlocked.expires_at {
        drop(lock);
        let mut lock = state.unlocked.write().await;
        *lock = None;
        return (StatusCode::PRECONDITION_FAILED, "Locked".to_string());
    }

    let enc_bytes = match general_purpose::STANDARD.decode(&payload.encrypted_cookies) {
        Ok(b) => b,
        Err(e) => return (StatusCode::BAD_REQUEST, format!("Invalid base64: {}", e)),
    };

    let decryptor = match age::Decryptor::new(&enc_bytes[..]) {
        Ok(d) => d,
        Err(e) => return (StatusCode::BAD_REQUEST, format!("Invalid encrypted blob: {}", e)),
    };

    let mut reader = match decryptor.decrypt(std::iter::once(&unlocked.key as &dyn age::Identity)) {
        Ok(r) => r,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, format!("Decryption failed: {}", e)),
    };

    let mut decrypted = Vec::new();
    if let Err(e) = reader.read_to_end(&mut decrypted) {
        return (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to read decrypted data: {}", e));
    }

    let decrypted_str = match String::from_utf8(decrypted) {
        Ok(s) => s,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, format!("Invalid UTF-8 in decrypted data: {}", e)),
    };

    let response = DecryptResponse { decrypted_cookies: decrypted_str };
    (StatusCode::OK, serde_json::to_string(&response).unwrap())
}

/// Constant-time byte slice comparison to prevent timing side-channels.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b.iter()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub async fn handle_listen() -> Result<()> {
    let config = config::load_config()?;

    let cors = CorsLayer::new()
        .allow_methods([Method::POST, Method::OPTIONS])
        .allow_headers(AllowHeaders::any())
        .allow_origin(tower_http::cors::Any);

    let state = Arc::new(ListenerState {
        token: config.listener_token.clone(),
        unlocked: tokio::sync::RwLock::new(None),
    });

    let app = Router::new()
        .route("/save", post(save_handler))
        .route("/unlock", post(unlock_handler))
        .route("/decrypt", post(decrypt_handler))
        .layer(cors)
        .with_state(state);

    let addr = "127.0.0.1:38192";
    println!("🔐  Cookie Jar listening on http://{}", addr);
    println!("    Auth: Bearer token + HMAC-SHA256 request signing.");
    println!("    Press Ctrl-C to stop.\n");

    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

// ─── init ────────────────────────────────────────────────────────────────────

pub fn handle_init() -> Result<()> {
    if config::load_config().is_ok() {
        eprintln!("⚠️  Cookie Jar is already initialized.");
        eprintln!("    Re-initializing will NOT migrate existing cookies.");
        eprint!("    Continue? [y/N] ");
        std::io::stdout().flush()?;
        let mut input = String::new();
        std::io::stdin().read_line(&mut input)?;
        if !input.trim().eq_ignore_ascii_case("y") {
            println!("Cancelled.");
            return Ok(());
        }
    }

    eprint!("New master password: ");
    std::io::stdout().flush()?;
    let password = read_password().context("Failed to read password")?;

    eprint!("Confirm master password: ");
    std::io::stdout().flush()?;
    let password_confirm = read_password().context("Failed to read password confirmation")?;

    if password != password_confirm {
        bail!("Passwords do not match. Initialization cancelled.");
    }
    if password.is_empty() {
        bail!("Master password cannot be empty.");
    }

    let identity = x25519::Identity::generate();
    let public_key = identity.to_public().to_string();

    let private_key_str = identity.to_string();
    let encryptor = Encryptor::with_user_passphrase(password.into());

    let mut encrypted_private_key: Vec<u8> = vec![];
    let mut writer = encryptor.wrap_output(&mut encrypted_private_key)?;
    writer.write_all(private_key_str.expose_secret().as_bytes())?;
    writer.finish()?;

    let token = config::generate_token();

    config::save_config(public_key.clone(), encrypted_private_key, token.clone())?;
    db::init_db()?;

    println!("\n✅  Cookie Jar initialized!");
    println!("\nYour public key:\n  {}", public_key);
    println!("\nYour listener auth token:\n  {}", token);
    println!("\nPaste both into the Cookie Grabber extension → Settings.");
    Ok(())
}

// ─── pubkey ──────────────────────────────────────────────────────────────────

pub fn handle_pubkey() -> Result<()> {
    let config = config::load_config()?;
    println!("{}", config.public_key);
    Ok(())
}

// ─── token ───────────────────────────────────────────────────────────────────

pub fn handle_token() -> Result<()> {
    let config = config::load_config()?;
    println!("{}", config.listener_token);
    Ok(())
}

// ─── list ────────────────────────────────────────────────────────────────────

pub fn handle_list() -> Result<()> {
    let profiles = db::list_profiles()?;
    if profiles.is_empty() {
        println!("The cookie jar is empty. Use `listen` then save from the extension.");
        return Ok(());
    }
    println!(
        "\n{:<5}  {:<30}  {:<31}  {}",
        "ID", "Site", "Profile", "Saved At"
    );
    println!("{}", "─".repeat(86));
    for p in profiles {
        println!(
            "{:<5}  {:<30}  {:<31}  {}",
            p.id,
            p.site,
            p.display_profile(),
            p.created_at
        );
    }
    println!();
    Ok(())
}

// ─── client helper ───────────────────────────────────────────────────────────

async fn call_listener<T: serde::Serialize, R: serde::de::DeserializeOwned>(
    endpoint: &str,
    payload: &T,
) -> Result<R> {
    let config = config::load_config().context("Cookie jar is not initialized. Run `cookie-jar init` first.")?;
    let body_str = serde_json::to_string(payload)?;
    let signature = compute_hmac(&config.listener_token, body_str.as_bytes());

    let client = reqwest::Client::new();
    let url = format!("http://127.0.0.1:38192{}", endpoint);

    let res = client
        .post(&url)
        .header("Content-Type", "application/json")
        .header("Authorization", format!("Bearer {}", config.listener_token))
        .header("X-Signature", signature)
        .body(body_str)
        .send()
        .await
        .context("Failed to connect to the Cookie Jar listener. Is it running? Start it with `cookie-jar listen`.")?;

    if res.status() == reqwest::StatusCode::PRECONDITION_FAILED {
        bail!("🔒  Cookie Jar is locked. Run `cookie-jar unlock` first.");
    }

    if !res.status().is_success() {
        let status = res.status();
        let err_text = res.text().await.unwrap_or_default();
        bail!("Listener returned error {}: {}", status, err_text);
    }

    let resp_obj = res.json::<R>().await.context("Failed to parse listener response")?;
    Ok(resp_obj)
}

pub async fn handle_unlock() -> Result<()> {
    let config = config::load_config().context("Cookie Jar is not initialized. Run `cookie-jar init` first.")?;

    eprint!("🔑  Master password to unlock jar: ");
    std::io::stderr().flush()?;
    let password = read_password().context("Failed to read password")?;
    let secret_password = age::secrecy::SecretString::from(password);

    // Decrypt the private key locally to verify password is correct
    let enc_privkey_bytes = config.encrypted_private_key_bytes()?;
    let privkey_decryptor = age::Decryptor::new(&enc_privkey_bytes[..])
        .context("Failed to parse encrypted private key")?;
    let scrypt_identity = age::scrypt::Identity::new(secret_password);

    let mut privkey_bytes: Vec<u8> = vec![];
    let mut privkey_reader = privkey_decryptor
        .decrypt(std::iter::once(&scrypt_identity as &dyn age::Identity))
        .context("Wrong master password")?;
    privkey_reader
        .read_to_end(&mut privkey_bytes)
        .context("Failed to read decrypted private key")?;

    let private_key_str =
        String::from_utf8(privkey_bytes).context("Private key is not valid UTF-8")?;

    // Verify it parses correctly
    let _: x25519::Identity = private_key_str
        .parse()
        .map_err(|_| anyhow::anyhow!("Failed to parse private key — config may be corrupt"))?;

    // Send it to the listener
    let payload = UnlockPayload {
        decrypted_private_key: private_key_str,
    };

    let resp: UnlockResponse = call_listener("/unlock", &payload).await?;
    println!("✅  {}", resp.status);
    println!("    Extraction allowed for the next 1 minute.");
    Ok(())
}

// ─── decrypt helper ──────────────────────────────────────────────────────────

pub fn decrypt_profile_cookies(id: i64, password: age::secrecy::SecretString) -> Result<Vec<u8>> {
    let config = config::load_config()?;
    let profile = db::get_profile(id)
        .with_context(|| format!("No profile with ID {}. Run `list`.", id))?;

    // Decrypt private key
    let enc_privkey_bytes = config.encrypted_private_key_bytes()?;
    let privkey_decryptor = age::Decryptor::new(&enc_privkey_bytes[..])
        .context("Failed to parse encrypted private key")?;
    let scrypt_identity = age::scrypt::Identity::new(password);

    let mut privkey_bytes: Vec<u8> = vec![];
    let mut privkey_reader = privkey_decryptor
        .decrypt(std::iter::once(&scrypt_identity as &dyn age::Identity))
        .context("Wrong master password or corrupt key")?;
    privkey_reader
        .read_to_end(&mut privkey_bytes)
        .context("Failed to read decrypted private key")?;

    let private_key_str =
        String::from_utf8(privkey_bytes).context("Private key is not valid UTF-8")?;
    let identity: x25519::Identity = private_key_str
        .parse()
        .map_err(|_| anyhow::anyhow!("Failed to parse private key — config may be corrupt"))?;

    // Decrypt cookies
    let cookie_decryptor = age::Decryptor::new(&profile.encrypted_cookies[..])
        .context("Failed to parse encrypted cookie blob")?;
    let mut cookie_reader = cookie_decryptor
        .decrypt(std::iter::once(&identity as &dyn age::Identity))
        .context("Failed to decrypt cookies — wrong key?")?;

    let mut decrypted: Vec<u8> = vec![];
    cookie_reader
        .read_to_end(&mut decrypted)
        .context("Failed to read decrypted cookie data")?;

    Ok(decrypted)
}

// ─── use ─────────────────────────────────────────────────────────────────────

pub async fn handle_use(id: i64) -> Result<()> {
    use base64::{engine::general_purpose, Engine as _};

    let profile = db::get_profile(id)
        .with_context(|| format!("No profile with ID {}. Run `list`.", id))?;

    let payload = DecryptPayload {
        encrypted_cookies: general_purpose::STANDARD.encode(&profile.encrypted_cookies),
    };

    let resp: DecryptResponse = call_listener("/decrypt", &payload).await?;

    let stdout = std::io::stdout();
    let mut handle = stdout.lock();
    handle.write_all(resp.decrypted_cookies.as_bytes())?;
    handle.flush()?;
    Ok(())
}

// ─── export ──────────────────────────────────────────────────────────────────

pub async fn handle_export(
    id: Option<i64>,
    all: bool,
    out_dir: Option<String>,
) -> Result<()> {
    use base64::{engine::general_purpose, Engine as _};

    if !all && id.is_none() {
        bail!("Provide a profile ID or pass --all.");
    }

    let out_path = std::path::PathBuf::from(out_dir.unwrap_or_else(|| ".".to_string()));
    if !out_path.exists() {
        bail!("Output directory '{}' does not exist.", out_path.display());
    }

    let profiles_to_export: Vec<db::CookieProfile> = if all {
        db::list_profiles()?
    } else {
        let pid = id.unwrap();
        vec![db::get_profile(pid)
            .with_context(|| format!("No profile with ID {}. Run `list`.", pid))?]
    };

    if profiles_to_export.is_empty() {
        println!("No profiles to export.");
        return Ok(());
    }

    for profile in &profiles_to_export {
        let payload = DecryptPayload {
            encrypted_cookies: general_purpose::STANDARD.encode(&profile.encrypted_cookies),
        };

        let resp: DecryptResponse = call_listener("/decrypt", &payload)
            .await
            .with_context(|| format!("Failed to decrypt profile ID {}", profile.id))?;

        // Build a safe filename: <site>_<profile>.txt
        let safe = |s: &str| {
            s.chars()
                .map(|c| if c.is_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
                .collect::<String>()
        };
        let filename = format!("{}_{}.txt", safe(&profile.site), safe(&profile.profile));
        let file_path = out_path.join(&filename);

        std::fs::write(&file_path, resp.decrypted_cookies.as_bytes())
            .with_context(|| format!("Failed to write '{}'", file_path.display()))?;

        println!(
            "✅  Exported profile {} ({}/{}) → {}",
            profile.id,
            profile.site,
            profile.profile,
            file_path.display()
        );
    }

    Ok(())
}

// ─── delete ──────────────────────────────────────────────────────────────────

pub fn handle_delete(id: i64) -> Result<()> {
    let profile = db::get_profile(id).with_context(|| format!("No profile with ID {}", id))?;
    eprint!(
        "Delete '{}' / '{}' (ID: {})? [y/N] ",
        profile.site, profile.profile, id
    );
    std::io::stdout().flush()?;
    let mut input = String::new();
    std::io::stdin().read_line(&mut input)?;
    if input.trim().eq_ignore_ascii_case("y") {
        db::delete_profile(id)?;
        println!("✅  Deleted profile ID {}", id);
    } else {
        println!("Cancelled.");
    }
    Ok(())
}

// ─── rename ──────────────────────────────────────────────────────────────────

pub fn handle_rename(id: i64, new_name: &str) -> Result<()> {
    let found = db::rename_profile(id, new_name)?;
    if found {
        println!("✅  Renamed profile ID {} to '{}'", id, new_name);
    } else {
        bail!("No profile found with ID {}", id);
    }
    Ok(())
}

// ─── update ──────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct GithubRelease {
    tag_name: String,
    assets: Vec<GithubAsset>,
}

#[derive(Deserialize)]
struct GithubAsset {
    name: String,
    browser_download_url: String,
}

/// Name of the checksum file published with each release (see `.github/workflows`).
const SHA256SUMS_ASSET: &str = "SHA256SUMS";

/// Check `bytes` against the entry for `asset_name` in a `sha256sum`-format file.
///
/// Fails closed: no entry, a malformed entry or a different hash is an error.
/// The checksums come from the same release as the binary, so this catches a
/// corrupted download or one swapped asset, not a fully compromised release.
fn verify_sha256(sums: &str, asset_name: &str, bytes: &[u8]) -> Result<()> {
    let mut expected = None;
    for line in sums.lines() {
        let Some((hash, name)) = line.trim_end().split_once(char::is_whitespace) else {
            continue;
        };
        // `sha256sum` writes "<hash>  <name>", or "<hash> *<name>" in binary mode.
        let name = name.trim_start();
        let name = name.strip_prefix('*').unwrap_or(name);
        if name == asset_name {
            if expected.is_some() {
                bail!(
                    "{} lists {} more than once; refusing to update.",
                    SHA256SUMS_ASSET,
                    asset_name
                );
            }
            expected = Some(hash);
        }
    }
    let expected = expected.ok_or_else(|| {
        anyhow::anyhow!(
            "{} has no entry for {}; refusing to install an unverified update.",
            SHA256SUMS_ASSET,
            asset_name
        )
    })?;
    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!(
            "{} entry for {} is not a SHA-256 hash; refusing to update.",
            SHA256SUMS_ASSET,
            asset_name
        );
    }
    use sha2::Digest;
    let actual = hex::encode(Sha256::digest(bytes));
    if !actual.eq_ignore_ascii_case(expected) {
        bail!(
            "Checksum mismatch for {}: expected {}, downloaded file is {}. The current binary was not changed.",
            asset_name,
            expected,
            actual
        );
    }
    Ok(())
}

pub async fn handle_update() -> Result<()> {
    let current_version = env!("CARGO_PKG_VERSION");
    println!("Checking for updates... (Current version: v{})", current_version);

    let client = reqwest::Client::builder()
        .user_agent("cookie-jar")
        .build()?;

    let release: GithubRelease = client
        .get("https://api.github.com/repos/snowfox-rubait/cookie-master/releases/latest")
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;

    let latest_version = release.tag_name.trim_start_matches('v');
    if latest_version == current_version {
        println!("You are already running the latest version (v{}).", current_version);
        return Ok(());
    }

    println!("A new version is available: v{} -> v{}", current_version, latest_version);
    
    // Detect platform and download appropriate asset
    let target_asset_name = if cfg!(target_os = "windows") {
        "cookie-master-installer.exe"
    } else if cfg!(target_os = "macos") {
        if cfg!(target_arch = "aarch64") {
            "cookie-jar-macos-aarch64"
        } else {
            "cookie-jar-macos-x86_64"
        }
    } else {
        "cookie-jar-linux-x86_64"
    };

    let asset = release.assets.iter().find(|a| a.name == target_asset_name)
        .ok_or_else(|| anyhow::anyhow!("No release asset found for this platform: {}", target_asset_name))?;

    // The release's SHA256SUMS must list this asset, or nothing is downloaded (#7).
    let sums_asset = release
        .assets
        .iter()
        .find(|a| a.name == SHA256SUMS_ASSET)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "Release v{} has no {} asset; refusing to install an unverified update.",
                latest_version,
                SHA256SUMS_ASSET
            )
        })?;
    let sums = client
        .get(&sums_asset.browser_download_url)
        .send()
        .await?
        .error_for_status()?
        .text()
        .await?;

    println!("Downloading update from {}...", asset.browser_download_url);
    let bytes = client
        .get(&asset.browser_download_url)
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;

    // Checked before anything is written, so on any failure the current binary is untouched.
    verify_sha256(&sums, target_asset_name, &bytes)?;
    println!("Checksum verified against {}.", SHA256SUMS_ASSET);

    let current_exe = std::env::current_exe()?;
    
    if cfg!(target_os = "windows") {
        let temp_dir = std::env::temp_dir();
        let installer_path = temp_dir.join("cookie-master-installer.exe");
        std::fs::write(&installer_path, &bytes)?;
        println!("Running installer...");
        std::process::Command::new(installer_path)
            .spawn()
            .context("Failed to start installer")?;
        println!("Installer started. This process will now exit.");
        std::process::exit(0);
    } else {
        let temp_file = current_exe.with_extension("tmp");
        std::fs::write(&temp_file, &bytes)?;
        
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&temp_file, std::fs::Permissions::from_mode(0o755))?;
        }

        std::fs::rename(&temp_file, &current_exe)
            .context("Failed to replace binary. Try running with sudo if permissions are restricted.")?;
        println!("Successfully updated to v{}!", latest_version);
    }

    Ok(())
}

#[cfg(test)]
mod update_tests {
    use super::*;
    use sha2::Digest;

    const ASSET: &str = "cookie-jar-macos-x86_64";

    fn sha(bytes: &[u8]) -> String {
        hex::encode(Sha256::digest(bytes))
    }

    #[test]
    fn matching_hash_passes() {
        let bytes = b"dummy binary bytes";
        let sums = format!(
            "{}  cookie-jar-linux-x86_64\n{}  {}\n",
            sha(b"other"),
            sha(bytes),
            ASSET
        );
        verify_sha256(&sums, ASSET, bytes).unwrap();
        // binary-mode entries and upper-case hex are accepted too
        let sums = format!("{} *{}\n", sha(bytes).to_uppercase(), ASSET);
        verify_sha256(&sums, ASSET, bytes).unwrap();
    }

    #[test]
    fn mismatched_hash_is_rejected() {
        let sums = format!("{}  {}\n", sha(b"what the release listed"), ASSET);
        let err = verify_sha256(&sums, ASSET, b"dummy tampered bytes").unwrap_err();
        assert!(err.to_string().contains("Checksum mismatch"), "{err}");
    }

    #[test]
    fn missing_entry_is_rejected() {
        let sums = format!("{}  cookie-jar-linux-x86_64\n", sha(b"dummy"));
        let err = verify_sha256(&sums, ASSET, b"dummy").unwrap_err();
        assert!(err.to_string().contains("no entry"), "{err}");
        assert!(verify_sha256("", ASSET, b"dummy").is_err());
    }

    #[test]
    fn names_must_match_exactly() {
        let bytes = b"dummy";
        // a longer name that starts with the asset's name is a different asset
        let sums = format!("{}  {}-old\n", sha(bytes), ASSET);
        assert!(verify_sha256(&sums, ASSET, bytes).is_err());
        let sums = format!("{}  {}\n", sha(bytes), "cookie-jar-macos");
        assert!(verify_sha256(&sums, ASSET, bytes).is_err());
    }

    #[test]
    fn malformed_or_duplicate_entries_are_rejected() {
        let bytes = b"dummy";
        let short = format!("{}  {}\n", &sha(bytes)[..40], ASSET);
        assert!(verify_sha256(&short, ASSET, bytes).is_err());
        let twice = format!("{h}  {a}\n{h}  {a}\n", h = sha(bytes), a = ASSET);
        assert!(verify_sha256(&twice, ASSET, bytes).is_err());
    }
}

#[cfg(test)]
mod listener_auth_tests {
    use super::*;

    // Dummy values only: the known answer is RFC 4231 test case 2, a
    // published HMAC-SHA256 vector, never a real listener token.
    const RFC4231_KEY: &str = "Jefe";
    const RFC4231_DATA: &[u8] = b"what do ya want for nothing?";
    const RFC4231_MAC: &str = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843";

    const DUMMY_TOKEN: &str = "dummy-listener-token";
    const DUMMY_BODY: &[u8] = b"{\"site\":\"example.com\",\"bundle\":\"not-a-real-bundle\"}";

    #[test]
    fn hmac_matches_published_rfc4231_vector() {
        assert_eq!(compute_hmac(RFC4231_KEY, RFC4231_DATA), RFC4231_MAC);
    }

    #[test]
    fn hmac_changes_with_body_and_token() {
        let base = compute_hmac(DUMMY_TOKEN, DUMMY_BODY);
        assert_ne!(
            base,
            compute_hmac(DUMMY_TOKEN, b"{\"site\":\"example.org\"}")
        );
        assert_ne!(base, compute_hmac("other-dummy-token", DUMMY_BODY));
        assert_eq!(base, compute_hmac(DUMMY_TOKEN, DUMMY_BODY));
    }

    #[test]
    fn hmac_of_empty_body_is_64_lowercase_hex_chars() {
        let sig = compute_hmac(DUMMY_TOKEN, b"");
        assert_eq!(sig.len(), 64);
        assert!(sig.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')));
    }

    #[test]
    fn constant_time_eq_cases() {
        assert!(constant_time_eq(b"abc123", b"abc123"));
        assert!(!constant_time_eq(b"abc123", b"abc124"));
        assert!(!constant_time_eq(b"abc123", b"abc12"));
        assert!(!constant_time_eq(b"abc", b"abc123"));
        assert!(constant_time_eq(b"", b""));
    }
}
