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

    /// Decrypt and stream a cookie profile to stdout (use with process substitution).
    ///
    /// Password priority: --password flag > COOKIE_JAR_PASSWORD env var > interactive prompt.
    ///
    /// Examples:
    ///   cookie-jar use 3                                        # interactive prompt
    ///   COOKIE_JAR_PASSWORD=pass cookie-jar use 3              # env var (use with read -s)
    ///   yt-dlp --cookies <(cookie-jar use 3) "https://..."     # process substitution
    Use {
        /// The ID of the cookie profile to use (from `list`).
        id: i64,
        /// Master password (avoid; prefer env var COOKIE_JAR_PASSWORD).
        #[arg(long)]
        password: Option<String>,
    },

    /// Export decrypted cookie profile(s) to Netscape .txt files on disk.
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
        /// Master password (prefer env var COOKIE_JAR_PASSWORD).
        #[arg(long)]
        password: Option<String>,
    },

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
}

struct ListenerState {
    token: String,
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

    match db::save_profile(&payload.site, &payload.profile, &payload.encrypted_cookies) {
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
    });

    let app = Router::new()
        .route("/save", post(save_handler))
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
        "\n{:<5}  {:<30}  {:<20}  {}",
        "ID", "Site", "Profile", "Saved At"
    );
    println!("{}", "─".repeat(75));
    for p in profiles {
        println!(
            "{:<5}  {:<30}  {:<20}  {}",
            p.id, p.site, p.profile, p.created_at
        );
    }
    println!();
    Ok(())
}

// ─── password resolution ──────────────────────────────────────────────────────

/// Resolve master password: flag > env var > interactive prompt.
/// Prompts go to stderr so stdout stays clean for process substitution.
pub fn resolve_password(flag: Option<String>) -> Result<age::secrecy::SecretString> {
    if let Some(p) = flag {
        return Ok(age::secrecy::SecretString::from(p));
    }
    if let Ok(p) = std::env::var("COOKIE_JAR_PASSWORD") {
        if !p.is_empty() {
            return Ok(age::secrecy::SecretString::from(p));
        }
    }
    eprint!("🔑  Master password to unlock jar: ");
    std::io::stderr().flush()?;
    let p = read_password().context("Failed to read password")?;
    Ok(age::secrecy::SecretString::from(p))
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

pub fn handle_use(id: i64, password_flag: Option<String>) -> Result<()> {
    let password = resolve_password(password_flag)?;
    let decrypted = decrypt_profile_cookies(id, password)?;

    let stdout = std::io::stdout();
    let mut handle = stdout.lock();
    handle.write_all(&decrypted)?;
    handle.flush()?;
    Ok(())
}

// ─── export ──────────────────────────────────────────────────────────────────

pub fn handle_export(
    id: Option<i64>,
    all: bool,
    out_dir: Option<String>,
    password_flag: Option<String>,
) -> Result<()> {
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

    // Resolve password once for all profiles
    let password = resolve_password(password_flag)?;

    for profile in &profiles_to_export {
        // Re-wrap the secret string for each profile (SecretString is not Clone)
        let pass_str = password.expose_secret().to_string();
        let pass = age::secrecy::SecretString::from(pass_str);

        let decrypted = decrypt_profile_cookies(profile.id, pass)
            .with_context(|| format!("Failed to decrypt profile ID {}", profile.id))?;

        // Build a safe filename: <site>_<profile>.txt
        let safe = |s: &str| {
            s.chars()
                .map(|c| if c.is_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
                .collect::<String>()
        };
        let filename = format!("{}_{}.txt", safe(&profile.site), safe(&profile.profile));
        let file_path = out_path.join(&filename);

        std::fs::write(&file_path, &decrypted)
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
