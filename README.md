# 🍪 Cookie Master

A secure, local-first tool for capturing, encrypting, and managing browser cookies — built for power users who need cookies outside the browser (e.g. `yt-dlp`, `gallery-dl`, `curl`).

Cookies never leave your machine unencrypted. The browser extension encrypts them with your public key **before** sending, so the local listener never sees plaintext. Decryption happens only on demand, in memory, never written to disk.

---

## How it works

```
Browser Extension  →  encrypts cookies with your age public key
       ↓
cookie-jar listen  →  authenticates request, stores encrypted blob in SQLite
       ↓
cookie-jar use <id>  →  decrypts on demand, streams Netscape cookie file to stdout
       ↓
yt-dlp --cookies <(cookie-jar use 1) "https://..."
```

- Encryption: [age](https://age-encryption.org/) (X25519 keypair, password-wrapped private key)
- Storage: SQLite via `rusqlite`
- TUI: `ratatui` + `crossterm`
- Browser extensions: Chrome (Manifest V3) and Firefox (Manifest V2)

---

## Components

| Component | Description |
|---|---|
| `cookie-jar/` | Rust CLI + TUI |
| `cookie-grabber/` | Chrome / Chromium extension (Manifest V3) |
| `cookie-grabber-firefox/` | Firefox extension (Manifest V2, gecko ID included) |

---

## Installation

### CLI

```bash
git clone https://github.com/snowfox-rubait/cookie-master
cd cookie-master/cookie-jar
cargo build --release
# binary at: ./target/release/cookie-jar
# optionally:
sudo cp target/release/cookie-jar /usr/local/bin/
```

Requires Rust 1.75+. No other system dependencies — SQLite is bundled.

### Browser Extension

**Chrome / Chromium:**
1. Go to `chrome://extensions/`
2. Enable **Developer mode**
3. Click **Load unpacked** → select the `cookie-grabber/` folder

**Firefox:**
1. Go to `about:debugging#/runtime/this-firefox`
2. Click **Load Temporary Add-on** → select any file inside `cookie-grabber-firefox/`

> For permanent Firefox installation, the extension would need to be signed by Mozilla. The temporary method works fine for personal use.

---

## Setup

```bash
# 1. Initialize: sets master password, generates age keypair and listener token
cookie-jar init

# 2. Print your public key and auth token (also shown during init)
cookie-jar pubkey
cookie-jar token

# 3. Paste both into the extension → Settings tab:
#      - "Cookie Jar Public Key" → output of pubkey
#      - "Auth Token"            → output of token

# 4. Start the local listener
cookie-jar listen

# 5. Visit a site in the browser, open the extension, click Send
#    Cookies are encrypted in-browser and sent to the listener

# 6. Verify they were stored
cookie-jar list
```

Sending cookies to an already-existing `(site, profile)` pair will **update** it in place rather than creating a duplicate.

---

## Usage

```bash
cookie-jar list                    # show all stored profiles
cookie-jar use <id>                # decrypt to stdout (interactive password prompt)
cookie-jar export <id>             # export decrypted cookies to a .txt file
cookie-jar export --all            # export every profile to separate .txt files
cookie-jar export <id> --out ~/cookies/  # custom output directory
cookie-jar delete <id>             # delete a profile
cookie-jar rename <id> <name>      # rename a profile
cookie-jar pubkey                  # print public key
cookie-jar token                   # print listener auth token
cookie-jar tui                     # interactive TUI
```

### With yt-dlp

#### Linux / macOS (Process Substitution)
```bash
# Safest: interactive prompt — password never appears in process list or shell history
cookie-jar use 1 | ...  # will prompt on stderr

# Also safe from other users: env var visible in `ps auxe` but only to your own user/root
# Use `read -rs` to prevent it appearing in shell history
read -rs COOKIE_JAR_PASSWORD && export COOKIE_JAR_PASSWORD
yt-dlp --cookies <(cookie-jar use 1) "https://www.youtube.com/watch?v=..."

# Avoid: --password flag appears in `ps aux`, visible to all users on the machine
cookie-jar use 1 --password "yourpass" | ...
```

#### Windows / Cross-platform (Stdin Piping)
On Windows (where process substitution is not natively available in standard shell prompts), you can pipe the decrypted cookies directly to stdin:
```powershell
# Interactive prompt will show on stderr; decrypted cookies stream to stdin
cookie-jar use 1 | yt-dlp --cookies - "https://www.youtube.com/watch?v=..."
```

### Password priority

`--password` flag → `COOKIE_JAR_PASSWORD` env var → interactive prompt

The prompt always goes to stderr, so stdout stays clean for process substitution.

---

## TUI keybindings

| Key | Action |
|---|---|
| `j` / `↓` | move down |
| `k` / `↑` | move up |
| `g` / `G` | jump to top / bottom |
| `Enter` | open detail view |
| `p` / `u` | decrypt & preview cookies (in memory) |
| `r` | rename profile |
| `d` | delete profile |
| `?` | help |
| `q` / `Ctrl-C` | quit |

---

## Security notes

- The private key is stored encrypted with your master password (age scrypt). It is never stored in plaintext.
- Cookies are encrypted with your X25519 public key inside the browser before being sent over localhost. The listener only ever receives ciphertext.
- The listener requires a Bearer token on every request, and each request must include a valid `X-Signature` header — an `HMAC-SHA256` of the raw request body keyed with the Bearer token. This prevents both unauthorized submissions and replay/tampering attacks. Requests failing either check are rejected with 401.
- Decrypted cookie data is never written to disk. `cookie-jar use` streams to stdout and `cookie-jar tui` keeps the preview in memory only. `cookie-jar export` is the explicit opt-in to write to disk.
- Process substitution (`--cookies <(cookie-jar use 1)`) is intentionally used over a temporary file, even on tmpfs/RAM. A temp file — even in RAM — has a lifetime window during which any process running as your user could read it. With process substitution, decrypted cookies exist only as a kernel pipe for the exact duration of the yt-dlp command. The moment it finishes, they're gone. No timer, no cleanup, no race window. On Windows where process substitution isn't available, `cookie-jar export` is the explicit fallback.
- The listener binds to `127.0.0.1:38192` only — not accessible from outside your machine.
- For scripts, prefer the interactive prompt or `read -rs COOKIE_JAR_PASSWORD && export COOKIE_JAR_PASSWORD` over `--password`. The env var is visible in `ps auxe` (to your own user and root only), while `--password` appears in `ps aux` to all users on the machine. The interactive prompt is visible nowhere.

---

## Data locations

Determined by the OS via the `directories` crate (`ProjectDirs`):

| OS | Path |
|---|---|
| Linux | `~/.config/CookieJar/` |
| macOS | `~/Library/Application Support/com.rubait.CookieJar/` |
| Windows | `%APPDATA%\rubait\CookieJar\config\` |

Files: `config.json` (public key + encrypted private key + listener token) and `jar.db` (SQLite).

---

## Contributing

Bug reports and PRs are welcome. For larger changes, open an issue first to discuss.

- Keep the no-external-runtime philosophy (no Node, no Python deps for the CLI)
- Run `cargo clippy` and `cargo fmt` before submitting

## License

MIT
