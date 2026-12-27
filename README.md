# 🍪 Cookie Master

**Capture browser cookies without ever storing or transporting them in plaintext** — the extension encrypts them with your [age](https://age-encryption.org/) public key inside the browser, a local Rust CLI (`cookie-jar`) stores only ciphertext, and decryption happens on demand, in memory, streamed to tools like `yt-dlp`, `gallery-dl`, or `curl`. For power users who need their own logged-in cookies outside the browser and refuse to keep a plaintext `cookies.txt` around.

**Status:** personal project, usable today — latest release [v0.1.0](https://github.com/snowfox-rubait/cookie-master/releases) (CLI binaries + extension zips + Windows installer), extension version 0.2.0, MIT licensed. No telemetry, no accounts, no server: everything runs on your machine. Expect rough edges; bug reports welcome (see [CONTRIBUTING.md](CONTRIBUTING.md)).

> **Never share real cookies, age private keys/identities, auth tokens, passwords, or encrypted bundles** — not in issues, PRs, screenshots, or chat. Anyone with your cookies has your sessions. Use dummy data (`example.com`, throwaway keys) for reports and demos.

## The Cookie Master ecosystem

Three repos, one idea: **cookies are encrypted with [age](https://age-encryption.org/) inside the browser, before they leave it** — everything downstream only ever handles ciphertext, and decryption happens on demand, in memory.

| Repo | What it does | Use it when |
|---|---|---|
| [cookie-master](https://github.com/snowfox-rubait/cookie-master) | Desktop version: extension encrypts and sends to a local `cookie-jar` listener (127.0.0.1 only); Rust CLI + TUI decrypts on demand to stdout | You want cookies on your own machine for `yt-dlp`, `gallery-dl`, `curl` |
| [cookie-master-bot](https://github.com/snowfox-rubait/cookie-master-bot) | Bot/headless version: extension downloads an age-encrypted bundle file; `cookie-jar import` stores ciphertext; no listener, no TUI | Cookies must travel over an untrusted channel (e.g. Telegram) to a server/bot |
| [yt-dlp-cookie-master](https://github.com/snowfox-rubait/yt-dlp-cookie-master) | yt-dlp plugin that calls `cookie-jar use` and injects decrypted cookies into yt-dlp in memory | You use yt-dlp and don't want a plaintext `cookies.txt` or process-substitution wrappers |

## Quickstart

```bash
# 1. Get cookie-jar: download a binary from the latest release, use install.sh,
#    or build from source (Rust 1.75+):
git clone https://github.com/snowfox-rubait/cookie-master
cd cookie-master/cookie-jar && cargo build --release
# binary at ./target/release/cookie-jar

# 2. Initialize (sets master password, generates age keypair + listener token)
cookie-jar init
cookie-jar token    # paste into extension Settings (the only pairing step)

# 3. Load the extension unpacked:
#    Chrome/Chromium: chrome://extensions/ -> Developer mode -> Load unpacked -> cookie-grabber/
#    Firefox: about:debugging#/runtime/this-firefox -> Load Temporary Add-on -> a file in cookie-grabber-firefox/

# 4. Start the listener, visit a site, open the extension, click Send
cookie-jar listen
cookie-jar list

# 5. Use cookies without a plaintext file on disk
yt-dlp --cookies <(cookie-jar use 1) "https://www.youtube.com/watch?v=..."
```

Full setup, usage, TUI keys, and security notes are below.

## Screenshots / demo

Captured with a throwaway profile and jar, dummy data only — no real
cookies, keys, tokens, or sessions. Regenerate with
`python3 -u scripts/capture_demo.py`.

![Cookie Master popup Cookies tab showing one dummy cookie for example.com in Netscape format, with Copy and Send to Jar buttons](docs/images/popup.png)

![Cookie Master popup Settings tab with blank public key and auth token fields, Default profile name and listener port 38192](docs/images/popup-settings.png)

![cookie-jar list terminal output showing one dummy profile: ID 1, example.com, Default](docs/images/cookie-jar-list.png)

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

# 2. Print your auth token (also shown during init)
cookie-jar token

# 3. Paste it into the extension → Settings tab ("Auth Token").
#    That is the whole pairing: with the token, the extension fetches
#    the public key from the listener itself (authenticated POST
#    /pubkey) and caches it. Pasting the key by hand
#    (`cookie-jar pubkey`) still works as a fallback.

# 4. Start the local listener
cookie-jar listen

# 5. Visit a site in the browser, open the extension, click Send
#    Cookies are encrypted in-browser and sent to the listener

# 6. Verify they were stored
cookie-jar list
```

Each extension install has its own random ID, made on first use and kept in that browser profile's extension storage. Sending cookies again for the same site from the same install **updates** that install's row in place. Two installs that both keep the profile name `Default` (two browser profiles, Chrome and Firefox, or two machines sharing one jar) get **separate rows**, so neither overwrites the other. `cookie-jar list` tells them apart with the first 8 characters of the ID, e.g. `Default [1a2b3c4d]`. Select rows by their numeric ID.

- The first install that saves a site/profile pair which was stored before install IDs existed takes over that row, keeping its numeric ID. Any other install then gets a row of its own.
- An older extension that sends no ID keeps the old behaviour: one row per `(site, profile)` among rows that have no ID. A newer extension sending to an older `cookie-jar` also saves the old way, because the older jar ignores the ID.
- Reinstalling the extension or clearing its storage creates a new ID. The next save then makes a new row, and the old row stays until you `cookie-jar delete <id>` it.
- The ID only tells installs apart. It is not a credential: saves are still authenticated by the bearer token and HMAC signature.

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
cookie-jar rotate                  # rotate the age keypair (see below)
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

### Key rotation

```bash
# stop `cookie-jar listen` first, then:
cookie-jar rotate     # prompts for the master password
cookie-jar listen     # restart; the extension fetches the new key itself
```

`rotate` generates a fresh age keypair and re-encrypts every stored entry
from the old key to the new one. Entries encrypted to a retired key would
be undecryptable, so rotation is a migration, never a bare key swap:

- Every row records the `key_id` it was encrypted to (a short hash of the
  public key; pre-rotation rows have none and are migrated like the rest).
  The listener rejects a save naming any other key — including an old
  extension that sends no `key_id` — instead of storing ciphertext nobody
  can decrypt. Update the extension and `cookie-jar` together.
- Crash safety: the incoming identity is first written to the config as
  `pending_rotation` (config writes are atomic: temp file, fsync, rename),
  all entries are re-encrypted in memory (any entry that does not decrypt
  with the current key aborts the rotation before anything changes), then
  one SQLite transaction swaps every row. A crash before that commit
  leaves the old key fully in charge; a crash after it leaves rows on the
  new key with the new identity still in `pending_rotation`, and simply
  re-running `cookie-jar rotate` finishes the job. The listener refuses
  to start while a rotation is pending, so no save can slip in between.
  Only after the swap is the old identity retired.
- Changing the master password is not rotation (and is not a command
  yet): it would only re-wrap the same identity.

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

Files: `config.json` (public key + encrypted private key + listener token, plus rotation state while a rotation is in flight) and `jar.db` (SQLite).

---

## Contributing

Bug reports and PRs are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) for dev setup, tests, and the security rules (never attach real cookies/keys/tokens). For larger changes, open an issue first to discuss. Security reports: [SECURITY.md](SECURITY.md).

## License

MIT
