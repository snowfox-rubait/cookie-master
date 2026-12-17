# Contributing to Cookie Master

Thanks for helping. This is a small, security-sensitive personal project; the
bar for changes is "keeps the security model intact and is verified".

> **Never share real cookies, age private keys/identities, auth tokens, passwords, or encrypted bundles** — not in issues, PRs, screenshots, or chat. Anyone with your cookies has your sessions. Use dummy data (`example.com`, throwaway keys) for reports and demos.

## Layout

- `cookie-jar/` — Rust CLI + TUI + local listener (axum, rusqlite, age, ratatui)
- `cookie-grabber/` — Chrome/Chromium extension (Manifest V3, plain JS, no build step)
- `cookie-grabber-firefox/` — Firefox extension (Manifest V2, plain JS, no build step)
- `install.sh` / `uninstall.sh` / `installer.nsi` — installers
- `.github/workflows/release.yml` — tag-triggered (`v*`) release builds
- `.github/workflows/ci.yml` — `cargo test` on push/PR

## Dev setup

Requires Rust 1.75+ (SQLite is bundled; no other system deps, no Node/Python
runtime for the CLI — keep it that way).

```bash
git clone https://github.com/snowfox-rubait/cookie-master
cd cookie-master/cookie-jar
cargo build
cargo test
```

Load the extension unpacked as described in the README
(`chrome://extensions/` or `about:debugging#/runtime/this-firefox`), run
`cookie-jar init` with a **throwaway** password/config for development, paste
the dev pubkey/token into the extension, and `cookie-jar listen`.

## Before submitting a PR

- `cargo test` passes in `cookie-jar/` (CI runs this).
- Run `cargo fmt` and `cargo clippy` on code you touched. Note: the existing
  tree is not fully fmt/clippy-clean, so format your changes without
  reformatting unrelated files in the same PR.
- Extension changes: test in a real browser with a dummy site/profile and say
  which browser/version you used.
- Larger changes: open an issue first to discuss.
- Never include real cookies/keys/tokens/bundles in code, fixtures, logs, or
  screenshots. Tests use synthetic data only.

## Security disclosure

See [SECURITY.md](SECURITY.md). Do not file exploitable details — or any real
credentials — in a public issue.
