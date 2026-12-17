# Security Policy

This project handles browser session cookies, so security reports are taken seriously — and must be handled carefully.

## Reporting a vulnerability

- Preferred: use GitHub's private vulnerability reporting for this repository
  (Security tab -> "Report a vulnerability") if it is available.
- Otherwise, open a regular issue that says only that you have a security
  report and asks for a private channel. **Do not put the details, and never
  any real cookies/keys/tokens/bundles, in a public issue.**

## Rules for reports and reproductions

- Never attach real cookies, age private keys/identities, auth tokens,
  passwords, or encrypted cookie bundles — to issues, PRs, or reports.
- Reproduce with dummy data: a throwaway age keypair, an `example.com`
  profile, fake cookie values.
- If you believe your own cookies or keys were exposed anywhere, treat the
  sessions as compromised: log out / revoke sessions on the affected sites
  and rotate the jar keypair (`cookie-jar init` on a fresh config).

## Scope

In scope: the extension, `cookie-jar`, bundle format/validation, listener
auth, and release/install integrity for
[snowfox-rubait/cookie-master](https://github.com/snowfox-rubait/cookie-master).
Out of scope: vulnerabilities in upstream dependencies (report those
upstream too), and sites' own session policies.
