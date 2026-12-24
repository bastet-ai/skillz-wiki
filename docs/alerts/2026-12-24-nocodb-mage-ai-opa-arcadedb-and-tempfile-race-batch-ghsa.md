# NocoDB, Mage AI, OPA, ArcadeDB batch (7 GHSAs): revoked-credential reuse across token paths

**Wave in one line:** NocoDB accepts revoked OAuth access tokens as first-party sessions and never clears reset-password links after a password change; ArcadeDB keeps serving revoked users on already-open wire connections; Mage AI event handlers skip the login check the rest of the API enforces; and four local-file items (CodexBar installer TOCTOU, OPA OCI store symlink, nnn plugins) share one predictable-path family.

## NocoDB revoked-token and stale-reset-link wave

- **GHSA-5c8g-mjc2-7gwq** (CVE-2026-12581, medium): NocoDB before 2026.10.1 lets holders of revoked OAuth access tokens authenticate as first-party sessions by presenting them through the session header, bypassing revocation, client-existence, route-allowlist, and granted_resources scope checks (profile modification, storage upload, global sign-out). Different token path, different checks: test every credential type against every accepted credential slot (header, cookie, body, query), not just the slot the token was issued for.
- **GHSA-h69v-x24m-7vv8** (high): NocoDB before 2026.04.1 does not clear reset_password_token and reset_password_expires on password change, so prior reset links stay live and a holder of an old mailbox can regain the account. Audit lifecycle transitions that forget to invalidate sibling credentials (sessions, reset tokens, API keys, refresh tokens) on password change, role change, and account disable.

## ArcadeDB stale-session revocation

- **GHSA-v25h-f6ww-7597** (high): ArcadeDB before 26.10.2 keeps serving deleted or demoted users on already-open Postgres, Bolt, MongoDB, or Redis connections, because executors retain a stale ServerSecurityUser. Revocation that only blocks new logins leaves live connections as a back door. Map every wire protocol a database accepts and test revocation on an established session, not just a fresh connect.

## Mage AI handler-parity auth bypass

- **GHSA-m6vh-4g3p-pq38** (medium): Mage AI through 0.9.81 event handlers in server/api/events.py skip the BaseApiHandler login check even when REQUIRE_USER_AUTHENTICATION is enabled, letting unauthenticated callers start pipelines, manage event matchers, and read schedule tokens and trigger variables. Grep every route handler for whether it calls the framework auth gate, not just whether a gate exists somewhere in the codebase.

## Local file-handling batch

- **GHSA-gg57-wg6f-c8vg** (high): CodexBar before 0.32.0 installer writes a privileged shell payload to an mktemp file and executes it via bash under an admin prompt, but a same-user local process can rewrite the file before approval (CWE-362/CWE-377). The window between file write and privileged execution is the vulnerability; check for create-then-exec sequences with any delay (prompts, downloads, callbacks) in between.
- **GHSA-qvmg-x68q-6ccv** (medium): Open Policy Agent before 1.20.0 uses a fixed OCI store path when persistence_directory is unset, so a local attacker can pre-create opa/oci with index.json or oci-layout symlinks that OPA overwrites with OCI JSON at its privilege level (CWE-377/CWE-379). Fixed paths under shared tmp with symlink-following writes are a standing local check.
- **GHSA-p7pp-h3gc-2v7m** (medium): nnn through 5.3 pdfread and nuke plugins use predictable name- or PID-derived paths in /tmp, letting a local attacker pre-create a symlink so the plugin truncates and overwrites a file the victim can write. PID- or name-derived temp paths in plugin code are worth a grep during local privilege assessments.

**Validation notes:** NocoDB/ArcadeDB checks use two accounts and only read/modify synthetic test data. Temp-file checks are lab-only with marker files. CodexBar validation uses a disposable user and inert marker commands.
