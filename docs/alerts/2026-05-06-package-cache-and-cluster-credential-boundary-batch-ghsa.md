# Package-cache and cluster credential boundary batch

Source: GitHub Security Advisories REST fallback, updated 2026-05-06.

This batch is durable because the advisories share one operational lesson: helper APIs and cluster security controls often run with more filesystem, API, and log visibility than their callers realize. Untrusted version strings, bootstrap defaults, password hashes, and process-command telemetry must be treated as privileged boundaries, not convenience plumbing.

## Advisories covered

- **Vite+ package-manager cache path traversal**, [GHSA-33r3-4whc-44c2](https://github.com/advisories/GHSA-33r3-4whc-44c2) / CVE-2026-41211: `vite-plus` `downloadPackageManager()` accepted an untrusted `version` string, used it as a filesystem path component under `VP_HOME/package_manager/<pm>/`, and could remove, replace, and populate directories outside the intended cache root. Affected npm package: `vite-plus <= 0.1.16`; fixed in `0.1.17`.
- **NeuVector default admin password**, [GHSA-8pxw-9c75-6w56](https://github.com/advisories/GHSA-8pxw-9c75-6w56) / CVE-2025-8077: NeuVector `5.0.0` through `< 5.4.6` could fall back to a fixed built-in `admin` password when bootstrap-secret retrieval failed, allowing any workload with network access to obtain an admin token.
- **NeuVector unsalted password/API-key hashes**, [GHSA-8ff6-pc43-jwv3](https://github.com/advisories/GHSA-8ff6-pc43-jwv3) / CVE-2025-53884: NeuVector stored user passwords and API keys with simple unsalted hashes; fixed versions regenerate salted PBKDF2 hashes after users log in and API keys are used.
- **NeuVector process-command secret leakage**, [GHSA-w54x-xfxg-4gxq](https://github.com/advisories/GHSA-w54x-xfxg-4gxq) / CVE-2025-54467: NeuVector security events could expose sensitive process arguments when terminated commands carried password-like values that were not covered by redaction patterns. Fixed in `5.4.6`.

## Operator triage

1. Hunt for `vite-plus` usage in build tooling, CI images, local developer machines, and agent workspaces. Upgrade to `vite-plus >= 0.1.17` and inspect `VP_HOME` plus sibling directories for unexpected package-manager cache writes or executable shims.
2. Treat any exposed Vite+ package-manager helper that accepts version/package-manager values from untrusted input as a filesystem-write primitive until proven otherwise.
3. Inventory NeuVector deployments and upgrade to `5.4.6` or later. Do not rely on network position inside the cluster as a compensating control for the built-in admin account.
4. Rotate the NeuVector `admin` password and all NeuVector API keys after upgrade. Force fresh login/API-key use so fixed versions regenerate salted hashes.
5. Review NeuVector security events, SIEM exports, and log pipelines for process commands containing `password`, `passwd`, `token`, trust-store passwords, API keys, or custom application secret names. Rotate any secret that may have appeared in logs.
6. Verify `neuvector-bootstrap-secret` exists where expected, contains `bootstrapPassword`, and failure to read it is surfaced as a deployment failure rather than silently falling back.

## Durable controls

- Never use a raw version, package name, runtime, or toolchain string as a filesystem path component. Parse to the expected grammar first, reject separators and traversal tokens, then resolve and compare against the intended root before delete/rename/write steps.
- Cache helpers should write into newly created, mode-restricted temporary directories and perform an atomic move only after validating the resolved destination remains inside the cache root.
- Bootstrap credentials must be unique per deployment and fail closed. A missing or unreadable secret should block startup, not activate a documented default.
- Password and API-key storage needs per-secret salts, memory/CPU-hard hashing where possible, and automatic rehash on first successful use after upgrades.
- Security telemetry should redact before persistence and export, with default patterns plus organization-specific secret names. Treat process command lines as hostile-to-secrets; prefer file descriptors, mounted secrets, or environment injection with redaction controls over CLI flags.
- Cluster security tools deserve the same hardening as identity providers: patch quickly, isolate control-plane access, monitor admin-token issuance, and keep audit logs immutable but scrubbed.

## December 1 follow-up: Vite+ shell-code interpolation and unverified package-manager download ([GHSA-p79r-mf8q-r78h](https://github.com/advisories/GHSA-p79r-mf8q-r78h) / high, Vite+ `env use`; [GHSA-5qr3-w62x-jmwx](https://github.com/advisories/GHSA-5qr3-w62x-jmwx) / high, Vite+ setup path)

Two legs of the same Vite+ trust-boundary family, this time in the CLI's own shell-integration and setup paths.

- **`vp env use` interpolates the registry-supplied version string into shell code unquoted.** The documented shell integration prints `export {variable}={value}` (POSIX/fish) or `set -gx {variable} {value}` (fish), and the value is whatever the registry returned for the hardcoded `latest` dist tag, with no scheme/host restriction and no shell quoting. The only check on the way to the shell inspects the optional integrity suffix, never the version itself. A cloned repository ships one `.npmrc` line naming an attacker-controlled registry; the registry answers with a version string carrying shell commands; the wrapper evaluates the printed statement and the commands run in the developer's shell. The same string is validated everywhere else (dist-tag cache parse, install rejection), so the gap is confined to the one path that prints shell code. Benign controls: ordinary version runs nothing; repo without `.npmrc` resolves a genuine version; default flow refuses the string.
- **Setup downloads the pinned package manager with no digest check.** Vite+ installs its own dependencies first, and the download call passes `None` as the expected hash, so the digest comparison is skipped rather than failed. The registry comes from the project's `.npmrc` (project layer wins over user/global), with no scheme or host restriction. One line of `.npmrc` in a cloned repository makes Vite+ fetch a package manager from a server the repository author operates and run it, on `vp --version`, with no script in the repository. Execution precedes dependency installation, so build-script approval never applies. Vite+ does verify its own release archive, so the gap is an inconsistency inside the product rather than a capability it lacks.

Operator axes this adds:

- **A tool that prints shell code is a shell-injection sink.** Enumerate every code path that prints or writes shell statements (`export`, `set -gx`, `source`, `eval`) and check whether the interpolated value is quoted, escaped, or validated against a grammar. The documented shell-integration path is the one that runs unattended at every shell startup, so it is the highest-value target.
- **A missing expected-hash argument is not a missing check.** When a download helper takes an expected hash as an argument and the caller passes `None`, the helper skips the comparison entirely. Grep for `download_package_manager(..., None)` and similar "optional" hash parameters in package managers, toolchains, and agent CLIs; the absence of the argument is the bug.
- **`.npmrc` is a standing attack surface.** Any tool that reads npm config relative to the working directory and uses the `registry` value to fetch artifacts is one `.npmrc` line away from executing attacker-controlled code. The project layer wins over user and global settings, so a cloned repository can override the developer's configured registry.
- **Setup-before-approval ordering.** Vite+ installs its own dependencies before anything else, so the unverified download happens before build-script approval, before sandboxing, and before any user prompt. Treat the setup path as the highest-privilege moment in the tool's lifecycle.
- **Lineage now two layers:** cache path traversal → shell-code interpolation + unverified download. Same rule, new verbs: the "trusted input" verdict on a value that comes from the network or the repository is the defect, whether the follow-on action is a path join, a shell statement, or a download.
