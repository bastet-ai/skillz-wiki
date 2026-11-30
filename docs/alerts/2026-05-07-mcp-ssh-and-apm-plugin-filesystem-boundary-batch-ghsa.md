# MCP SSH and APM plugin filesystem-boundary batch

**Sources:** GHSA-j7h9-2jh7-g967, GHSA-xhrw-5qxx-jpwr / CVE-2026-44641

## Why this matters

Two new agent-tooling advisories turn convenience filesystem features into host-file authority:

- `mcp-ssh-tool <= 2.1.0` has insufficient transfer path authorization, incomplete canonicalization/segment-boundary checks for deny-prefix policy, and non-constant-time bearer token comparison for HTTP transport.
- Microsoft `apm-cli <= 0.8.11` trusts marketplace plugin manifest paths (`agents`, `skills`, `commands`, and directory-form `hooks`) without proving they stay under the plugin root. A malicious plugin can use absolute paths or `../` traversal to copy arbitrary readable host files during `apm install`; fixed in `0.8.12`.

The common failure is treating agent/plugin metadata as benign project content. In practice, MCP transfer paths and plugin manifests are control-plane inputs that can cross from a downloaded package into the operator's local filesystem.

## Operator triage

1. Upgrade `mcp-ssh-tool` to `2.1.1+` and Microsoft `apm-cli` to `0.8.12+` anywhere they are used by developers, CI runners, or agent workbenches.
2. Review recently installed APM plugins for manifest entries containing absolute paths, `..`, symlinks, or component paths outside the downloaded plugin directory.
3. Inspect `.apm/`, `.github/prompts/`, copied command/skill/agent directories, and project prompt folders for unexpected files sourced from the local host.
4. For MCP SSH deployments, avoid exposing HTTP transport beyond loopback unless it sits behind a real auth gateway; rotate bearer tokens if the endpoint was reachable over a network.
5. Re-check transfer allow/deny policies with decoded, canonicalized, symlink-resolved paths rather than string-prefix comparisons.

## Hunt prompts

- `apm install` runs against untrusted or newly published marketplace plugins immediately before sensitive project files appear under `.apm/` or `.github/prompts/`.
- Plugin manifests with path values beginning `/`, `~`, drive letters, URL-like prefixes, or repeated `../` segments.
- MCP SSH transfer requests touching dotfiles, SSH material, token stores, shell history, cloud credentials, or workspace `.env` files.
- HTTP MCP auth attempts with many near-miss bearer-token values, especially against public or reverse-proxied transports.

## Durable controls

- Resolve plugin and transfer paths with a final canonical path check against an allowlisted root after symlink resolution; deny on ambiguity or decode errors.
- Use positive allowlists for plugin component locations instead of deny-prefix rules.
- Install agent plugins in disposable, secret-free sandboxes before copying anything into a trusted repository.
- Treat prompt, skill, hook, and command files as executable supply-chain inputs; review diffs before activation.
- Compare bearer tokens with constant-time primitives and prefer short-lived scoped tokens over reusable global secrets.

## November 30 follow-up: mcp-ssh-manager, the shell-quote coverage gap (Nov 30 GHSA train)

Source: GitHub Security Advisories published 2026-11-30 (fixed 3.6.7 / 3.8.5). Two advisories, one target library, one durable target class: **any MCP server that builds shell commands from tool arguments**, especially the `ssh_db_*` and `ssh_backup_*` tools in `mcp-ssh-manager`.

- **Database helpers shell-quote coverage gap** ([GHSA-4jx9-2fwj-pg4j](https://github.com/advisories/GHSA-4jx9-2fwj-pg4j), CVE-2026-77383, high, fixed 3.6.7): every `ssh_db_*` tool argument (`database`, `table`, `collection`, output/input file paths, and the `user` / `host` / `port` / `password` connection fields) arrives from tool-call parameters and was interpolated directly into a shell-evaluated command string in `src/database-manager.js`. A caller able to invoke a database tool with a crafted value (`$(...)`, backticks, `; cmd`, `| cmd`, `&& cmd`, bare `> file`) achieves arbitrary command execution on the configured SSH target, under the account the MCP server uses. The strongest path is `ssh_db_list`: it is documented and classified as read-only, so it remained allowed in the `readonly` and `restricted` per-server security modes while still reaching an injectable builder, bypassing the boundary those modes are meant to enforce. The earlier v3.6.5 fix (#44) only hardened `ssh_db_query`'s query *text* via a single-quoted heredoc; the list/dump/import/restore builders and the query builders' connection flags were not covered. Operator rules: (1) **the `readonly`/`restricted` mode is a classification, not a security boundary**; enumerate every tool that is documented as read-only and check whether it reaches an injectable builder; (2) **the fix is per-builder, not per-tool**; enumerate every builder in the file and diff `shellQuote()` coverage across them.
- **Backup subsystem shell-quote coverage gap** ([GHSA-qwwm-vrm9-4mw8](https://github.com/advisories/GHSA-qwwm-vrm9-4mw8), CVE-2026-129995, high, fixed 3.8.5): `src/backup-manager.js` builds shell command strings for the `ssh_backup_*` tools by concatenating caller-controlled tool arguments (`database`, `dbUser`, `dbPassword`, `dbHost`, `backupDir`, `paths`, `exclude`, ...) directly into the string with no shell escaping. The resulting string is passed to `ssh.execCommand()`, which runs it through the remote server's login shell. An argument that contains shell metacharacters (`;`, `$(...)`, backticks, `|`) therefore executes arbitrary commands on the target server. This is the same vulnerability class that was fixed for the database helpers in CVE-2026-77383 / GHSA-4jx9-2fwj-pg4j; that fix added a centralized `shellQuote()` and was applied to `src/database-manager.js` only. The parallel builders in `src/backup-manager.js` were not covered and remain vulnerable in the current release, v3.8.0. Operator rules: (1) **the fix is per-file, not per-class**; enumerate every file that builds shell commands from tool arguments and diff `shellQuote()` coverage across them; (2) **the `ssh_backup_*` tools are the sibling of the `ssh_db_*` tools**; the same caller-authority battery applies.

Validation stays bounded: disposable SSH targets with inert marker commands, never production databases, never real credentials. The reusable sweep rules, per-builder shell-quote coverage audit, per-file shell-quote coverage audit, and the read-only-classification battery extend this page's MCP-tooling trust boundary to the shell-quote coverage gap.
