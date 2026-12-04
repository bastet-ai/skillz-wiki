# Agent, Git, sandbox, and local-execution boundary batch

**Signal:** GitHub Security Advisories REST fallback surfaced a fresh **2026-05-07** batch where local files, Git checkout behavior, sandbox filters, CLI arguments, and agent/tool boundaries crossed into code execution or secret exposure.

## Advisories covered

- **gix-fs symlink worktree escape**, [GHSA-f89h-2fjh-2r9q](https://github.com/advisories/GHSA-f89h-2fjh-2r9q): prefix reuse during checkout can follow symlinks outside the intended worktree.
- **Playwright Capture local-file/internal-network access**, [GHSA-687h-xw6f-q2qw](https://github.com/advisories/GHSA-687h-xw6f-q2qw): page capture tooling can become an SSRF/LFI bridge unless file and network capabilities are constrained.
- **mcp-server-semgrep command injection**, [GHSA-86hp-qxqp-w9wv](https://github.com/advisories/GHSA-86hp-qxqp-w9wv): tool arguments crossing into shell execution need structured argv and allowlists.
- **Lupa sandbox escape and RCE**, [GHSA-69v7-xpr6-6gjm](https://github.com/advisories/GHSA-69v7-xpr6-6gjm): incomplete `attribute_filter` enforcement across `getattr`/`setattr` can expose host capabilities.
- **Vercel CLI argument disclosure**, [GHSA-pgf8-2hgj-grqg](https://github.com/advisories/GHSA-pgf8-2hgj-grqg): non-interactive helper output can leak secrets passed on command lines.
- **OpenClaw host execution and environment boundary issues**, [GHSA-42mx-vp8m-j7qh](https://github.com/advisories/GHSA-42mx-vp8m-j7qh), [GHSA-3qpv-xf3v-mm45](https://github.com/advisories/GHSA-3qpv-xf3v-mm45), [GHSA-m866-6qv5-p2fg](https://github.com/advisories/GHSA-m866-6qv5-p2fg): sandbox mirror mode, workspace `.env`, and unblocked host env variables can convert untrusted project files into host hook execution.
- **Axonflow OpenClaw cache and credential-file hardening**, [GHSA-cqmh-pcgr-q42f](https://github.com/advisories/GHSA-cqmh-pcgr-q42f): plugin caches and credential files need strict ownership and permissions.

## Why this is durable

Agent and developer tools routinely cross from untrusted repository content into privileged host actions. The durable control is not “trust the workspace”; it is to keep checkout, capture, sandbox, CLI, and environment inputs from becoming executable host policy.

## Immediate triage

1. Patch affected Git, capture, MCP, sandbox, CLI, and OpenClaw components.
2. Rebuild any workspace that processed untrusted repositories with vulnerable checkout or mirror/hook behavior.
3. Search logs and shells for secrets supplied as CLI arguments; rotate any exposed tokens.
4. Deny `file://`, loopback, link-local, cloud metadata, and internal CIDR fetches in capture tools unless explicitly scoped.
5. Confirm host env allowlists block hook roots, Git templates, cloud config files, and package-manager config injection.

## Durable controls

- Use structured argv and no-shell execution for tool adapters; maintain positive command and flag allowlists.
- Resolve symlinks after every filesystem step and prove the final path remains inside the intended root.
- Run browser/capture and sandboxed language runtimes with network, filesystem, and process capabilities disabled by default.
- Keep project `.env`, hooks, templates, and package-manager config out of privileged host startup paths.

## December 4 03:1xZ follow-up: NGINX Unit setup-unit helper, process-title text reaches `eval` unvalidated (CVE-2026-144468 / [GHSA-8jhr-f77v-489f](https://github.com/advisories/GHSA-8jhr-f77v-489f), high, NGINX Unit 1.29.0-1.35.0 and FreeUnit before 1.37.2)

NGINX Unit's `tools/setup-unit` helper takes the `unitd` command line from the bracketed text in the title of any process whose `ps` output contains `unit: main`, without checking who owns that process. `unit_sock_find()` and `unit_ctl_welcome()` run that text as a command, and from 1.31.0 `unit_restart()` passes it to `eval`. A local unprivileged user can start a process titled like the unitd main process, so that an administrator who runs `setup-unit` as root (for example `setup-unit ctl` without `-s`, `sock find`, or `restart`) executes a program or shell commands chosen by the attacker as root.

Operator rules:

1. **Process-title text is a standing untrusted-input channel.** Any tool that reads `ps`/`top` output and interpolates a field into a shell command or `eval` (setup-unit, init scripts, service managers, health-check wrappers) is a candidate. Grep for `ps`, `ps aux`, `ps -ef`, `pgrep`, `top`, and `/proc/<pid>/cmdline` reads in the codebase and ask what the parsed text reaches.
2. **The owner check is the missing gate.** The advisory's primitive is a `ps`-derived string that is never checked against the expected owner or PID. Battery: start a process with a title like the unitd main process, run the helper as root, and observe the command executed as root.
3. **The blast radius is root.** The helper runs as root and executes attacker-chosen text as root; the impact is a root shell or root-owned file write, not a low-privilege read.
4. Validation: your own lab NGINX Unit instance or a disposable process with a crafted title; never target production unitd processes.

## December 4 03:1xZ follow-up: Knot DNS self_key() symlink hijack, auto-generated private key file created without O_NOFOLLOW (CVE-2026-144473 / [GHSA-5j8m-x5fx-gmgw](https://github.com/advisories/GHSA-5j8m-x5fx-gmgw), high, Knot DNS 3.4.1 before 3.5.9 and 3.6.x before 3.6.1)

Knot DNS's self_key() in src/libknot/quic/tls_common.c, when QUIC or TLS is enabled without a configured certificate, creates the auto-generated private key file in the KASP database directory with open() without O_NOFOLLOW or O_EXCL and then changes its owner to the configured server user with fchown(). Local attackers who can write to the KASP database directory, such as the knot service account, can place a dangling symbolic link at the key path so that knotd, when started as root before it drops privileges, creates a file at an arbitrary location owned by the knot user, leading to privilege escalation to root.

Operator rules:

1. **Auto-generated key files are a standing symlink-hijack primitive.** The advisory's primitive is a key file created without O_NOFOLLOW; the fix presumably adds O_NOFOLLOW or O_EXCL. Battery: place a dangling symbolic link at the key path, start knotd as root, and confirm the file is created at the symlink target.
2. **The precondition is the KASP database directory.** The advisory's primitive is a local attacker who can write to the KASP database directory; the fix presumably adds O_NOFOLLOW or O_EXCL. On authorized engagements, enumerate which KASP database directories are writable by the knot service account.
3. **The blast radius is root.** The advisory's primitive is a file created at an arbitrary location owned by the knot user; the fix presumably adds O_NOFOLLOW or O_EXCL. Battery: place a dangling symbolic link at the key path, start knotd as root, and confirm the file is created at the symlink target.
4. Validation: lab Knot DNS instance, synthetic dangling symlink, no production data.

## December 4 03:1xZ follow-up: TP-Link Deco BE68 v1 OS command injection in internal management API (CVE-2026-85785 / [GHSA-2cw8-94r4-rmwc](https://github.com/advisories/GHSA-2cw8-94r4-rmwc), high, TP-Link Deco BE68 v1)

An OS command injection vulnerability in the internal management API of TP-Link Deco BE68 v1 allows an adjacent, authenticated attacker with administrative privileges to execute arbitrary shell commands as root by sending specially crafted requests. Exploitation requires LAN access and valid credentials for the device management interface.

Operator rules:

1. **Internal management APIs are a standing command-injection primitive.** The advisory's primitive is an authenticated attacker with administrative privileges who sends specially crafted requests; the fix presumably validates the request. Battery: send specially crafted requests to the internal management API; confirm the command executes as root.
2. **The precondition is LAN access and valid credentials.** The advisory's primitive is an adjacent, authenticated attacker with administrative privileges; the fix presumably validates the request. On authorized engagements, enumerate which internal management APIs are in scope and which credentials are valid.
3. **The blast radius is root.** The advisory's primitive is an authenticated attacker with administrative privileges who executes arbitrary shell commands as root; the fix presumably validates the request. Battery: send specially crafted requests to the internal management API; confirm the command executes as root.
4. Validation: lab TP-Link Deco BE68 v1 instance, synthetic requests, no production data.
