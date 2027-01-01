# LiteSpeed wave (1 GHSA): CGI stderr inherits root-opened file authority

**Wave in one line:** Tenant-controlled CGI stderr routing can become a privileged file-write capability when a launcher opens the destination before changing identity and passes that descriptor to the tenant process.

## Signal and evidence boundary

[GHSA-g2wg-f9qp-q764 / CVE-2026-163990](https://github.com/advisories/GHSA-g2wg-f9qp-q764) reports privilege escalation in LiteSpeed Web Server Enterprise before 6.3.7 and OpenLiteSpeed before 1.9.3. The reported prerequisites are a tenant who can change virtual-host `.htaccess` configuration and execute CGI scripts. This is a shared-hosting privilege boundary, not an unauthenticated HTTP RCE claim.

The global advisory was published January 1, 2027. The [OpenLiteSpeed 1.9.3 release](https://github.com/litespeedtech/openlitespeed/releases/tag/v1.9.3) predates that ingestion. Its API metadata reports publication on September 30, 2026, but creation/update and the inspected tag endpoint extend into October 6. Do not use the ingestion date as a patch date or assume that a release label alone identifies deployed bytes.

Source review compared the [1.9.2 launcher](https://github.com/litespeedtech/openlitespeed/blob/v1.9.2/src/extensions/cgi/lscgid.cpp) with the [inspected 1.9.3 snapshot](https://github.com/litespeedtech/openlitespeed/blob/edbe7f7db12577e905291955a6d416200942fb8b/src/extensions/cgi/lscgid.cpp):

- The old environment parser consumes `LS_STDERR_LOG` into `m_stderrPath`.
- `execute_cgi()` calls `fixStderrLogPermission()` before the later privilege-changing helper. The old function rejects a symlink, but a different-owner existing target enters an append-mode `open()` followed by `dup2()` onto fd 2.
- That branch clears `m_stderrPath`, so the later post-drop stderr setup is not a replacement authorization check for the inherited descriptor.
- The inspected fixed snapshot removes that pre-drop helper. Its stderr setup distinguishes the server's cached default log from other paths, with other-path opening conditional on a non-root effective identity.

These are static source observations. No vulnerable server, root-owned target write, tenant takeover, or root command execution was exercised for this page. Enterprise environment override behavior and exact deployed configuration still require separate evidence.

## Inputs and prerequisites

Use an expressly authorized disposable hosting VM or an instrumented launcher harness. Record:

- Product edition, package/build identity, launcher source revision and effective launch identity.
- A disposable vhost, tenant UID/GID, CGI enablement and allowed per-directory directives.
- An inert CGI that emits a unique fixed marker to stderr only.
- A synthetic target in a dedicated lab directory, containing no configuration, executable content or customer data.
- Denied `open`/`dup2` recorders for source-level work, or explicit permission for a marker append in the disposable VM.
- An inspected fixed-build negative control with the same vhost and identity settings.

Do not turn an existing production tenant foothold into a host-level proof. Never select scheduler files, service units, shell startup files, SSH authorization files, server configuration or another tenant's data.

## Canary-only validation workflow

### 1. Establish the tenant's actual authority

Prove ordinary CGI execution with the fixed stderr marker and record the tenant identity without dumping the process environment. Confirm whether the tenant can influence stderr routing through permitted per-directory configuration.

The advisory describes different admission paths for the two products: Enterprise `SetEnv` and OpenLiteSpeed rewrite environment handling. Treat those as separate cases. An environment variable visible in the CGI is not proof that the launcher consumed it as an internal routing field.

### 2. Trace the privileged handoff without opening a real target

Prefer a denied-sink harness for the old launcher routine. Supply synthetic file metadata and intercept filesystem and descriptor operations. Record this ordered tuple:

```text
request marker
selected stderr destination
lstat result and synthetic owner
launcher effective UID at attempted open
open flags and denied/allowed outcome
requested dup2 destination
subsequent CGI UID and retained descriptor identity
```

Include an existing different-owner regular-file case, a same-owner case, a missing-path case and a symlink case. Do not infer success from the helper's name or a successful CGI response. A symlink rejection is not a check that the tenant may write the selected regular file.

### 3. Separate identity changes from descriptor authority

With sinks still denied, show whether the append-capable descriptor would be installed before identity change and retained afterward. Confirm whether the branch suppresses later path opening by clearing the selected path.

If an authorized VM replay is needed, use only the dedicated synthetic target. First establish that the tenant cannot append by opening that path directly. Then compare the target's fixed marker state before and after one CGI request. Stop at a single marker append; do not convert the write primitive into persistence or executable configuration.

### 4. Compare default and tenant-selected destinations on the fixed build

Keep the server's designated default stderr log as its own control. A privileged server may intentionally pass that specific log descriptor to children; this is not evidence that arbitrary tenant-selected destinations are accepted.

Repeat the same-owner, different-owner, missing-path and symlink decisions against the fixed cohort. Capture the actual open/descriptor outcome and CGI completion separately. A denied CGI launch, a discarded routing override and an unprivileged open failure are different outcomes.

## Reporting and reusable hunting heuristic

Report the complete authority chain: **tenant-controlled selector -> privileged open -> inherited fd 2 -> tenant-written marker**. Distinguish an accepted configuration field, a reachable source branch and a demonstrated file append. Claim host command execution only with independent authorized evidence, not from the existence of a writable descriptor alone.

For other privileged launchers, review log redirection, output capture, temporary-result files and inherited handles alongside `setuid`/`setgid` transitions. The question is not only which UID executes the child, but which file capabilities the parent grants before that transition. Keep every proposed replay bounded to synthetic files and denied sinks.

Related workflow: [shared-hosting LiteSpeed and cPanel boundaries](2026-06-20-jce-litespeed-cisco-kev-boundaries.md).
