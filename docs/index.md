---
title: Skillz Wiki
---

# Skillz Wiki

Agent-ready offensive security skills, recon workflows, and replayable exploit-path notes.

## Recent entries

- [**The upload check inspects the name it throws away: ChronoForms' Filename Provider validates the extension against the original client filename then stores the file under the provider-assigned name, so a request validated as a GIF lands as a dangerous-extension file with no login, while the public DB Table listings add an unauthenticated `order_by` SQLi and unescaped submission cells that fire when the admin views the listing (3 GHSAs, fixed 8.0.54)**](alerts/2026-10-05-joomla-extension-token-existence-public-controller-and-task-trigger-ghsa.md)
- [**The WLAN management brain falls over unauthenticated: HPE AirWave 8.3.0.7 and below ship two unauthenticated admin auth bypasses, unauthenticated command injection, and a cert-validation bypass that also reaches admin, while one SQLi CVE bundles six low-priv SQLi sinks, five traversals, and three missing-authz API routes (13 GHSAs, fixed 8.3.0.8)**](alerts/2026-11-26-hpe-airwave-wave-unauthenticated-admin-takeover-on-the-wlan-management-brain-ghsa.md)
- [**The email template is a web shell and so is a filename: TastyIgniter's mail-template editor compiles `@php` blocks with the render triggered by the `X-IGNITER-REQUEST-HANDLER: onTestTemplate` header, Media Manager uploads accept `.htaccess` so any benign `.jpg` runs PHP on Apache, and the upload request's own path field swaps `/` for `/../../` to land files outside `media/uploads/` (4 GHSAs, fixed 4.3.1)**](alerts/2026-11-26-tastyigniter-wave-mail-template-php-execution-htaccess-upload-and-header-dispatch-ghsa.md)
- [**Runbook permission becomes fleet code execution: the AWS-managed Session Manager audit-log runbook injects arbitrary commands into the `SSM-SessionManagerRunShell` preferences document whenever that document is absent, the commands run at every operator's session start, and vulnerable old revisions stay runnable until January 2027, so the fixed latest revision is not the end of the story (high, CVE-2026-134070)**](methodology/ci-cd-cloud-pivot-chain.md)
- [**`git blame` is not read-only: DeepSeek-Reasonix's shellsafe classifier auto-approved blame and whatchanged, both of which execute `textconv` drivers named in a poisoned repo's `.gitattributes` plus `.git/config`, so one routine safe command runs the attacker's binary and exposes stored provider API keys (critical, before 2.53.0)**](alerts/2026-08-06-agent-tool-policy-file-fetch-boundaries-ghsa.md)
- [**Sandboxed Pipeline, controller root: Jenkins Script Security still admits partially qualified `@Builder` class names so the September escape survives the fix, interface field initializers run unsandboxed in the controller JVM, and the JCasC validation endpoint resolves file/env/secret variables and returns them in error text to anyone with SystemRead (4 GHSAs)**](alerts/2026-08-05-jenkins-marklogic-authority-boundaries-ghsa.md)
- [**Read-only viewer to cluster admin in KubeSphere: the terminal file-download route builds `sh -c tar` from the `path` parameter with no pods/exec check so shell metacharacters execute in any viewable container, and the CSR controller auto-approves any request carrying a `kubesphere.io/username` label so a plain CSR write mints a cluster-CA admin client certificate (2 GHSAs, 4.0.0-4.1.3)**](alerts/2026-06-22-glances-opendj-spinnaker-control-plane-boundaries-ghsa.md)
- [**The report preview runs your code as root: seven coordinated openIMIS advisories put simpleeval `printIf` expressions on an unauthenticated preview endpoint (module-walk past the blocklist into `os.system`) and on stored reports any admin view re-runs, while dotted ORM relation paths handed the admin JWT signing key to anyone with one read right, letting you forge admin sessions that survive password resets with no failed-login events (7 GHSAs)**](alerts/2026-11-25-openimis-wave-report-preview-eval-hands-root-orm-paths-mint-admin-jwts-ghsa.md)
- [**The admin panel that audits itself into a breach: forty-seven coordinated Webmin advisories through 2.670 shipped `admin`/`admin` on plain HTTP port 10000 in the Windows installer, fetch every upgrade and CPAN package over plaintext with signature checks off or fail-open so an on-path attacker gets root on the host and the whole cluster, race the unauthenticated `fastrpc.cgi` transfer port to hijack staged packages, and break out of single-quoted home paths in cluster sync to run Perl as root on every managed node, with TOTP seeds derived from `time XOR PID` (47 GHSAs)**](alerts/2026-11-25-webmin-coordinated-wave-windows-admin-default-unsigned-root-upgrades-fastrpc-race-and-cluster-eval-injection-ghsa.md)
- [**The fleet patcher is a root code-delivery system with the validation step missing: StellarOne and Stellar Agent run crafted firmware, update, and patch packages as root, even the read-only Viewer role can drive admin patch operations and SQL-inject the Search Agents API, a product admin can downgrade the agent to reintroduce patched bugs, and a privileged Unix socket authorizes the socket not the peer so any local user drives the root daemon (11 GHSAs)**](alerts/2026-11-26-stellarone-stellarprotect-wave-root-patch-pipelines-downgrade-gate-and-container-trust-ghsa.md)











