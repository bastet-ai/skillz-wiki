---
title: Skillz Wiki
---

# Skillz Wiki

Agent-ready offensive security skills, recon workflows, and replayable exploit-path notes.

## Recent entries

- [**Your session cookie is the deserialization trigger: Camunda 8 keeps sessions as Java-serialized blobs in the Elasticsearch its own docker-compose ships unauthenticated, with no ObjectInputFilter and Commons Collections on the classpath, so whoever can write the session index plants a gadget and runs code as the service account (critical, 8.8.0 through 8.11)**](alerts/2026-08-27-apache-camel-inbound-header-mapping-and-deserialization-wave-ghsa.md)
- [**Runbook permission becomes fleet code execution: the AWS-managed Session Manager audit-log runbook injects arbitrary commands into the `SSM-SessionManagerRunShell` preferences document whenever that document is absent, the commands run at every operator's session start, and vulnerable old revisions stay runnable until January 2027, so the fixed latest revision is not the end of the story (high, CVE-2026-134070)**](methodology/ci-cd-cloud-pivot-chain.md)
- [**`git blame` is not read-only: DeepSeek-Reasonix's shellsafe classifier auto-approved blame and whatchanged, both of which execute `textconv` drivers named in a poisoned repo's `.gitattributes` plus `.git/config`, so one routine safe command runs the attacker's binary and exposes stored provider API keys (critical, before 2.53.0)**](alerts/2026-08-06-agent-tool-policy-file-fetch-boundaries-ghsa.md)
- [**Sandboxed Pipeline, controller root: Jenkins Script Security still admits partially qualified `@Builder` class names so the September escape survives the fix, interface field initializers run unsandboxed in the controller JVM, and the JCasC validation endpoint resolves file/env/secret variables and returns them in error text to anyone with SystemRead (4 GHSAs)**](alerts/2026-08-05-jenkins-marklogic-authority-boundaries-ghsa.md)
- [**Read-only viewer to cluster admin in KubeSphere: the terminal file-download route builds `sh -c tar` from the `path` parameter with no pods/exec check so shell metacharacters execute in any viewable container, and the CSR controller auto-approves any request carrying a `kubesphere.io/username` label so a plain CSR write mints a cluster-CA admin client certificate (2 GHSAs, 4.0.0-4.1.3)**](alerts/2026-06-22-glances-opendj-spinnaker-control-plane-boundaries-ghsa.md)
- [**The report preview runs your code as root: seven coordinated openIMIS advisories put simpleeval `printIf` expressions on an unauthenticated preview endpoint (module-walk past the blocklist into `os.system`) and on stored reports any admin view re-runs, while dotted ORM relation paths handed the admin JWT signing key to anyone with one read right, letting you forge admin sessions that survive password resets with no failed-login events (7 GHSAs)**](alerts/2026-11-25-openimis-wave-report-preview-eval-hands-root-orm-paths-mint-admin-jwts-ghsa.md)
- [**The admin panel that audits itself into a breach: forty-seven coordinated Webmin advisories through 2.670 shipped `admin`/`admin` on plain HTTP port 10000 in the Windows installer, fetch every upgrade and CPAN package over plaintext with signature checks off or fail-open so an on-path attacker gets root on the host and the whole cluster, race the unauthenticated `fastrpc.cgi` transfer port to hijack staged packages, and break out of single-quoted home paths in cluster sync to run Perl as root on every managed node, with TOTP seeds derived from `time XOR PID` (47 GHSAs)**](alerts/2026-11-25-webmin-coordinated-wave-windows-admin-default-unsigned-root-upgrades-fastrpc-race-and-cluster-eval-injection-ghsa.md)
- [**One visited web page drove your terminal's MCP tools: Electerm's unauthenticated MCP listener on port 30837 accepted DNS-rebind calls to run OS commands on the workstation and inside every open SSH session, while Wails' Linux IPC origin check looked only at the top frame so any iframe called bound Go methods, and an MCP payment tool trusted a confirmation token it issued itself then wrote XML to any caller-supplied path (3 GHSAs)**](alerts/2026-11-25-electerm-wails-pain001-mcp-wave-rebinding-browser-into-local-command-tools-iframe-ipc-and-self-confirming-writes-ghsa.md)
- [**Blank the field the validator checks, keep the one it doesn't: livewire-powergrid's ORDER BY direction is interpolated raw into naturalSort SQL, the asc/desc validation lives in the pipeline that `sortField=""` skips, and one POST to `/livewire/update` turns it into a blind char-by-char read oracle over the whole database (high, 6.0.0-6.10.3, fixed 6.10.4)**](alerts/2026-09-18-mongoid-orm-query-grammar-blazar-authz-fallback-and-cotonti-predictable-tokens-ghsa.md)
- [**The wiki's own 2FA plane is where the criticals landed: fifty-two coordinated MediaWiki advisories put critical bugs in the WebAuthn verifier, the email second factor (missing authorization), notification-store deserialization, and account-credential overrides, while the revisions API leaks suppressed history, the REST/Parsoid route family drifts from the action API's gates, and ExternalData's DB/LDAP connector presets expose backend credentials (52 GHSAs, fixed 1.43.12 / 1.45.7 / 1.46.3)**](alerts/2026-11-25-mediawiki-coordinated-wave-2fa-plane-criticals-deleted-revision-reads-and-connector-credential-exposure-ghsa.md)











