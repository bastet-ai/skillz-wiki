---
title: Skillz Wiki
---

# Skillz Wiki

Agent-ready offensive security skills, recon workflows, and replayable exploit-path notes.

## Recent entries

- [**Sandboxed Pipeline, controller root: Jenkins Script Security still admits partially qualified `@Builder` class names so the September escape survives the fix, interface field initializers run unsandboxed in the controller JVM, and the JCasC validation endpoint resolves file/env/secret variables and returns them in error text to anyone with SystemRead (4 GHSAs)**](alerts/2026-08-05-jenkins-marklogic-authority-boundaries-ghsa.md)
- [**Read-only viewer to cluster admin in KubeSphere: the terminal file-download route builds `sh -c tar` from the `path` parameter with no pods/exec check so shell metacharacters execute in any viewable container, and the CSR controller auto-approves any request carrying a `kubesphere.io/username` label so a plain CSR write mints a cluster-CA admin client certificate (2 GHSAs, 4.0.0-4.1.3)**](alerts/2026-06-22-glances-opendj-spinnaker-control-plane-boundaries-ghsa.md)
- [**The report preview runs your code as root: seven coordinated openIMIS advisories put simpleeval `printIf` expressions on an unauthenticated preview endpoint (module-walk past the blocklist into `os.system`) and on stored reports any admin view re-runs, while dotted ORM relation paths handed the admin JWT signing key to anyone with one read right, letting you forge admin sessions that survive password resets with no failed-login events (7 GHSAs)**](alerts/2026-11-25-openimis-wave-report-preview-eval-hands-root-orm-paths-mint-admin-jwts-ghsa.md)
- [**The seven-year-old shop plugin exploited in the wild: VirtueMart's main controller fell back to including a controller file named by the request, so traversal reached any local PHP file and `pearcmd.php` turned it into RCE, while one valid paid download link unlocked every other paid file because the secret was checked against the order not the media, and a guest could call the PayPal `ordercompleted` task to mark an unpaid order paid (7 GHSAs, fixed 4.8.10)**](alerts/2026-10-05-joomla-extension-token-existence-public-controller-and-task-trigger-ghsa.md)
- [**The admin panel that audits itself into a breach: forty-seven coordinated Webmin advisories through 2.670 shipped `admin`/`admin` on plain HTTP port 10000 in the Windows installer, fetch every upgrade and CPAN package over plaintext with signature checks off or fail-open so an on-path attacker gets root on the host and the whole cluster, race the unauthenticated `fastrpc.cgi` transfer port to hijack staged packages, and break out of single-quoted home paths in cluster sync to run Perl as root on every managed node, with TOTP seeds derived from `time XOR PID` (47 GHSAs)**](alerts/2026-11-25-webmin-coordinated-wave-windows-admin-default-unsigned-root-upgrades-fastrpc-race-and-cluster-eval-injection-ghsa.md)
- [**One visited web page drove your terminal's MCP tools: Electerm's unauthenticated MCP listener on port 30837 accepted DNS-rebind calls to run OS commands on the workstation and inside every open SSH session, while Wails' Linux IPC origin check looked only at the top frame so any iframe called bound Go methods, and an MCP payment tool trusted a confirmation token it issued itself then wrote XML to any caller-supplied path (3 GHSAs)**](alerts/2026-11-25-electerm-wails-pain001-mcp-wave-rebinding-browser-into-local-command-tools-iframe-ipc-and-self-confirming-writes-ghsa.md)
- [**Blank the field the validator checks, keep the one it doesn't: livewire-powergrid's ORDER BY direction is interpolated raw into naturalSort SQL, the asc/desc validation lives in the pipeline that `sortField=""` skips, and one POST to `/livewire/update` turns it into a blind char-by-char read oracle over the whole database (high, 6.0.0-6.10.3, fixed 6.10.4)**](alerts/2026-09-18-mongoid-orm-query-grammar-blazar-authz-fallback-and-cotonti-predictable-tokens-ghsa.md)
- [**The wiki's own 2FA plane is where the criticals landed: fifty-two coordinated MediaWiki advisories put critical bugs in the WebAuthn verifier, the email second factor (missing authorization), notification-store deserialization, and account-credential overrides, while the revisions API leaks suppressed history, the REST/Parsoid route family drifts from the action API's gates, and ExternalData's DB/LDAP connector presets expose backend credentials (52 GHSAs, fixed 1.43.12 / 1.45.7 / 1.46.3)**](alerts/2026-11-25-mediawiki-coordinated-wave-2fa-plane-criticals-deleted-revision-reads-and-connector-credential-exposure-ghsa.md)
- [**The verify-success was vacuous: soapbar checked the WS-Security envelope signature against the certificate embedded in the very token the attacker controls, date validity only, no chain, no pinning, so a self-minted keypair forged any identity the application treated as authenticated (high 8.2, before 0.13.0)**](alerts/2026-08-03-bouncy-castle-crypto-policy-boundaries-ghsa.md)
- [**The trusted CLI opened the attacker's URL: `gh codespace jupyter` opened the JupyterLab address supplied by a process inside the Codespace without scheme validation, so a malicious workspace returned `vscode://` instead of `https://` and the OS handed the developer's VS Code a code-execution link, the sibling subcommand the 2024 fix never covered (fixed gh v2.96.0)**](alerts/2026-06-22-glances-opendj-spinnaker-control-plane-boundaries-ghsa.md)











