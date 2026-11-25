---
title: Skillz Wiki
---

# Skillz Wiki

Agent-ready offensive security skills, recon workflows, and replayable exploit-path notes.

## Recent entries

- [**The admin panel that audits itself into a breach: forty-seven coordinated Webmin advisories through 2.670 shipped `admin`/`admin` on plain HTTP port 10000 in the Windows installer, fetch every upgrade and CPAN package over plaintext with signature checks off or fail-open so an on-path attacker gets root on the host and the whole cluster, race the unauthenticated `fastrpc.cgi` transfer port to hijack staged packages, and break out of single-quoted home paths in cluster sync to run Perl as root on every managed node, with TOTP seeds derived from `time XOR PID` (47 GHSAs)**](alerts/2026-11-25-webmin-coordinated-wave-windows-admin-default-unsigned-root-upgrades-fastrpc-race-and-cluster-eval-injection-ghsa.md)
- [**One visited web page drove your terminal's MCP tools: Electerm's unauthenticated MCP listener on port 30837 accepted DNS-rebind calls to run OS commands on the workstation and inside every open SSH session, while Wails' Linux IPC origin check looked only at the top frame so any iframe called bound Go methods, and an MCP payment tool trusted a confirmation token it issued itself then wrote XML to any caller-supplied path (3 GHSAs)**](alerts/2026-11-25-electerm-wails-pain001-mcp-wave-rebinding-browser-into-local-command-tools-iframe-ipc-and-self-confirming-writes-ghsa.md)
- [**The wiki's own 2FA plane is where the criticals landed: fifty-two coordinated MediaWiki advisories put critical bugs in the WebAuthn verifier, the email second factor (missing authorization), notification-store deserialization, and account-credential overrides, while the revisions API leaks suppressed history, the REST/Parsoid route family drifts from the action API's gates, and ExternalData's DB/LDAP connector presets expose backend credentials (52 GHSAs, fixed 1.43.12 / 1.45.7 / 1.46.3)**](alerts/2026-11-25-mediawiki-coordinated-wave-2fa-plane-criticals-deleted-revision-reads-and-connector-credential-exposure-ghsa.md)
- [**The verify-success was vacuous: soapbar checked the WS-Security envelope signature against the certificate embedded in the very token the attacker controls, date validity only, no chain, no pinning, so a self-minted keypair forged any identity the application treated as authenticated (high 8.2, before 0.13.0)**](alerts/2026-08-03-bouncy-castle-crypto-policy-boundaries-ghsa.md)
- [**The trusted CLI opened the attacker's URL: `gh codespace jupyter` opened the JupyterLab address supplied by a process inside the Codespace without scheme validation, so a malicious workspace returned `vscode://` instead of `https://` and the OS handed the developer's VS Code a code-execution link, the sibling subcommand the 2024 fix never covered (fixed gh v2.96.0)**](alerts/2026-06-22-glances-opendj-spinnaker-control-plane-boundaries-ghsa.md)
- [**Same package, second sink: cakephp/twig-view fixed its unrestricted `unserialize` filter and quietly patched `FileLoader::findTemplate()` in the same release, because user-controlled `include` and `extends` names resolved straight to arbitrary file reads rendered into the page (fixed 1.3.3 / 2.1.2)**](alerts/2026-09-20-wordpress-validation-loop-corruption-deserialization-transport-and-assertion-override-ghsa.md)
- [**Your checkpoint loader is the RCE: thirteen coordinated advisories on PyTorch and DeepSpeed turn model files into code, covering `torch.load` paths, DCP readers, format converters, PT2 archives, and AOTInductor packages that both traverse directories and inject commands at load time, so any service that auto-imports a third-party model has no human in the precondition (13 GHSAs)**](alerts/2026-11-24-pytorch-deepspeed-checkpoint-loader-wave-model-files-as-code-ghsa.md)
- [**The installer that never closed on a second front: Joomla kept its web installer fully usable on installed sites whenever the `installation/` folder survived deployment, so an anonymous visitor could rewrite the site configuration for takeover, while a loose comparison let a numeric username become the emergency super user and media custom-field parameters escaped into the generated form XML for RCE (59 GHSAs, bands through 5.4.10 / 6.2.0)**](alerts/2026-11-24-joomla-core-coordinated-wave-open-installer-numeric-superuser-form-xml-rce-and-log-write-traversal-ghsa.md)
- [**One lowercase header outranked the signature: prepend a lowercase `from:` before the real `From:` and Thunderbird displayed a different sender than the one the OpenPGP signature verified, so anyone whose key you accepted could mail you appearing validly signed by anyone else, alongside a crafted email that injected arbitrary IMAP commands into the client's own authenticated session and leaked CardDAV credentials to an authenticating proxy (6 GHSAs, fixed 161 / 153.8)**](alerts/2026-11-24-thunderbird-email-trust-wave-signed-sender-spoof-imap-session-injection-and-proxy-credential-forward-ghsa.md)
- [**The experiment script is the skimmer: Optimizely Web Experimentation's signup flow let an attacker impersonate existing customer accounts with zero stolen credentials, write malicious JavaScript into victim Projects, and have it delivered through the trusted cdn.optimizely.com snippet to every visitor of the affected customer websites, harvesting card fields typed on the page and crypto transfers, strong CSP the only thing that stopped it (KEV, four-hour exposure window Nov 16)**](alerts/2026-11-24-optimizely-web-experimentation-signup-impersonation-sitewide-js-snippet-skimming-kev.md)










