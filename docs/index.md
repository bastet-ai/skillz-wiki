---
title: Skillz Wiki
---

# Skillz Wiki

Agent-ready offensive security skills, recon workflows, and replayable exploit-path notes.

## Recent entries

- [**Read Only is an RCE foothold: Cribl's nested expression compiler escaped at the GroupRead rung for Leader-account code execution, Worker heartbeat prototype pollution turned a distribution credential into admin REST access, REST Collector pagination from a controlled upstream ran code on the Worker, and shaped OIDC identity claims ran script on the console origin (5 GHSAs, fixed 4.21.0)**](alerts/2026-11-23-cribl-wave-readonly-expression-rce-heartbeat-auth-bypass-and-oidc-claim-xss-ghsa.md)
- [**Your positional argument is a kubectl flag: mcp-server-kubernetes let remote MCP clients send `--filename=...` as the pod name to read files off the server host, DBHub's string scanner missed backslash-escaped quotes so read-only clients ran writes, and binary-parser compiled string options straight into generated JavaScript (3 GHSAs)**](alerts/2026-11-23-mcp-parser-wave-leading-dash-flag-injection-and-compiled-option-code-execution-ghsa.md)
- [**The capture group is the file path: debbugs versions.cgi split found/fixed query params with an unanchored regex, so the capture steered which file got opened and space-bearing lines leaked out, and the fix adding perl -T proves taint mode was off in a public CGI (CVE-2026-132147)**](alerts/2026-09-18-mongoid-orm-query-grammar-blazar-authz-fallback-and-cotonti-predictable-tokens-ghsa.md)
- [**Your scan report is the sink: Wfuzz writes target-controlled href values unescaped into the operator HTML report, so a malicious target runs JavaScript on your workstation when you open the report (<= 3.1.1)**](alerts/2026-10-13-metasploit-ws-perhandler-auth-regex-validation-escape-and-log-format-confusion-ghsa.md)
- [**Your scoped bearer token is the robot password: Quay accepted registry JWTs as robot-account passwords, so a restricted token bought the robot's broader grants and kept minting tokens even after an admin reset that password (CVE-2026-134651, Red Hat Quay)**](alerts/2026-08-06-quay-mirror-vufind-handler-authority-boundaries-ghsa.md)
- [**Any app, any tenant, any email: WPO365 Login verified Microsoft's signature but never checked the token's audience or home tenant, so an attacker-minted Entra ID token logs you in as any user including Administrator (< 45.0)**](alerts/2026-09-16-zitadel-keycloak-nezha-identity-provider-authority-boundaries-ghsa.md)
- [**The un-audited dispatcher branch: Microweber's /api/Class/method router checked the expose-list only on the module path, so preloaded classes ran unauthenticated, gifting session forgery and option writes (<= 2.0.20)**](alerts/2026-08-04-sensor-cms-trust-boundaries-ghsa.md)
- [**The font loader leaks the privileged operator: Ghostscript's .putgstringcopy faults on untyped operands and hands your PostScript error handler the .forceput it used, so a minimal PDF walks past -dSAFER to code execution in every gs-delegating converter (high, gs < 10.08.0, second SAFER escape this quarter)**](alerts/2026-09-20-media-pipeline-edge-surfaces-filename-shellout-metadata-xxe-author-template-rce-ghsa.md)
- [**Your admin keyword has an accent: Nexter Blocks Pro blocks wp_capabilities by bytes but MySQL's collation reads the accented look-alike back as the real thing, so one anonymous registration POST makes you Administrator (critical, <= 5.0.10)**](alerts/2026-09-19-wordpress-alternate-surface-authz-drift-rest-ajax-import-wave-ghsa.md)
- [**No gate, one gate, wrong gate: SurrealDB's twelve execution surfaces each re-implemented PERMISSIONS, so JS bridges, /export, LIVE-query subqueries, FOR-shadowed $auth, and swallowed THROW errors each walked around the check their sibling had (17 GHSAs, fixed 4.0.0)**](alerts/2026-11-21-surrealdb-wave-permission-engine-boundary-bypasses-ghsa.md)





