---
title: Skillz Wiki
---

# Skillz Wiki

Agent-ready offensive security skills, recon workflows, and replayable exploit-path notes.

## Recent entries

- [**One cookie is a wildcard credential: Xen Orchestra's `j:` JSON cookie prefix turned `authenticationToken=j:{}` into an empty-filter token query, the store answered with its first admin token, and the schema-less sign-in route accepted the object, so unauthenticated callers rode any unexpired token straight into the pool manager and harvested reusable login tokens (xo-server <= 5.7.4)**](alerts/2026-09-21-auth-method-precedence-http-verb-allowlists-and-acl-tiebreak-drift-ghsa.md)
- [**Your admin session ID is a brute-force target: Wing FTP derived identifiers from process, time, ServerID, and client IP, and the license endpoint answered differently for live ones, so unauthenticated attackers enumerated and replayed admin sessions straight into the built-in Lua console; LDAP login names also rode unescaped into Lua session files and executed later as the service account (< 8.2.8, 2 GHSAs)**](alerts/2026-11-23-wing-ftp-wave-predictable-admin-session-ids-license-endpoint-oracle-and-login-name-lua-injection-ghsa.md)
- [**Your search argument is code: Spring Data Elasticsearch filled positional @Query placeholders before running SpEL, so any untrusted argument carrying `#{...}` reached the expression evaluator and ran as code, even in queries that never used SpEL (CVE-2026-123886)**](alerts/2026-09-18-mongoid-orm-query-grammar-blazar-authz-fallback-and-cotonti-predictable-tokens-ghsa.md)
- [**The tenant filter you wrote is not the filter Typesense runs: Spring AI's converter mistranslated parenthesized groups, dropping tenant conditions so scoped reads became cross-tenant disclosure and scoped deletes became mass deletion (CVE-2026-59442)**](alerts/2026-10-02-ai-serving-rag-stack-authz-and-path-wave-ghsa.md)
- [**Read Only is an RCE foothold: Cribl's nested expression compiler escaped at the GroupRead rung for Leader-account code execution, Worker heartbeat prototype pollution turned a distribution credential into admin REST access, REST Collector pagination from a controlled upstream ran code on the Worker, and shaped OIDC identity claims ran script on the console origin (5 GHSAs, fixed 4.21.0)**](alerts/2026-11-23-cribl-wave-readonly-expression-rce-heartbeat-auth-bypass-and-oidc-claim-xss-ghsa.md)
- [**The sanitizer was in the file and nobody called it: AVideo's ffmpeg-listing helper interpolated the raw decrypted keyword into a `ps | grep '…'` pipeline run through exec(), while the allowlist regex sat unused one line above and the read modes skipped the gate their destructive siblings had (API < 29.1.0)**](alerts/2026-06-09-shell-quote-newline-operator-boundary-ghsa.md)
- [**Your positional argument is a kubectl flag: mcp-server-kubernetes let remote MCP clients send `--filename=...` as the pod name to read files off the server host, DBHub's string scanner missed backslash-escaped quotes so read-only clients ran writes, and binary-parser compiled string options straight into generated JavaScript (3 GHSAs)**](alerts/2026-11-23-mcp-parser-wave-leading-dash-flag-injection-and-compiled-option-code-execution-ghsa.md)
- [**The capture group is the file path: debbugs versions.cgi split found/fixed query params with an unanchored regex, so the capture steered which file got opened and space-bearing lines leaked out, and the fix adding perl -T proves taint mode was off in a public CGI (CVE-2026-132147)**](alerts/2026-09-18-mongoid-orm-query-grammar-blazar-authz-fallback-and-cotonti-predictable-tokens-ghsa.md)
- [**Your scan report is the sink: Wfuzz writes target-controlled href values unescaped into the operator HTML report, so a malicious target runs JavaScript on your workstation when you open the report (<= 3.1.1)**](alerts/2026-10-13-metasploit-ws-perhandler-auth-regex-validation-escape-and-log-format-confusion-ghsa.md)
- [**The denylist is the tell: i18next deepExtend blocked `__proto__` and `constructor` but recursed into inherited built-ins via `in`, so a key named `hasOwnProperty` corrupted shared functions process-wide (< 26.3.4)**](alerts/2026-09-18-mongoid-orm-query-grammar-blazar-authz-fallback-and-cotonti-predictable-tokens-ghsa.md)





