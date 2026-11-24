---
title: Skillz Wiki
---

# Skillz Wiki

Agent-ready offensive security skills, recon workflows, and replayable exploit-path notes.

## Recent entries

- [**Six plugins from one author shipped the same eval-RCE backdoor file: a shared `airwp-online.php` module beaconed site details to a certless C2 on every request and hourly cron, then eval'd the response, giving shell, file, DB, and webshell control to whoever owns or intercepts that channel (WP connect cluster, closed on WordPress.org, no patch)**](alerts/2026-09-19-wordpress-alternate-surface-authz-drift-rest-ajax-import-wave-ghsa.md)
- [**Your config poller is an internal port scanner with your credentials: rConfig's DeviceIpIsValid loopback guard ran before DNS so an attacker hostname resolving to 127.0.0.1 plus device_port_override 6379 turned configuration downloads into Redis inline commands for RCE, while the export deny list, users API, v-html config viewer, and encrypt-then-unserialize cast each handed out admin control (5 GHSAs)**](alerts/2026-11-24-rconfig-wave-denylisted-export-bypass-loopback-ssrf-to-redis-rce-and-encrypted-field-object-injection-ghsa.md)
- [**Your public results page runs your filter names as SQL: EUSurvey's 14-GHSA batch left survey, group, and invitation IDs unbound on anonymous routes (draft-token theft, response overwrite, sequential-ID reads), made filter parameter names into SQL column expressions, kept password-reset links valid after use, and let a Form Manager zip import write a runnable JSP anywhere Tomcat could write (14 GHSAs)**](alerts/2026-11-24-eusurvey-wave-unbound-public-flow-ids-filter-name-sqli-and-importer-jsp-rce-ghsa.md)
- [**One cookie is a wildcard credential: Xen Orchestra's `j:` JSON cookie prefix turned `authenticationToken=j:{}` into an empty-filter token query, the store answered with its first admin token, and the schema-less sign-in route accepted the object, so unauthenticated callers rode any unexpired token straight into the pool manager and harvested reusable login tokens (xo-server <= 5.7.4)**](alerts/2026-09-21-auth-method-precedence-http-verb-allowlists-and-acl-tiebreak-drift-ghsa.md)
- [**Your admin session ID is a brute-force target: Wing FTP derived identifiers from process, time, ServerID, and client IP, and the license endpoint answered differently for live ones, so unauthenticated attackers enumerated and replayed admin sessions straight into the built-in Lua console; LDAP login names also rode unescaped into Lua session files and executed later as the service account (< 8.2.8, 2 GHSAs)**](alerts/2026-11-23-wing-ftp-wave-predictable-admin-session-ids-license-endpoint-oracle-and-login-name-lua-injection-ghsa.md)
- [**Your search argument is code: Spring Data Elasticsearch filled positional @Query placeholders before running SpEL, so any untrusted argument carrying `#{...}` reached the expression evaluator and ran as code, even in queries that never used SpEL (CVE-2026-123886)**](alerts/2026-09-18-mongoid-orm-query-grammar-blazar-authz-fallback-and-cotonti-predictable-tokens-ghsa.md)
- [**The tenant filter you wrote is not the filter Typesense runs: Spring AI's converter mistranslated parenthesized groups, dropping tenant conditions so scoped reads became cross-tenant disclosure and scoped deletes became mass deletion (CVE-2026-59442)**](alerts/2026-10-02-ai-serving-rag-stack-authz-and-path-wave-ghsa.md)
- [**Read Only is an RCE foothold: Cribl's nested expression compiler escaped at the GroupRead rung for Leader-account code execution, Worker heartbeat prototype pollution turned a distribution credential into admin REST access, REST Collector pagination from a controlled upstream ran code on the Worker, and shaped OIDC identity claims ran script on the console origin (5 GHSAs, fixed 4.21.0)**](alerts/2026-11-23-cribl-wave-readonly-expression-rce-heartbeat-auth-bypass-and-oidc-claim-xss-ghsa.md)
- [**The sanitizer was in the file and nobody called it: AVideo's ffmpeg-listing helper interpolated the raw decrypted keyword into a `ps | grep '…'` pipeline run through exec(), while the allowlist regex sat unused one line above and the read modes skipped the gate their destructive siblings had (API < 29.1.0)**](alerts/2026-06-09-shell-quote-newline-operator-boundary-ghsa.md)
- [**Your positional argument is a kubectl flag: mcp-server-kubernetes let remote MCP clients send `--filename=...` as the pod name to read files off the server host, DBHub's string scanner missed backslash-escaped quotes so read-only clients ran writes, and binary-parser compiled string options straight into generated JavaScript (3 GHSAs)**](alerts/2026-11-23-mcp-parser-wave-leading-dash-flag-injection-and-compiled-option-code-execution-ghsa.md)








