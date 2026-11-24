---
title: Skillz Wiki
---

# Skillz Wiki

Agent-ready offensive security skills, recon workflows, and replayable exploit-path notes.

## Recent entries

- [**The exempt prefix is the traversal door: Pangolin's public-path matcher split on literal slashes only, no percent-decode, no dot-segment resolution, so `/public%2F..%2Fadmin` passed the gate as a public child while the backend decoded and served the protected admin path (critical, before 1.21.0)**](methodology/canonicalization-differentials-at-security-gates.md)
- [**Your own Google account can carry the victim's email unverified: Fider's OAuthToken handler linked identities on email match alone with `email_verified` never checked, so an attacker-held unverified copy of a tenant admin's address bound to their account and minted a persistent session, zero victim interaction (critical, before 0.40.0)**](alerts/2026-09-16-zitadel-keycloak-nezha-identity-provider-authority-boundaries-ghsa.md)
- [**The storage target answers admin on the data-plane port: AIStore's second wave put node-control functions on the target's public interface unauthenticated, while crafted copy destination names and append handles wrote files outside the configured storage root (3 GHSAs, PSAT-2026-5928)**](alerts/2026-10-13-aistore-coordinated-wave-unauthenticated-etl-podspec-host-escape-promote-arbitrary-file-read-token-revocation-and-dsort-legs-ghsa.md)
- [**The admin page the WAF never sees: Symfony's fixed path-info strip accepted `/index.phpadmin` as `/admin` when the script name was only a segment prefix, so nginx `location /admin` blocks and WAF rules were walked past, while `//evil.example/public/index.php/login` made the app POST its own login form to the attacker host and `x://` prefixes blinded `Path::isBasePath` for cross-directory writes (3 GHSAs, fixed 7.4.23 / 8.1.11)**](methodology/canonicalization-differentials-at-security-gates.md)
- [**The PLC you connect to owns your engineering workstation: a malicious or MITM'd CODESYS Control runtime served visualization data, commands, and payloads that the Visualization Client executed locally, reaching COM/ActiveX invocation and program execution on the EWS from an untrusted controller connection (3 GHSAs, high 8.8)**](alerts/2026-09-16-secret-server-identity-crypto-boundaries-and-ot-hardcoded-update-keys-ghsa.md)
- [**Your share is a skeleton key into the neighbour's instance: cozy-stack's shared-drive move let any drive owner name a foreign domain plus directory ID as the source, the owner branch returned nil without ever checking the instance, copying and deleting the victim's file tree (1.6.62 before 1.6.69)**](alerts/2026-09-18-nextcloud-app-layer-authority-drift-circles-keyid-ssrf-webdav-locks-and-deck-config-ghsa.md)
- [**The sponsor pays for your bad transaction: ZenHive mpp's fee-payer cosigner re-signed client-supplied access lists, gas prices, and gas limits verbatim, so fabricated EIP-2930 entries multiplied gas 7.4x, one request drained the wallet at attacker-named fee rates, and under-gassed reverts still burned sponsor gas (0.2.0 before 0.6.0, 3 GHSAs)**](alerts/2026-09-22-micro-payment-credential-challenge-binding-and-amount-equality-idempotency-ghsa.md)
- [**Six plugins from one author shipped the same eval-RCE backdoor file: a shared `airwp-online.php` module beaconed site details to a certless C2 on every request and hourly cron, then eval'd the response, giving shell, file, DB, and webshell control to whoever owns or intercepts that channel (WP connect cluster, closed on WordPress.org, no patch)**](alerts/2026-09-19-wordpress-alternate-surface-authz-drift-rest-ajax-import-wave-ghsa.md)
- [**Your config poller is an internal port scanner with your credentials: rConfig's DeviceIpIsValid loopback guard ran before DNS so an attacker hostname resolving to 127.0.0.1 plus device_port_override 6379 turned configuration downloads into Redis inline commands for RCE, while the export deny list, users API, v-html config viewer, and encrypt-then-unserialize cast each handed out admin control (5 GHSAs)**](alerts/2026-11-24-rconfig-wave-denylisted-export-bypass-loopback-ssrf-to-redis-rce-and-encrypted-field-object-injection-ghsa.md)
- [**Your public results page runs your filter names as SQL: EUSurvey's 14-GHSA batch left survey, group, and invitation IDs unbound on anonymous routes (draft-token theft, response overwrite, sequential-ID reads), made filter parameter names into SQL column expressions, kept password-reset links valid after use, and let a Form Manager zip import write a runnable JSP anywhere Tomcat could write (14 GHSAs)**](alerts/2026-11-24-eusurvey-wave-unbound-public-flow-ids-filter-name-sqli-and-importer-jsp-rce-ghsa.md)
- [**One cookie is a wildcard credential: Xen Orchestra's `j:` JSON cookie prefix turned `authenticationToken=j:{}` into an empty-filter token query, the store answered with its first admin token, and the schema-less sign-in route accepted the object, so unauthenticated callers rode any unexpired token straight into the pool manager and harvested reusable login tokens (xo-server <= 5.7.4)**](alerts/2026-09-21-auth-method-precedence-http-verb-allowlists-and-acl-tiebreak-drift-ghsa.md)
- [**The site you crawl owns the crawler: StormCrawler's robots.txt redirect loop checked no scheme, host, or port and delivered the operator's Authorization header to the redirect target, a tab in any `Location` header injected live `http.proxy.*` keys into the crawler's own scheduling state, and host-only session cookies attached to every host (4 GHSAs, before 4.0.0)**](alerts/2026-07-30-url-policy-tenant-oauth-boundaries-ghsa.md)
- [**Your S3 key is URL grammar: ex_aws collapsed `..` after joining bucket and key so `../victim/x` popped the bucket under your own signature, the IMDSv2 token fetch followed redirects off link-local and cached the attacker's body as your token header, and a literal `?` in a filename injected live `?acl` sub-resource ops (3 GHSAs, before 2.8.0)**](alerts/2026-07-30-url-policy-tenant-oauth-boundaries-ghsa.md)









