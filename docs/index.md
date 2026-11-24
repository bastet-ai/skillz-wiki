---
title: Skillz Wiki
---

# Skillz Wiki

Agent-ready offensive security skills, recon workflows, and replayable exploit-path notes.

## Recent entries

- [**The safe deserialization flag is a type denylist: flop decoded pagination cursors with `binary_to_term` `:safe`, structs of any module pass, and Ecto's cast-failure error message inspected the value, so a crafted cursor nesting a `DBConnection.Stream` executed its module, function, and args, unauthenticated request parameter to code execution (critical, before 0.26.7 / 0.27.3 / 0.28.1 / 0.29.2)**](alerts/2026-08-25-grpc-erlang-wire-deserialization-and-transcoding-boundary-batch-ghsa.md)
- [**The helper you pip install carries the tar slip: fastcore's `untar_dir` handed untrusted archives to `shutil.unpack_archive` with no filter, no member checks, no containment, so on Python before 3.14 absolute and `../` members write anywhere the process writes, config and importable code overwrite to code execution (critical 8.1, through 2.2.44)**](alerts/2026-05-06-archive-and-file-extraction-boundary-batch-ghsa.md)
- [**The exempt prefix is the traversal door: Pangolin's public-path matcher split on literal slashes only, no percent-decode, no dot-segment resolution, so `/public%2F..%2Fadmin` passed the gate as a public child while the backend decoded and served the protected admin path (critical, before 1.21.0)**](methodology/canonicalization-differentials-at-security-gates.md)
- [**Your own Google account can carry the victim's email unverified: Fider's OAuthToken handler linked identities on email match alone with `email_verified` never checked, so an attacker-held unverified copy of a tenant admin's address bound to their account and minted a persistent session, zero victim interaction (critical, before 0.40.0)**](alerts/2026-09-16-zitadel-keycloak-nezha-identity-provider-authority-boundaries-ghsa.md)
- [**The storage target answers admin on the data-plane port: AIStore's second wave put node-control functions on the target's public interface unauthenticated, while crafted copy destination names and append handles wrote files outside the configured storage root (3 GHSAs, PSAT-2026-5928)**](alerts/2026-10-13-aistore-coordinated-wave-unauthenticated-etl-podspec-host-escape-promote-arbitrary-file-read-token-revocation-and-dsort-legs-ghsa.md)
- [**The admin page the WAF never sees: Symfony's fixed path-info strip accepted `/index.phpadmin` as `/admin` when the script name was only a segment prefix, so nginx `location /admin` blocks and WAF rules were walked past, while `//evil.example/public/index.php/login` made the app POST its own login form to the attacker host and `x://` prefixes blinded `Path::isBasePath` for cross-directory writes (3 GHSAs, fixed 7.4.23 / 8.1.11)**](methodology/canonicalization-differentials-at-security-gates.md)
- [**The PLC you connect to owns your engineering workstation: a malicious or MITM'd CODESYS Control runtime served visualization data, commands, and payloads that the Visualization Client executed locally, reaching COM/ActiveX invocation and program execution on the EWS from an untrusted controller connection (3 GHSAs, high 8.8)**](alerts/2026-09-16-secret-server-identity-crypto-boundaries-and-ot-hardcoded-update-keys-ghsa.md)
- [**Your share is a skeleton key into the neighbour's instance: cozy-stack's shared-drive move let any drive owner name a foreign domain plus directory ID as the source, the owner branch returned nil without ever checking the instance, copying and deleting the victim's file tree (1.6.62 before 1.6.69)**](alerts/2026-09-18-nextcloud-app-layer-authority-drift-circles-keyid-ssrf-webdav-locks-and-deck-config-ghsa.md)
- [**The sponsor pays for your bad transaction: ZenHive mpp's fee-payer cosigner re-signed client-supplied access lists, gas prices, and gas limits verbatim, so fabricated EIP-2930 entries multiplied gas 7.4x, one request drained the wallet at attacker-named fee rates, and under-gassed reverts still burned sponsor gas (0.2.0 before 0.6.0, 3 GHSAs)**](alerts/2026-09-22-micro-payment-credential-challenge-binding-and-amount-equality-idempotency-ghsa.md)
- [**Six plugins from one author shipped the same eval-RCE backdoor file: a shared `airwp-online.php` module beaconed site details to a certless C2 on every request and hourly cron, then eval'd the response, giving shell, file, DB, and webshell control to whoever owns or intercepts that channel (WP connect cluster, closed on WordPress.org, no patch)**](alerts/2026-09-19-wordpress-alternate-surface-authz-drift-rest-ajax-import-wave-ghsa.md)









