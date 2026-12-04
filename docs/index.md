---
title: Skillz Wiki
---

# Skillz Wiki

Agent-ready offensive security skills, recon workflows, and replayable exploit-path notes.

## Recent entries
- [**DOMPurify SAFE_FOR_TEMPLATES bypass: nested `<form>` reassembles the expression on reparse (GHSA-hrxw-jjj6-2g2j, CVE-2026-144292, high, DOMPurify < 3.5.0)**](alerts/2026-07-23-dompurify-state-context-boundaries-ghsa.md)
- [**Mongoose sanitizeFilter and sanitizeProjection bypasses: internal `$_internalSchemaXor`/`$_internalSchemaCond` sub-filters slip past, `select: false` fields leak through projection forms (GHSA-25v4-hrwm-qj9f, GHSA-xfcm-rmv3-crmq, medium/high, Mongoose < 6.13.13/7.8.14/8.24.10/9.12.2)**](alerts/2026-05-11-mongoose-sanitizefilter-nosql-boundary-ghsa-wpg9-53fq-2r8h.md)
- [**Rack::Directory lists directories outside the root when `..` follows a symbolic link: lexical check vs filesystem access disagree (GHSA-mhj6-xc86-54m8, CVE-2026-142593, medium, Rack < 2.2.26/3.1.24/3.2.9)**](alerts/2026-05-13-parser-resource-http-and-rack-boundary-batch-ghsa.md)
- [**Rack multipart parser searches the load path for every unknown part `charset`: 4000 unknown charsets = 1.7s parse (GHSA-58mf-c3jj-277p, CVE-2026-142592, high, Rack 3.0-3.2)**](alerts/2026-05-13-parser-resource-http-and-rack-boundary-batch-ghsa.md)
- [**Rack::QueryParser separator pattern allocates ~48 bytes per space after `&`: 4 MiB body = 186 MB transient (GHSA-f7cc-57h7-qrcg, CVE-2026-142591, medium, all supported versions)**](alerts/2026-05-13-parser-resource-http-and-rack-boundary-batch-ghsa.md)
- [**cross-spawn backslash-doubling regression: argument injection on Windows via backslash runs (GHSA-m6qr-m48x-3xhh, CVE-2026-137198, high, cross-spawn 7.0.4-7.0.5/6.0.6)**](alerts/2026-06-09-shell-quote-newline-operator-boundary-ghsa.md)
- [**Laravel numeric validation can exhaust resources via extreme exponent input: `multiple_of` and `gt`/`gte`/`lt`/`lte` rules expand without bound (GHSA-c25c-x5r7-2v5m, CVE-2026-142610, high, Laravel < 12.74.0/13.44.1)**](alerts/2026-08-20-laravel-backpack-crud-admin-panel-authority-boundaries-ghsa.md)
- [**openssl-encrypt HSM pepper leak and sequential XOR key-derivation cancellation: diagnostic commands print hardware-derived pepper, XOR composition drops the last KDF stage (GHSA-p9g8-wvh4-2jmx, GHSA-vxf9-vwp6-2w43, medium/low, openssl-encrypt)**](alerts/2026-12-03-openssl-encrypt-hsm-pepper-leak-and-xor-composition-cancellation-ghsa.md)
- [**Laravel broadcasting JSONP auth-token leak and fluent where() predicate mis-parse: callback parameter echoes channel token cross-origin, scope values NULL/NOT_NULL/!x re-parsed as predicates (GHSA-ww2c-pqp9-rvrq, GHSA-ch34-gjmh-c4hp, medium/low, Laravel)**](alerts/2026-08-20-laravel-backpack-crud-admin-panel-authority-boundaries-ghsa.md)
- [**silverstripe/userforms XML-based upload inline-served XSS and silverstripe/framework control-byte URL-scheme XSS: sanitiser misses leading control bytes, XML uploads served inline (GHSA-xp2r-69xx-wgx3, GHSA-m5w3-5gq7-2crg, medium, silverstripe/userforms < 6.4.9)**](alerts/2026-08-27-silverstripe-email-field-code-execution-cluster-ghsa.md)
