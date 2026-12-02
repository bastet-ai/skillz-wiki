---
title: Skillz Wiki
---

# Skillz Wiki

Agent-ready offensive security skills, recon workflows, and replayable exploit-path notes.

## Recent entries
- [**node-tar 7.5.x coordinated wave: lexical linkpath checks vs kernel resolution, PAX Infinity, zstd crash, and async deadlock (GHSA-mhqm-9wj8-w7r4, GHSA-jmj2-9c5q-vw73, GHSA-hqgx-p3r3-2cfg, GHSA-gvrf-jx37-rjv5, GHSA-6wwr-g865-f46r, GHSA-4pf9-5fpx-xmr6, GHSA-3wwj-8j6r-q339, GHSA-98v3-7xjr-fg83, GHSA-ph3c-p786-j4rp, GHSA-72fp-85cc-g945, high, tar 7.5.5-7.5.23, fixed 8.0.0)**](alerts/2026-07-28-zip-lib-multi-stage-symlink-boundary-ghsa.md)
- [**Bootstrap 6 Toggler and Datepicker data-API sinks: sanitizer-approved `data-bs-*` attributes become executable inline event handlers (GHSA-pj28-6c95-2682, GHSA-hhp5-vh47-5858, medium, Bootstrap 6 line)**](alerts/2026-07-23-dompurify-state-context-boundaries-ghsa.md)
- [**Addressable `origin=` takes the host from the userinfo: parse-vs-assign differential (GHSA-cwmp-x65r-27fv, CVE-2026-141538, low, Addressable 2.4.0-2.9.2, fixed 2.10.0)**](alerts/2026-09-04-fast-uri-url-authorization-differential-and-ssrf-bypass-ghsa.md)
- [**Addressable 2.10.0 parse-vs-connect legs: request_uri control characters split the HTTP request line, bracketed hosts check one name and dial another, userinfo delimiters truncate the serialized host, native IDNA NUL truncation, display_uri U+3002 boundary, and template ReDoS shapes (CVE-2026-141536, CVE-2026-141535, CVE-2026-141538, CVE-2026-141539, CVE-2026-141531, CVE-2026-141528)**](alerts/2026-09-04-fast-uri-url-authorization-differential-and-ssrf-bypass-ghsa.md)
- [**Symfony coordinated wave (12 GHSAs): sanitizer misses srcset/imagesrcset, zero-slash URL bypass, MetaRefresh narrow regex, X509 RDN-boundary spoof, IpConstraint IPv4-mapped/reserved-range bypass, ScopingHttpClient credential leak, ObjectNormalizer dotted-key traversal, UploadedFile from request data, Host-placeholder path match, checkPostAuth skip, NoPrivateNetworkHttpClient rebinding, inline-fragment forwarded-header trust (CVE-2026-123746, CVE-2026-141530, CVE-2026-121949, CVE-2026-118517, CVE-2026-121373, CVE-2026-118513, CVE-2026-123125, CVE-2026-121971, CVE-2026-122053, CVE-2026-123339, CVE-2026-123119, CVE-2026-118515, CVE-2026-118516)**](alerts/2026-12-01-symfony-coordinated-wave-sanitizer-auth-serializer-routing-http-client-ghsa.md)
- [**React Router's Origin validation and `redirect()` are two more server-side validation gaps: cross-scheme CSRF bypass and tab-character open redirect (CVE-2026-139999, CVE-2026-139997, medium)**](alerts/2026-06-03-react-router-redirect-rsc-and-manifest-boundary-batch-ghsa.md)
- [**oauth-proxy exempts paths on the decoded path but forwards the raw wire target: percent-encoded traversal walks past the auth gate and reaches restricted endpoints (CVE-2026-140330, high, CWE-436)**](methodology/canonicalization-differentials-at-security-gates.md)
- [**cross-spawn escapes batch-file arguments only for npm shims: `spawn.sync('npm', ['" & calc & "'])` runs `calc.exe` on Windows, and trailing dots/spaces in the command name bypass batch-file detection (CVE-2026-137199, critical, fixed 7.1.0 / 6.0.7)**](alerts/2026-06-09-shell-quote-newline-operator-boundary-ghsa.md)
- [**React Router's vendored turbo-stream deserializer and meta-refresh `escapeHtml` are two more unstable-RSC XSS shapes: attacker-controlled serialized data can pollute the decoder, and untrusted redirect destinations can break out of the meta-refresh `content` attribute (CVE-2026-139996, CVE-2026-139994, high/medium)**](alerts/2026-06-03-react-router-redirect-rsc-and-manifest-boundary-batch-ghsa.md)
- [**Hugo's highlight `wrapperClass` and `modules.txt` path are two build-time metadata sinks: `wrapperClass` is written unescaped into the wrapping `<div class="...">` (stored XSS), and `_vendor/modules.txt` import paths are used as the module root without containment (build-host file disclosure) (GHSA-4whp-jx7j-xvrm, GHSA-r48v-r4vw-h9v8, medium)**](alerts/2026-06-19-tilt-network-ai-canto-dev-control-boundaries-ghsa.md)


