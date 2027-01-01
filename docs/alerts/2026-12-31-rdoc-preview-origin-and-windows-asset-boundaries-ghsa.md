# RDoc wave (2 GHSAs): documentation servers expose source and Windows files

**Wave in one line:** A loopback preview server needs both authority checks and browser subresource isolation; a separate RI asset server needs filesystem-aware confinement. Do not treat the two commands as the same listener.

## Sources and version boundaries

- [Preview-server advisory, GHSA-f2h7-gh53-jh39](https://github.com/ruby/rdoc/security/advisories/GHSA-f2h7-gh53-jh39): RDoc 8.0.0 through 8.1.0, fixed in 8.2.0. Global alias [GHSA-gfmq-7xwr-549g / CVE-2026-163762](https://github.com/advisories/GHSA-gfmq-7xwr-549g).
- [Windows RI advisory, GHSA-r7hm-9qmr-qfh4](https://github.com/ruby/rdoc/security/advisories/GHSA-r7hm-9qmr-qfh4): RDoc 4.0.0 through 8.1.0, fixed in 8.2.0. Global alias [GHSA-vqwx-6jqq-vrfp / CVE-2026-163743](https://github.com/advisories/GHSA-vqwx-6jqq-vrfp).
- Exact [preview patch and regression tests](https://github.com/ruby/rdoc/commit/ebfb6aa4715632f52897763e4c57bfb9324f9263), [RI patch and regression tests](https://github.com/ruby/rdoc/commit/2d2163bb24d8e3f52050b28610b6b6fab748de3f), and [8.2.0 release](https://github.com/ruby/rdoc/releases/tag/v8.2.0).

Both fixes and the release are dated December 22, 2026; upstream advisories were published that day. January 1, 2027 is global advisory ingestion, not a new fix. Two global records describe two findings, not four independent vulnerabilities.

## Prerequisites and inputs

Use a disposable Ruby project containing only a synthetic class, method, and comment marker. Record the loaded RDoc version, OS, command, bound address, port, route, request headers, and exact tested revision. Test RI traversal only in a disposable Windows environment, with a canary outside the template directory but inside the lab root. Keep every listener loopback-bound, including RI, even when studying its shipped bind behavior.

Do not generate documentation from untrusted repositories. Do not use real source trees, gem credentials, home-directory files, or customer documentation as evidence.

## 1. Separate Host acceptance from cross-site script loading

The [8.1.0 preview handler](https://github.com/ruby/rdoc/blob/v8.1.0/lib/rdoc/server.rb) discards headers. Its loopback binding does not establish browser-origin authority. The patch adds independent Host and fetch-metadata checks plus a response policy; these are different test axes, not interchangeable protections.

Run this header-only comparison against an explicitly owned, synthetic preview on port 8765:

```sh
curl --noproxy '*' -sS -o /dev/null -D - \
  -H 'Host: localhost:8765' \
  http://127.0.0.1:8765/js/search_data.js

curl --noproxy '*' -sS -o /dev/null -D - \
  -H 'Host: preview-canary.invalid:8765' \
  http://127.0.0.1:8765/js/search_data.js

curl --noproxy '*' -sS -o /dev/null -D - \
  -H 'Host: localhost:8765' \
  -H 'Sec-Fetch-Site: cross-site' \
  -H 'Sec-Fetch-Mode: no-cors' \
  -H 'Sec-Fetch-Dest: script' \
  http://127.0.0.1:8765/js/search_data.js
```

These requests use no DNS rebinding and discard response bodies. Keep logs local.

| Case | Fixed-source expectation | What it distinguishes |
|---|---|---|
| Local Host, ordinary request | Existing canary route succeeds | Positive route control |
| Nonlocal hostname, identical route | 403 | Authority-name gate |
| Local Host, cross-site non-navigation | 403 | Subresource gate independent of Host |
| Local Host, cross-site navigation | Allowed for an existing page | Navigation is intentionally distinct |
| Any response | `Cross-Origin-Resource-Policy: same-origin` | Browser consumption policy |

The fixed helper accepts `localhost`, `.localhost` names, and IP literals, not only loopback IP literals. Missing Host remains accepted for HTTP/1.0 compatibility. Those source-level choices alone do not establish a browser bypass.

**Evidence boundary:** A curl response establishes server decisions, not successful browser disclosure. The upstream preview proof used curl rather than a real browser or DNS rebinding setup. For browser impact, use two owned origins and synthetic documentation, then separately prove script execution can observe the canary. Browser private-network restrictions and resource policies remain part of that result. Never infer arbitrary host-file access from documentation exposure.

## 2. Keep RI routing and Windows path interpretation separate

The [8.1.0 RI asset method](https://github.com/ruby/rdoc/blob/v8.1.0/lib/rdoc/ri/servlet.rb) joins the asset directory and request path before reading. The patch rejects backslash and NUL, expands the path, requires a directory-separator-bounded prefix, and checks that the target is a file. Its containment is lexical, deliberately preserving distribution-provided symlink assets; do not report it as a realpath sandbox.

Proposed lab replay:

1. Confirm the stylesheet route succeeds before modifying a path.
2. Place a unique marker beside the disposable asset root, never in a real user directory.
3. Compare ordinary asset paths, missing assets, forward-slash traversal, and backslash traversal through the HTTP parser. Record raw target, decoded `req.path`, selected generator, and final file-open target using a denied file sink first.
4. On Windows only, permit a read of that exact canary if required by the engagement. Stop after marker equality, not directory enumeration.
5. Repeat on 8.2.0 with the same canary. Distinguish WEBrick rejection from servlet 404. The direct-method regression bypasses HTTP routing, so preserve that distinction too.

The RI command's default listener reaches all interfaces according to upstream; explicitly constrain the lab bind. Older RDoc uses `RDoc::Servlet`, and `gem server` reaches that class with RDoc 7.x or earlier. Do not extend that entry point to RDoc 8. A Linux or macOS missing-file error is not a Windows disclosure reproduction. The upstream maintainer likewise did not reproduce the Windows report on Windows.

## Reporting and verification status

Report the command and listener, not just the Ruby version. Separate source-index exposure, browser-origin access, and outside-template file access. Include positive and fixed controls, marker-only evidence, and the last reached sink. Label HTTP-only checks, direct-method tests, browser reproduction, and Windows reproduction individually.

This entry is based on exact patch, tagged-source, upstream regression, advisory, and release review. Ruby is unavailable on the verification host. Neither vulnerable server, browser disclosure, DNS rebinding, nor Windows file traversal was executed here; the commands and lab matrix above are proposed replays, not claimed runtime results.
