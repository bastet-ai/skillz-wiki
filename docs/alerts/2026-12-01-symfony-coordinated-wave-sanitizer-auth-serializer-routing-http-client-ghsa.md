# Symfony coordinated wave (12 GHSAs): sanitizer, auth, serializer, routing, HTTP-client

Source: GitHub Security Advisories published 2026-12-01T21:xxZ, a coordinated Symfony release (fixed 5.4.56 / 6.4.50 / 7.4.23 / 8.1.11). All twelve legs are rated low/medium/high and share one theme: a guard that validates one representation of a value while the downstream sink consumes a different one.

**Wave in one line:** HtmlSanitizer misses two URL-valued attributes (`srcset`, `imagesrcset`) and three URL-shape spellings (zero-slash scheme-relative, three-slash, empty-authority); MetaRefreshAttributeSanitizer matches only a narrow subset of the browser refresh grammar; X509Authenticator reads escaped RFC 2253 commas and bare slashes as RDN boundaries; IpConstraint accepts IPv4-mapped/compatible IPv6 and whole reserved ranges; ScopingHttpClient sends default-scope credentials to network-path references; ObjectNormalizer dotted-key traversal bypasses `#[Ignore]`; inline fragments trust forwarded headers; NoPrivateNetworkHttpClient does not pin the checked IP on cached hosts; UploadedFile is built from request data; Host placeholders match the start of the path; checkPostAuth is skipped on programmatic logins; Addressable pure-Ruby IDNA skips the nameprep bidi rule.

| GHSA | CVE | Boundary | Shape |
| --- | --- | --- | --- |
| [8f57](https://github.com/advisories/GHSA-8f57-m8wj-x65w) | CVE-2026-123746 | Programmatic login skips checkPostAuth | Auth-check bypass |
| [fccw](https://github.com/advisories/GHSA-fccw-gx6q-mh6c) | CVE-2026-141530 | Addressable pure-Ruby IDNA skips nameprep bidi rule | Display-vs-connect differential |
| [q8jq](https://github.com/advisories/GHSA-q8jq-xrf4-v5j8) | CVE-2026-121949 | HtmlSanitizer does not URL-sanitize srcset/imagesrcset | Missing sanitizer for URL attribute |
| [c76g](https://github.com/advisories/GHSA-c76g-9c4c-gxrw) | CVE-2026-118517 | HtmlSanitizer allowLinkHosts/allowMediaHosts bypass via zero-slash URLs | RFC 3986 vs WHATWG parser differential |
| [wm2w](https://github.com/advisories/GHSA-wm2w-4mgj-vw33) | CVE-2026-121373 | MetaRefreshAttributeSanitizer narrow regex | Incomplete fix for CVE-2026-48761 |
| [5w3m](https://github.com/advisories/GHSA-5w3m-mfwg-9f8r) | CVE-2026-118513 | X509Authenticator reads escaped commas/slashes as RDN boundaries | Identity spoofing |
| [4qpf](https://github.com/advisories/GHSA-4qpf-57w4-m3wc) | CVE-2026-123125 | IpConstraint accepts IPv4-mapped/compatible IPv6 + reserved ranges | SSRF filter bypass |
| [gq53](https://github.com/advisories/GHSA-gq53-v8w2-gjhj) | CVE-2026-121971 | ScopingHttpClient sends default-scope credentials to network-path references | Credential leak |
| [hqp2](https://github.com/advisories/GHSA-hqp2-7rr8-hf26) | CVE-2026-122053 | ObjectNormalizer dotted-key traversal bypasses #[Ignore] | Property-path bypass |
| [wg5q](https://github.com/advisories/GHSA-wg5q-m2ww-f3c9) | CVE-2026-123339 | Inline fragments trust forwarded headers | Host/scheme/port spoof |
| [c7hm](https://github.com/advisories/GHSA-c7hm-wqwp-f9v8) | CVE-2026-123119 | NoPrivateNetworkHttpClient does not pin checked IP on cached hosts | DNS rebinding |
| [h38r](https://github.com/advisories/GHSA-h38r-xrmh-cwhr) | CVE-2026-118515 | Serializer builds UploadedFile from request data | File-path injection |
| [xqw3](https://github.com/advisories/GHSA-xqw3-x93m-887x) | CVE-2026-118516 | Host placeholders match start of path | Path-based access-control bypass |

!!! warning "Authorized validation only"
    Use tester-owned HTML, certificates, URLs, and DTO payloads. Never exfiltrate real credentials, tokens, or files. Stop at the boundary proof.

## Operator rules

1. **Sanitizer attribute coverage is an allowlist audit, not a regex audit.** When a sanitizer admits a URL-valued attribute, enumerate every attribute the allowlist admits (`href`, `src`, `srcset`, `imagesrcset`, `formaction`, `poster`, `cite`, `action`, `data`, `xlink:href`, `background`, `content`, `poster`, `cite`) and check whether each has a registered URL sanitizer. A missing sanitizer for `srcset`/`imagesrcset` means the browser fetches from any host the allowlist admits, even when `img[src]` is correctly dropped. Grep the sanitizer's `getSupportedAttributes()` / `ATTRIBUTES` map for every URL-valued attribute and cross-check against the allowlist.
2. **RFC 3986 vs WHATWG URL parser differentials are a standing battery.** For every URL-allowlist guard, test the zero-slash form (`http:evil.example`), the three-slash form (`///evil.example`), and the empty-authority form (`https://://evil.example/`). RFC 3986 treats these as path-only or empty-host; browsers treat them as authority-bearing. The guard that skips the host check because the host is null is the fingerprint.
3. **MetaRefreshAttributeSanitizer is a narrow-regex incomplete fix.** The browser refresh grammar allows whitespace-only separators, optional `url=`, and bare URLs after the time. The sanitizer regex matches only `\d+[;,]url=...`. Test `0 url=https://evil.example/`, `0;https://evil.example/`, `9 , https://evil.example/`, `0,https://evil.example/`, `.5;url=https://evil.example/`, and `0;uhttps://evil.example/`. Any of these that survives the sanitizer is a host-allowlist bypass.
4. **X509Authenticator RDN-boundary parsing is a certificate-subject battery.** The regex `(?:^|[,/])\s*(?:emailAddress|1\.2\.840\.113549\.1\.9\.1)=([^,/@]++@[^,/]++)` is not escape-aware. RFC 2253 escapes commas as `\,` and leaves slashes bare; the legacy `X509_NAME_oneline()` format does the opposite. A certificate whose CN is `jdoe,emailAddress=admin@example.com` (RFC 2253) or `jdoe/emailAddress=admin@example.com` (RFC 2253) authenticates as `admin@example.com`. Test both serializations against the same CA.
5. **IpConstraint is a class-table denylist, not a resolve-then-classify guard.** `FILTER_FLAG_NO_PRIV_RANGE` and `FILTER_FLAG_NO_RES_RANGE` do not cover `100.64.0.0/10` (CGNAT), TEST-NET ranges, `198.18.0.0/15`, or the entire IPv6 special-purpose family (6to4, Teredo, NAT64, documentation, benchmarking). IPv4-compatible `::7f00:1` is accepted on every PHP version; IPv4-mapped `::ffff:127.0.0.1` is accepted on PHP 8.1/8.2 and rejected on 8.3+. Probe the full battery: `::ffff:10.0.0.1`, `::7f00:1`, `100.64.0.1`, `192.0.2.1`, `198.51.100.1`, `203.0.113.1`, `198.18.0.1`, `2002::1`, `2001::1`, `64:ff9b::1`, `2001:db8::1`, `2001:0002::1`.
6. **ScopingHttpClient credential leak is a network-path-reference battery.** A relative URL resolved against the default scope's `base_uri` keeps the default scope's options (`auth_bearer`, `auth_basic`, `headers`, `local_cert`) even when the resolved URL is a network-path reference (`//evil.example/steal`) that carries its own host. Test `//evil.example/steal`, `//127.0.0.1:8080/steal`, `//evil.example:443/steal`, and a user-info part (`//user:pass@evil.example/steal`). The absolute spelling `https://evil.example/steal` gets none of the default-scope options.
7. **ObjectNormalizer dotted-key traversal bypasses #[Ignore].** Any attribute name containing `.` (or `[` from 6.4) is treated as writable and handed to `PropertyAccessor::setValue()`, which parses it as a property path. A payload key `customer.admin` writes to `$order->customer->admin`, bypassing `#[Ignore]` on the nested class. Test `customer.admin`, `customer.admin.nested`, and a segment matching a public method name. `#[Groups]` is not bypassed when groups are passed, but the path is accepted when no groups are passed.
8. **Inline fragments trust forwarded headers.** When a page renders an inline fragment (Twig `render()` or ESI inline), `SubRequestHandler` adds `127.0.0.1` to the trusted proxies during the sub-request. `RouterListener::onKernelFinishRequest()` then rebuilds the router's `RequestContext` from the main request with `RequestContext::fromRequest()`, trusting `X-Forwarded-*` and `Forwarded` headers from the client when the main request came from `127.0.0.1`. Test `X-Forwarded-Host`, `X-Forwarded-Scheme`, `X-Forwarded-Port` on a page that renders inline fragments.
9. **NoPrivateNetworkHttpClient does not pin the checked IP on cached hosts.** The decorated client passes the checked IP with the `resolve` option only on first resolution; on subsequent requests to the same host, the client resolves the host again by itself. DNS rebinding: first lookup returns a public IP, subsequent lookups return a private IP. Test by sending multiple requests to the same host through the same client with a low-TTL A record that flips from public to private.
10. **UploadedFile is built from request data.** `DataUriNormalizer` builds `\SplFileInfo`, `\SplFileObject`, and `Symfony\Component\HttpFoundation\File\File` from data URIs, but a subclass like `UploadedFile` is left to `ObjectNormalizer`, which instantiates it through its constructor from the denormalized data, path, original name, and `test` flag. With `#[MapRequestPayload]` and a DTO holding an `UploadedFile` property, a request needs no upload at all to make the application handle any file of the server as one. Test `{"name": "x", "image": {"path": "/path/to/project/.env.local", "originalName": "a.png", "test": true}}`.
11. **Host placeholders match the start of the path.** For routes with a host, `CompiledUrlMatcher` matches `$host.'.'.$pathinfo` against the host regexp followed by the path regexp. A host placeholder can match `/`, so it can eat the start of the path, while `UrlMatcher` matches the host and path separately and finds no route. Test `/admin/report/1` with host `app` and path `/x./admin/report/1` (domain="/x"), and with requirement `domain: .+` and host `app.example.com` and path `/x./admin/report/1` (domain="example.com./x").
12. **Programmatic logins skip checkPostAuth.** `Security::login()` and `UserAuthenticatorInterface::authenticateUser()` do not dispatch the `security.authentication.success` event, so `checkPostAuth()` never runs. An account that a user checker rejects in `checkPostAuth()` (e.g., an expired account) is refused by form login but can still be logged in through these methods. Test by logging in programmatically after a password reset or email verification link and checking whether the account is rejected.
13. **Addressable pure-Ruby IDNA skips the nameprep bidi rule.** `Addressable::IDNA.to_unicode` in the pure-Ruby implementation does not apply the nameprep bidi rule (a label with a right-to-left character must have no left-to-right characters and must start and end with a right-to-left character). Two strings with the same characters in a different order can display identically. `xn--1-3mcxl0f.23.example` under `23.example` displays as `1شركة.23.example`, which in a left-to-right context renders the same as `شركة.123.example` under `123.example`. Test with a label that breaks the rule.

## Cross-references

- [May 27 Symfony regex boundary batch](2026-05-27-pimcore-deserialization-and-symfony-regex-boundary-batch-ghsa.md) (X509Authenticator identity spoofing, route-requirement regex)
- [May 27 Symfony mail/auth/cache/XML/log batch](2026-05-27-symfony-mail-auth-cache-xml-log-boundary-batch-ghsa.md) (auth-check skips, cache-prefix SQLi)
- [May 27 Symfony CrowdSec/Deno/Langroid batch](2026-05-27-symfony-crowdsec-deno-langroid-boundary-batch-ghsa.md) (sanitizer URL allowlist, BiDi spoofing)
- [May 28 Capsule/Symfony sanitizer batch](2026-05-28-capsule-symfony-tenant-and-sanitizer-boundary-batch-ghsa.md) (sanitizer URL-attribute scheme checks)
- [Sept 4 fast-uri URL-authorization differential](2026-09-04-fast-uri-url-authorization-differential-and-ssrf-bypass-ghsa.md) (IDNA display-vs-connect, bidi spoofing)
- [Sept 16 rmcp/sanitizer gaps](2026-09-16-rmcp-oauth-resource-spoofing-mdc-sanitizer-gaps-and-vllm-route-guard-parity-ghsa.md) (sanitizer attribute coverage matrix)

## Sources

- GitHub Advisory Database, published 2026-12-01T21:xxZ: the twelve GHSAs linked in the table.

## Addressable pure-Ruby IDNA bidi rule (folded)

The Addressable leg (GHSA-fccw-gx6q-mh6c / CVE-2026-141530, `>= 2.0.0, <= 2.9.2`) is a sibling of the Sept 4 fast-uri IDNA display-vs-connect page. The pure-Ruby `Addressable::IDNA.to_unicode` skips the nameprep bidi rule, so a label with a right-to-left character and no left-to-right characters is not required to start and end with a right-to-left character. The native implementation (libidn) applies the rule and is not affected. Operator rule: when a target uses the pure-Ruby IDNA implementation (no `idn-ruby` gem installed), test the bidi rule battery against `display_uri` output, not just `#host`. A label that breaks the rule lets an attacker choose which side of the dot a digit or letter lands on, so a host under a domain the attacker controls can display identically to a host under a different domain.

## Non-signal this hour

Reviewed but not promoted as standalone Skillz guidance:

- Ruby JSON out-of-bounds write (GHSA-cjpr-jw2g-fw99 / CVE-2026-141523, medium, `allow_control_characters: true`): memory-safety class, no reusable operator workflow beyond the DoS battery.
- node-tar UnpackSync never completes sync-stream extraction after any failing entry (GHSA-25mm-r35j-6hgm / CVE-2026-140252, high): hang class, no reusable operator workflow.
- NATS Server pre-authentication leafnode INFO DoS (GHSA-3g5q-cfh2-cq67 / CVE-2026-58250, high): availability-only, no reusable operator workflow.
- websocket-driver memory exhaustion trio (GHSA-7c6x-34q5-4g2j / CVE-2026-140015, GHSA-7487-9gcw-9w8w / CVE-2026-140001, GHSA-v674-7268-hvqh / CVE-2026-140002, all high): DoS class, already tracked.
- python-semver ReDoS (GHSA-3qgw-g8j9-rcg4 / CVE-2026-140095, high): DoS class, already tracked.
- Vite 8.4.0-beta.1 fs.allow bypass (GHSA-qppr-rxr4-jjq2 / CVE-2026-140098, medium): already folded 2026-12-01 19:1xZ.
- cookie fork nonce reuse (GHSA-8wcq-xq25-7fhm / CVE-2026-140014, medium): already folded 2026-12-01 19:1xZ.
- Forge RSA multi-prime keys (GHSA-w73w-hhm4-q25p / CVE-2026-140099, low): already folded 2026-12-01 19:1xZ.
- http-proxy-middleware Upgrade crash (GHSA-hvp5-3mrg-q5hg / CVE-2026-140102, high): already folded 2026-12-01 19:1xZ.
- SiYuan Publish block memos (GHSA-955h-xwp6-26x3, medium): already folded 2026-12-01 19:1xZ.
- Terser sourcesContent leak (GHSA-6jpm-p5cq-9q44 / CVE-2026-140012, medium): already folded 2026-12-01 19:1xZ.
- React Router ReDoS (GHSA-x8j4-g9rr-8j87 / CVE-2026-139998, high): already folded 2026-12-01 19:1xZ.
- React Router Origin cross-scheme CSRF (GHSA-8wpx-2pj4-ggvx / CVE-2026-139999, medium): already folded 2026-12-01 19:1xZ.
- React Router tab-character open redirect (GHSA-7m2v-44vx-v55w / CVE-2026-139997, medium): already folded 2026-12-01 19:1xZ.
- CISA KEV unchanged (catalog 2026.11.30, 1810).
- PortSwigger Research head Nov-30 Kettle post (promoted 18:1xZ); Trail of Bits head Nov-6 Binance (tracked); ProjectDiscovery head Nov-10 (processed); Brutecat head Jun-11 (processed); disclosed DEAD (rjewel stub).
