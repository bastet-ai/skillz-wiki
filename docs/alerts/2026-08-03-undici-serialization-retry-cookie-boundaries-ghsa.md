---
title: undici request serialization, retry framing, and cookie-attribute boundaries
---

# undici request serialization, retry framing, and cookie-attribute boundaries

Source: reviewed GitHub Security Advisories published August 3, 2026. These records expose three distinct HTTP-client trust boundaries: a duck-typed body property bypassing header validation, retry state becoming detached from downstream framing metadata, and structured cookie fields being reparsed as raw attributes.

Primary sources:

- [GHSA-m8rv-5g2x-5cg5 / CVE-2026-15157](https://github.com/advisories/GHSA-m8rv-5g2x-5cg5): blob-like `.type` CRLF injection;
- [GHSA-8xcm-r25x-g524 / CVE-2026-16728](https://github.com/advisories/GHSA-8xcm-r25x-g524): retry-interceptor response framing mismatch; and
- [GHSA-v3r7-h72x-cjcm / CVE-2026-16729](https://github.com/advisories/GHSA-v3r7-h72x-cjcm): cookie `domain` and `unparsed` attribute injection.

Affected lines are undici before 6.28.0, 7.x before 7.29.0, and 8.x before 8.9.0. Confirm the exact API path: native `Blob` and `fetch()` do not satisfy the blob-like advisory's stated preconditions, retry desynchronization requires `interceptors.retry()` plus downstream forwarding, and cookie injection requires attacker influence over `setCookie()`'s structured fields.

!!! warning "Raw-byte local harnesses only"
    Use an isolated Node process, owned raw HTTP listeners, fake cookies, synthetic response bodies, and one connection at a time. Never target a shared proxy, inject real authorization/session headers, desynchronize user traffic, or forward malformed framing beyond the lab.

## Boundary map

| Surface | Trusted representation | Later sink | Bounded positive |
| --- | --- | --- | --- |
| blob-like request body | object passes blob-like shape checks | `.type` is serialized as `Content-Type` without the ordinary value validator | raw listener observes an extra inert canary header boundary |
| retry interceptor | first upstream response exposes length/range metadata | resumed body is forwarded with stale first-response framing | downstream recorder receives header length different from delivered synthetic bytes |
| cookie serializer | caller supplies structured `domain` or `unparsed` data | semicolons are interpreted as additional cookie attributes | parser records an attribute not represented by the intended structured field |

## 1. Record blob shape and raw request bytes

1. Exercise `request()`, `stream()`, `pipeline()`, and `dispatch()` only where the application actually exposes them. Keep `fetch()` and native `Blob` as negative controls.
2. Build a hand-rolled blob-like object or use the application's real adapter. Give it a fixed synthetic body, valid `size`, stream method, and ordinary media type; record which duck-typing predicate accepts it.
3. Change only `.type` to contain a CRLF-delimited inert header such as `X-Skillz-Canary: <random>`. Do not include a second request, `Content-Length`, `Transfer-Encoding`, authentication, or routing headers.
4. Capture the complete request bytes at an owned one-shot listener and close the connection. Compare an explicit `content-type` header, native `Blob`, `fetch()`, malformed non-blob objects, and fixed releases.

Report **untrusted adapter field -> blob-like branch -> raw HTTP/1 serializer emits a second canary header**. Do not call it request smuggling unless a separately approved two-hop parser differential proves a second request reaches another message slot.

## 2. Bind retry output to final framing

Use an owned upstream that emits deterministic synthetic bytes and a downstream recorder that never serves another user. Enable `interceptors.retry()` explicitly.

1. Baseline a complete `200` response and a standards-consistent partial response.
2. Reproduce the advisory's state transition with a first `206` carrying a controlled `Content-Range`, a deliberately mismatched `Content-Length`, and an early close, followed by the exact range response requested by the client.
3. Record every upstream request/range, first and final response headers, retry state, bytes delivered to the application, headers exposed to the application, and bytes/headers the mock gateway would serialize downstream.
4. Compare retry disabled, no downstream header forwarding, connection close after the response, consistent range metadata, and fixed releases.

The bounded positive is **malformed owned upstream partial response -> retry resumes synthetic body -> application receives body length N with stale exposed `Content-Length` M -> isolated downstream recorder preserves the mismatch**. This proves a response-framing primitive, not cross-user impact. Do not pipeline a victim request or test production intermediaries.

## 3. Keep cookie fields structured through serialization

Call `setCookie()` directly or through the application's reachable wrapper using a fake cookie name/value. Parse the serialized result with an independent cookie parser and record the resulting attribute multimap.

| Field | Baseline | Inert boundary case |
| --- | --- | --- |
| `domain` | owned hostname | hostname followed by `; SameSite=None` |
| `unparsed` entry | `X-Canary=value` | `X-Canary=value; HttpOnly` |
| explicit flags | structured `httpOnly`, `secure`, and `sameSite` | duplicate/conflicting raw forms |

Do not place these cookies in a real browser session. The positive is **one structured caller field -> serializer emits multiple attributes -> independent parser observes an extra attribute not authorized by the structured model**. Prove the target application lets an untrusted tenant or request field reach `domain` or `unparsed`; undici alone does not establish that reachability.

## Reporting checklist

- [ ] Exact undici version, API, interceptor, adapter, and downstream-forwarding preconditions are recorded.
- [ ] Native `Blob`, `fetch()`, retry-disabled, and structured-cookie controls are included.
- [ ] Request and response evidence is raw-byte or parser-recorder output from owned one-shot listeners.
- [ ] Canaries contain no credentials, real cookies, internal URLs, or executable request fragments.
- [ ] Fixed 6.28.0, 7.29.0, or 8.9.0 behavior is replayed.
- [ ] Header injection, response framing, and cookie-attribute injection are reported as separate primitives.
## November 30 follow-up: http4s `ResponseCookie.render` does not escape attribute delimiters (GHSA-7qh7-rghh-698h / CVE-2026-69211, medium, fixed 0.23.35 / 1.0.0-M47)

`ResponseCookie.render` writes the cookie `name`, `content`, `domain`, `path`, and `extension` fields verbatim, with no sanitization of `;` or control characters. An application that places attacker-controlled data into any of these fields lets the attacker inject additional cookie attributes (`Domain=`, `Path=`, `SameSite=None`, etc.) by embedding `; `, widening the cookie's scope or downgrading its protections. CR/LF in a field also threatens header splitting on backends that do not strip them. The fix strips control characters from all five fields and strips semicolons from `content`, `name`, `path`, and `domain` (the `extension` field is a single value and must allow semicolons as a delimiter, so sanitization there remains the caller's responsibility).

- **Structured-field-to-raw-attribute reparse, the undici cookie-injection sibling.** The undici `setCookie()` leg (this page, section 3) is the same primitive in a different library: a caller-supplied structured field is reparsed as raw attributes by the serializer. The http4s variant is sharper because the fields are *rendered*, not parsed, so the injection is a one-line `; SameSite=None` in the `domain` field.
- **Battery:** enumerate every application that constructs a `ResponseCookie` (or equivalent) from user-influenced data, `name`, `content`, `domain`, `path`, `extension`, and send each field with a `; SameSite=None` and a `; Domain=<attacker-host>` payload. The positive is an extra attribute in the `Set-Cookie` header that the application did not authorize.
- **Fingerprint:** the bug is in the serializer, not the caller, so the same application is safe behind a fixed library and vulnerable behind an unfixed one. Check the library version, not the application code.
- **Same-class sibling:** the undici `setCookie()` leg (this page, section 3) and the Electron SameSite-not-applied-to-link-opened-windows leg (debug-mode page) are the other cookie-attribute boundaries. Run the same battery on every cookie-rendering path in scope.

## December 1 follow-up: cookie crate private cookie nonces repeat in processes that fork (CVE-2026-140014 / [GHSA-8wcq-xq25-7fhm](https://github.com/advisories/GHSA-8wcq-xq25-7fhm), medium, cookie >= 0.14.0 < 0.18.3 and >= 0.11.3 < 0.12.0)

Private cookies are sealed with AES-256-GCM using a random 96-bit nonce. Affected versions drew the nonce from `rand`'s thread-local generator, `rand::thread_rng()`. That generator hands out bytes from an internal buffer and only notices that the process has forked when the buffer is refilled. A process that forks therefore continues, in both the parent and the child, from the same buffered bytes, and the private cookies sealed first on each side of the fork use the same nonces.

Durable axes:

1. **The `rand::thread_rng()` buffer is not fork-safe.** The battery for any Rust web application that forks: check whether the `rand::thread_rng()` buffer is refilled after the fork. A buffer that is not refilled after the fork is a nonce-reuse surface. Fingerprint: grep the Rust source for `rand::thread_rng()` and check whether the buffer is refilled after the fork.
2. **The nonce-reuse surface is a cryptographic primitive.** The battery for any AES-GCM consumer: check whether the nonce is unique per seal. A nonce that is not unique per seal is a cryptographic primitive. Fingerprint: grep the AES-GCM consumer for the nonce generation and check whether the nonce is unique per seal.
3. **The fork-safety surface is a deployment shape.** The battery for any Rust web application that forks: check whether the application forks. A fork that is not handled is a nonce-reuse surface. Fingerprint: grep the Rust source for `fork()` and check whether the application handles the fork.

Validation boundary: disposable Rust web application, synthetic private cookies, no production traffic; never capture real cookies.
