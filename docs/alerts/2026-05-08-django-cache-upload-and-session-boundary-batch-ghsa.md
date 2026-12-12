# Django cache, upload, and session-boundary batch

**Signal:** The **2026-05-08 22:15 UTC** advisory scan added three Django request/response boundary issues where cache policy, upload framing, and session-cookie variation can quietly cross trust boundaries.

## Advisory cluster

- **`Vary: *` cache leakage**, [GHSA-5hrc-gvxj-w55p](https://github.com/advisories/GHSA-5hrc-gvxj-w55p): Django `UpdateCacheMiddleware` in `Django >=5.2,<5.2.14` and `>=6.0,<6.0.5` could cache responses whose `Vary` header contained `*`, risking private data being stored and served.
- **ASGI upload memory-limit bypass**, [GHSA-w26r-rmm8-9c29](https://github.com/advisories/GHSA-w26r-rmm8-9c29): missing or understated `Content-Length` values could bypass Django's `FILE_UPLOAD_MAX_MEMORY_SIZE` expectation and force large in-memory uploads in affected Django releases.
- **Session cookie cache variation gap**, [GHSA-7h2m-m8vj-598h](https://github.com/advisories/GHSA-7h2m-m8vj-598h): with `SESSION_SAVE_EVERY_REQUEST=True`, responses could fail to vary on cookies when the session was not otherwise modified, letting a cached public page expose another user's session.

## Why this matters

These are cache and framing bugs, not just framework patch notes. Shared caches must never guess whether a response is private, and application upload limits are not a substitute for byte limits at the reverse proxy or ASGI server.

## Triage

1. Patch Django to **5.2.14+** or **6.0.5+** where those trains are used; unsupported series were not fully evaluated, so treat older exposed deployments as suspect.
2. Audit sites using Django's site-cache middleware, CDN caching, or reverse-proxy caching for authenticated or session-adjacent pages.
3. Put upload byte limits at the edge (`client_max_body_size`, Envoy/HAProxy body limits, ASGI server limits), not only in Django settings.
4. Review `SESSION_SAVE_EVERY_REQUEST=True` deployments and any public pages that can touch session middleware while being cacheable.
5. Hunt cache logs for authenticated responses stored with `Vary: *`, absent `Vary: Cookie`, or unexpectedly large ASGI request bodies with missing/short `Content-Length`.

## Durable controls

- Treat `Vary: *`, cookies, authorization headers, and session middleware as hard cache-deny signals unless explicitly proven safe.
- Enforce request-size limits before request bodies reach framework parsers.
- Make cache keys include every identity-bearing dimension or do not cache the response.
- Add integration tests for shared-cache behavior around anonymous-to-authenticated transitions.

## August 7 follow-up: cache grammar, signed-cookie namespaces, and domain validation

An updated Django advisory wave adds six replayable framework-boundary checks:

- [GHSA-qpc8-7fxc-cm4p / CVE-2026-35193](https://github.com/advisories/GHSA-qpc8-7fxc-cm4p): `UpdateCacheMiddleware` could store an authorization-bearing private response without adding `Authorization` to `Vary`.
- [GHSA-8cjm-8mp7-r2xf / CVE-2026-8404](https://github.com/advisories/GHSA-8cjm-8mp7-r2xf): mixed-case or uppercase `Cache-Control` directives could evade case-sensitive cache-policy matching.
- [GHSA-923m-gv2p-w5qp / CVE-2026-48587](https://github.com/advisories/GHSA-923m-gv2p-w5qp): whitespace around individual `Vary` values could make `has_vary_header()` disagree with the cache key.
- [GHSA-3h9f-r86x-qvjx / CVE-2026-48588](https://github.com/advisories/GHSA-3h9f-r86x-qvjx): `UpdateCacheMiddleware` and `cache_page()` could cache cookie-varying responses when a request carried unrelated cookies.
- [GHSA-h7pc-vwp9-298g / CVE-2026-6873](https://github.com/advisories/GHSA-h7pc-vwp9-298g): `HttpRequest.get_signed_cookie()` concatenated cookie name and caller salt into a non-injective namespace, so distinct `(name, salt)` tuples could select the same signing-key namespace.
- [GHSA-8qcx-xf44-272x / CVE-2026-53878](https://github.com/advisories/GHSA-8qcx-xf44-272x): `DomainNameValidator` accepted newline-bearing values. Django's own `HttpResponse` rejects newlines, so header injection requires a separate application or downstream serialization sink.

The affected supported trains are Django before 5.2.15/6.0.6 for the June cache and signed-cookie records, and before 5.2.16/6.0.7 for the July cookie-cache and domain-validator records. Unsupported series were not fully evaluated. Use exact package and commit provenance rather than assuming all older branches behave identically.

### Shared-cache decision matrix

1. Stand up an affected and corrected Django build behind a disposable shared cache. Seed only two synthetic users and one anonymous client; every response body should contain a random principal marker, never real account data.
2. Exercise the same harmless route with no credentials, `Authorization`, a session cookie, an unrelated cookie, and both cookie classes together. Record request identity inputs, response `Cache-Control`/`Vary`, normalized cache key, hit/miss state, stored marker, and returned marker.
3. Repeat each response policy using lower-, upper-, and mixed-case directives. Test `Vary` tokens with normal spacing, leading/trailing whitespace, duplicate fields, and multiple header lines. Preserve raw headers as well as the cache's parsed representation.
4. Use a barrier-controlled two-request proof: the authorized synthetic user warms the cache, then the anonymous client requests the same URL. Reverse the order and repeat with a second user. A bounded positive is a marker crossing principals through a deterministic shared-cache hit.
5. Test framework middleware alone and the deployed CDN/reverse proxy separately. Do not report a data-disclosure path unless the actual cache topology stores and replays the response; helper output or a malformed header by itself is not enough.

### Signed-cookie namespace collision matrix

1. Inventory every application call to `get_signed_cookie(name, salt=...)`, including wrappers. Record the cookie's purpose, tuple `(name, salt)`, serializer, maximum age, and authorization decision reached after verification.
2. Generate pairs whose concatenations are equal but tuple boundaries differ, for example conceptual pairs shaped like `("ab", "c")` and `("a", "bc")`. Use random disposable values and let the affected application produce all signatures; do not obtain or expose `SECRET_KEY`.
3. Sign a marker in the lower-authority context, present it under the colliding higher-authority name/salt tuple, and patch the final session, role, or workflow sink to record then deny. Compare a non-colliding pair and the corrected build.
4. The positive boundary is **valid low-context signed value -> colliding `(name, salt)` namespace -> higher-context verifier acceptance**. Acceptance is not automatically account takeover; preserve the downstream purpose and denied authorization sink before assigning impact.

### Validator-to-header sink check

Trace newline-bearing domain values from the exact non-form input path through `DomainNameValidator` to the final consumer. Patch header serializers, redirect builders, email grammar, proxy configuration, and outbound-request constructors to record the raw and normalized value before denying side effects. `CharField` and Django `HttpResponse` are important negative controls because they strip or reject newlines. Report header injection only when an application-specific serializer emits a second synthetic header; validator acceptance alone is a validation mismatch.

Keep cache proofs to isolated caches and fake principals. Never prime shared production caches, retrieve another user's response, forge operational cookies, or send newline canaries to a real downstream service.

## December 12 follow-up: percent-sign SQL injection, dot-segment cache poisoning, GIS file/SSRF boundaries

A coordinated Django 6.1/6.0/5.2 wave (published 2026-12-12 00:15-00:31 UTC, all fixed 6.1.4 / 6.0.11 / 5.2.20) adds replayable framework-boundary checks:

- [GHSA-c7wh-8726-4mmj / CVE-2026-132092](https://github.com/advisories/GHSA-c7wh-8726-4mmj) (critical, 9.8): `range` and `in` lookups are subject to SQL injection in a query involving aliases or key transforms containing percent signs. Django's own `%`-quoting does not protect the alias/transform position, so an attacker-controlled alias or key transform containing `%` can break out of the parameter binding.
- [GHSA-6v66-qxmf-99r3 / CVE-2026-125673](https://github.com/advisories/GHSA-6v66-qxmf-99r3) (medium): `UpdateCacheMiddleware` and `cache_page()` are affected by a bug in `HttpRequest.build_absolute_uri()` that incorrectly normalizes request paths containing `.` or `..` segments, allowing an unauthenticated attacker to poison the cache so cached responses are served for unintended URLs.
- [GHSA-fh3p-824r-m74q / CVE-2026-124827](https://github.com/advisories/GHSA-fh3p-824r-m74q) (high): `django.contrib.gis.db.models.RasterField` allows creation of files at attacker-controlled locations via the `name` parameter of a data definition; depending on the raster driver, this could enable remote code execution.
- [GHSA-gmp6-3w93-2w6x / CVE-2026-111362](https://github.com/advisories/GHSA-gmp6-3w93-2w6x) (medium): `django.contrib.gis.gdal.OGRGeometry` does not restrict external coordinate reference system definitions in GeoJSON input, allowing remote attackers to cause server-side requests to attacker-selected destinations via crafted `crs` members.
- [GHSA-2q44-jvmf-fqjp / CVE-2026-115868](https://github.com/advisories/GHSA-2q44-jvmf-fqjp) (medium): `truncatechars_html` template filter and `Truncator.chars()` (with `html=True`) are subject to a potential XSS attack when certain inputs whose text length matches the truncation length are processed and rendered in an HTML attribute.
- [GHSA-cc89-hg86-h2hx / CVE-2026-111211](https://github.com/advisories/GHSA-cc89-hg86-h2hx) (medium): `BaseGeometryWidget` allows log injection via crafted geometry values.
- [GHSA-863v-qwvv-xg3r / CVE-2026-127929](https://github.com/advisories/GHSA-863v-qwvv-xg3r) and [GHSA-q4vj-h54x-h77f / CVE-2026-119642](https://github.com/advisories/GHSA-q4vj-h54x-h77f) (medium): Django admin changelist allows staff users to enumerate model values via reverse-relation lookups and pk alias lookups.
- [GHSA-hp5x-9rj6-742r / CVE-2026-132809](https://github.com/advisories/GHSA-hp5x-9rj6-742r) (medium): `OGRGeometry.wkb` allocates an undersized buffer for geometries larger than 4 GB.

The affected supported trains are Django before 5.2.20/6.0.11/6.1.4. Unsupported series were not fully evaluated. Use exact package and commit provenance rather than assuming all older branches behave identically.

### Percent-sign SQL injection matrix

1. Inventory every application call to `.filter(field__range=...)`, `.filter(field__in=...)`, and `.filter(field__transform__range=...)` where the alias or key transform is derived from user input, request parameters, or query-string-controlled column names.
2. Build a disposable Django lab with a synthetic table and a synthetic marker row. Submit `range`/`in` lookups whose alias or key transform contains `%` (e.g. `%`, `%%`, `%s`, `%(name)s`). Record the raw SQL, the parameter binding, and the returned rows.
3. The positive boundary is **attacker-controlled alias/transform with percent signs -> parameter-binding break -> arbitrary SQL execution as the app DB role**. Confirm the app DB role grants before sizing impact.
4. Compare against the corrected build (5.2.20+/6.0.11+/6.1.4+). Do not report the finding unless the corrected build rejects the same input.

### Dot-segment cache-poisoning matrix

1. Stand up an affected and corrected Django build behind a disposable shared cache. Seed two synthetic users and one anonymous client; every response body contains a random principal marker.
2. Exercise the same harmless route with `.` and `..` segments in the path (e.g. `/a/./b/../c/`). Record the normalized cache key, the stored marker, and the returned marker.
3. The positive boundary is **unauthenticated request with dot-segment path -> cache key collision -> cached response served for unintended URL**. Confirm the actual cache topology stores and replays the response; helper output alone is not enough.
4. Repeat with `cache_page()` and `UpdateCacheMiddleware` separately. Do not report a data-disclosure path unless the actual cache topology stores and replays the response.

### GIS file/SSRF boundaries

1. For `RasterField`, inventory every application call to `RasterField(name=...)` where `name` is derived from user input. Build a disposable lab with a synthetic raster file and a synthetic marker. Submit `name` values containing `../`, absolute paths, and null bytes. Record the final file path and the driver's behavior.
2. For `OGRGeometry`, inventory every application call to `OGRGeometry(geojson=...)` where the GeoJSON is derived from user input. Submit GeoJSON with crafted `crs` members containing `http://`, `https://`, and `file://` URLs. Record the outbound request and the response.
3. The positive boundary is **attacker-controlled `name`/`crs` -> file creation or outbound request -> attacker-selected destination**. Confirm the raster driver and the GeoJSON parser before sizing impact.
4. For `truncatechars_html`, inventory every template call to `{{ value|truncatechars_html:N }}` where `value` is derived from user input. Submit inputs whose text length matches the truncation length. Record the rendered HTML attribute and the browser's interpretation.
5. For `BaseGeometryWidget`, inventory every admin form call to `BaseGeometryWidget` where the geometry value is derived from user input. Submit crafted geometry values containing newlines, carriage returns, and null bytes. Record the log output.

Keep proofs to disposable labs and synthetic markers. Never read production raster files, geometry values, or admin logs.
