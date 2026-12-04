# Parser, resource, HTTP, and Rack-boundary batch

Source: GitHub Security Advisories updated 2026-05-13.

This batch is durable because many issues are not classic injection bugs: they are parser differentials, unbounded caches, response panics, and framework edge cases that become exploitable only under weird but valid protocol inputs.

## Advisories covered

- **Snappier framed-input infinite loop**, [GHSA-pggp-6c3x-2xmx](https://github.com/advisories/GHSA-pggp-6c3x-2xmx): malformed SnappyStream frames could hang decompression.
- **Granian WSGI response-header panic**, [GHSA-f5p7-9fr5-8jmj](https://github.com/advisories/GHSA-f5p7-9fr5-8jmj): response header handling could panic and deny service.
- **Granian WebSocket subprotocol panic**, [GHSA-vrg7-482j-p6f6](https://github.com/advisories/GHSA-vrg7-482j-p6f6): unauthenticated WebSocket subprotocol input could panic the server.
- **Micronaut TimeConverterRegistrar cache exhaustion**, [GHSA-8hjv-92q9-g4xj](https://github.com/advisories/GHSA-8hjv-92q9-g4xj): Accept-Language variation populated an unbounded formatter cache.
- **Micronaut ResourceBundleMessageSource cache exhaustion**, [GHSA-3rfq-4wpf-qqw3](https://github.com/advisories/GHSA-3rfq-4wpf-qqw3): Accept-Language variation populated an unbounded bundle cache.
- **PhpSpreadsheet XLSX row-dimension CPU DoS**, [GHSA-7c6m-4442-2x6m](https://github.com/advisories/GHSA-7c6m-4442-2x6m): unbounded row numbers drove excessive work.
- **PhpSpreadsheet SpreadsheetML row-index CPU DoS**, [GHSA-84wq-86v6-x5j6](https://github.com/advisories/GHSA-84wq-86v6-x5j6): unbounded row indexes drove excessive XML reader work.
- **vLLM hidden-state speculative-decoding crash**, [GHSA-83vm-p52w-f9pw](https://github.com/advisories/GHSA-83vm-p52w-f9pw): penalty parameters could crash extract_hidden_states serving paths.
- **vLLM special-token placeholder DoS**, [GHSA-hpv8-x276-m59f](https://github.com/advisories/GHSA-hpv8-x276-m59f): special token placeholders could remotely deny service.
- **ciguard unbounded SCA HTTP body**, [GHSA-xw8c-rrvx-f7xq](https://github.com/advisories/GHSA-xw8c-rrvx-f7xq): the client read response bodies without a size cap.
- **OpAMP unbounded HTTP response bodies**, [GHSA-w2jh-77fq-7gp8](https://github.com/advisories/GHSA-w2jh-77fq-7gp8): client response handling lacked a body budget.
- **phpseclib ASN.1 OID amplification DoS**, [GHSA-3qpq-r242-jqj7](https://github.com/advisories/GHSA-3qpq-r242-jqj7): CVE-2024-27355 mitigation could be bypassed through ASN1::decodeOID allocation.
- **Bouncy Castle excessive allocation**, [GHSA-4cx2-fc23-5wg6](https://github.com/advisories/GHSA-4cx2-fc23-5wg6): certificate/API parsing could allocate excessively.
- **Tomcat resource shutdown/release**, [GHSA-hgrr-935x-pq79](https://github.com/advisories/GHSA-hgrr-935x-pq79): request/resource lifecycle handling could be abused.
- **Tomcat relative path traversal**, [GHSA-wmwf-9ccg-fff5](https://github.com/advisories/GHSA-wmwf-9ccg-fff5): path normalization crossed intended resource boundaries.
- **Tomcat escape/control sequence neutralization**, [GHSA-vfww-5hm6-hx2j](https://github.com/advisories/GHSA-vfww-5hm6-hx2j): control sequences were not neutralized correctly.
- **Tomcat resource shutdown follow-up**, [GHSA-gqp3-2cvr-x8m3](https://github.com/advisories/GHSA-gqp3-2cvr-x8m3): resource shutdown/release flaws remained a durable Tomcat patch target.
- **Addressable template ReDoS**, [GHSA-h27x-rffw-24p4](https://github.com/advisories/GHSA-h27x-rffw-24p4): template parsing could hit catastrophic regular-expression behavior.
- **rdiscount out-of-bounds read**, [GHSA-6r34-94wq-jhrc](https://github.com/advisories/GHSA-6r34-94wq-jhrc): Markdown/native parsing crossed memory-safety boundaries.
- **Rack session decrypt-failure fallback**, [GHSA-33qg-7wpp-89cq](https://github.com/advisories/GHSA-33qg-7wpp-89cq): cookie secret handling could fall back into secretless forgery and Marshal deserialization.
- **Rack invalid Host characters**, [GHSA-g2pf-xv49-m2h5](https://github.com/advisories/GHSA-g2pf-xv49-m2h5): Host allowlists could be bypassed with invalid characters.
- **Rack::Files Content-Length mismatch**, [GHSA-q2ww-5357-x388](https://github.com/advisories/GHSA-q2ww-5357-x388): error responses could disagree on body length.
- **Rack::Sendfile X-Accel-Mapping regex injection**, [GHSA-qv7j-4883-hwh7](https://github.com/advisories/GHSA-qv7j-4883-hwh7): header-controlled mapping could produce unauthorized X-Accel-Redirect behavior.
- **Rack multipart unbounded chunked uploads**, [GHSA-8vqr-qjwx-82mw](https://github.com/advisories/GHSA-8vqr-qjwx-82mw): uploads without Content-Length lacked a hard budget.
- **Rack multipart escape-heavy quoted-parameter DoS**, [GHSA-v6x5-cg8r-vv6x](https://github.com/advisories/GHSA-v6x5-cg8r-vv6x): header parsing could burn resources on escaped parameters.
- **Rack::Directory regex disclosure**, [GHSA-7mqq-6cf9-v2qp](https://github.com/advisories/GHSA-7mqq-6cf9-v2qp): unescaped regex interpolation disclosed root-directory information.
- **Rack best-encoding quadratic complexity**, [GHSA-v569-hp3g-36wr](https://github.com/advisories/GHSA-v569-hp3g-36wr): wildcard Accept-Encoding negotiation could go quadratic.
- **Rack Forwarded semicolon injection**, [GHSA-qfgr-crr9-7r49](https://github.com/advisories/GHSA-qfgr-crr9-7r49): forwarded header parsing could spoof Host and scheme.
- **Rack folded multipart header CRLF preservation**, [GHSA-rx22-g9mx-qrhv](https://github.com/advisories/GHSA-rx22-g9mx-qrhv): improper unfolding preserved CRLF in parameter values.
- **Rack greedy multipart boundary parsing**, [GHSA-vgpv-f759-9wx3](https://github.com/advisories/GHSA-vgpv-f759-9wx3): parser differentials could create WAF bypasses.
- **Rails Active Storage glob injection**, [GHSA-73f9-jhhh-hr5m](https://github.com/advisories/GHSA-73f9-jhhh-hr5m): DiskService globbing could cross file-selection boundaries.
- **Rails Active Storage path traversal**, [GHSA-9xrj-h377-fr87](https://github.com/advisories/GHSA-9xrj-h377-fr87): DiskService path handling could traverse outside intended storage.
- **Rails Active Support number-helper DoS**, [GHSA-2j26-frm8-cmj9](https://github.com/advisories/GHSA-2j26-frm8-cmj9): numeric helpers had resource-exhaustion behavior.
- **Rails Active Storage proxy Range DoS**, [GHSA-r46p-8f7g-vvvg](https://github.com/advisories/GHSA-r46p-8f7g-vvvg): range requests in proxy mode could exhaust resources.
- **Rails Active Storage content-type bypass**, [GHSA-qcfx-2mfw-w4cg](https://github.com/advisories/GHSA-qcfx-2mfw-w4cg): direct-upload metadata could bypass content-type controls.

## Operator triage

1. Patch affected packages and hosted services first where the vulnerable component is internet-facing, tenant-facing, or reachable by untrusted project data.
2. Inventory transitive exposure; many of these bugs live in helpers, plugins, middleware, scanner images, or framework defaults rather than application code.
3. Search logs for boundary probes: encoded paths, unusual headers, oversized bodies, duplicate auth attempts, symlinked project files, private-network URLs, and stored HTML/script payloads.
4. Add regression tests at the trust boundary, not only at the direct vulnerable function. Exercise canonicalized paths, redirects, alternate address syntax, concurrent auth, and malformed protocol inputs.

## Durable controls

- Canonicalize once, authorize after canonicalization, and execute/use only the canonicalized object.
- Give every parser, helper, cache, upload, range handler, and HTTP client explicit byte, item, time, and recursion budgets.
- Treat user-controlled templates, package metadata, project files, identity headers, event fields, and backup archives as untrusted code-adjacent inputs.
- Prefer positive allowlists tied to resolved identities/resources over deny-lists tied to raw input strings.


## December 3 follow-up: Rack multipart boundary extraction is a substring match, not a parameter parse (GHSA-r243-pfwh-7rpx / CVE-2026-142594, low, all supported versions)

`Rack::Multipart::Parser.parse_boundary` locates the boundary with `/\Amultipart\/.*?#{NOT_AFTER_TOKEN_CHAR}boundary(\s*)="?([^";,]+)"?/ni`, i.e. it matches `boundary=` anywhere in the `Content-Type` header, cuts the value at the first `"`, `;`, or `,` even inside a quoted-string, and keeps surrounding whitespace. A conforming parser (RFC 9110 Section 8.3.1, Go `mime.ParseMediaType`, Python `email`, WAF engines built on them) finds a different boundary or none at all. Three legs: (1) `boundary=` inside another parameter's value is accepted (`multipart/form-data; name=" boundary=EVIL"` and `multipart/form-data; x=boundary=AaB03x` both yield a boundary for Rack, while a conforming parser finds no `boundary` parameter; the duplicate-boundary guard added for CVE-2026-125108 counts one occurrence and does not fire); (2) a quoted boundary is truncated at `,` or `;` (`boundary="AaB03x,1"` yields `AaB03x` for Rack, `AaB03x,1` for a conforming parser; fully valid per RFC 2046 Section 5.1.1); (3) whitespace after `=` or before `;` becomes part of the boundary, and quoted-pair escapes like `\"` are not unescaped. Rack's own `Rack::MediaType.params(content_type)["boundary"]` returns `nil` for the in-value shapes while `parse_boundary` returns a value, so Rack is inconsistent with itself. Confirmed end to end against OWASP Coraza with the OWASP Core Rule Set: a rule that blocks an ordinary PHP file upload does not fire on the smuggled form, while the Rack application receives the file.

Operator rules:

1. **WAF/proxy multipart inspection is a parser-differential target, not a boundary check.** The intermediary sees no multipart body or a different set of parts, so form fields and file uploads reach the application uninspected. Fingerprint: any WAF/proxy that inspects `multipart/form-data` with a conforming parser (Go `mime`, Python `email`, Coraza) in front of a Rack app. Test shape: `multipart/form-data; name=" boundary=EVIL"` with a body laid out for the conforming parser's view of the parts; confirm the field/file reaches the app.
2. **Enumerate the boundary-extraction paths, not just the boundary value.** Rack has two: `Rack::MediaType.params(content_type)["boundary"]` (nil for in-value shapes) and `parse_boundary` (returns a value). A check that reads one and trusts the other is the bug. Audit rule: diff the two extractors' outputs on the same header before trusting either.
3. **Duplicate-boundary guards count occurrences, not parameters.** The guard added for CVE-2026-125108 counts one occurrence and does not fire when `boundary=` appears inside another parameter's value. Probe: `multipart/form-data; x=boundary=A; boundary=B` and `multipart/form-data; name=" boundary=EVIL"`.

## December 3 follow-up: Rack multipart CRLF in Content-ID-derived parameter names (GHSA-frgv-948x-h96g / CVE-2026-142590, medium, Rack 3.1.16+/3.2 and 2.2)

The fix for CVE-2026-26962 was incomplete. In Rack 3.1.16+ and 3.2, the parser unfolds folded (obs-fold) `Content-Type` and `Content-Disposition` values but not `Content-ID`. When a part has no usable `Content-Disposition` header, the part's name is taken from `Content-ID`, so a folded `Content-ID` value yields a parameter name containing CRLF. The branch is also reached when a `Content-Disposition` header is present but longer than `CONTENT_DISPOSITION_MAX_BYTES` (1536 bytes), so a part can carry a `Content-Disposition` and still have its name taken from a folded `Content-ID`. In Rack 2.2, the quoted-string pattern used to extract header parameter values matches across line breaks, so a quoted `name` or `filename` containing CRLF is accepted as is, and a bare CR is accepted in a `Content-Type` value. Both cases place a raw CR or LF from a multipart part header into a parameter name in the application's params hash.

Operator rules:

1. **The fallback branch is the untested path.** The fix hardened `Content-Type` and `Content-Disposition` and left the `Content-ID` fallback unchanged. Audit rule: for any multipart parser with an obs-fold unfold, enumerate every header-to-parameter-name path (Content-Disposition, Content-ID, Content-Type) and diff which ones unfold.
2. **Parameter names are protocol-context strings.** Applications that reuse parameter names in HTTP response headers, log lines, or other CRLF-delimited contexts get header injection or log forgery from an unauthenticated attacker with a single request. Probe: a part with `Content-ID: injected-id\r\n value` and no `Content-Disposition` (or a `Content-Disposition` longer than 1536 bytes) and no `Content-Type`, then check the app's response headers and logs for the CRLF-bearing name.
3. **The 1536-byte threshold is a reachable precondition.** A part with a long `Content-Disposition` (> 1536 bytes) falls through to the `Content-ID` branch. Probe: pad `Content-Disposition` past the limit and confirm the name comes from `Content-ID`.

## December 4 follow-up: Rack::Directory lists directories outside the root when `..` follows a symbolic link (GHSA-mhj6-xc86-54m8 / CVE-2026-142593, medium, Rack 2.2.0-2.2.25 / 3.0.0-3.1.23 / 3.2.0-3.2.8)

`Rack::Directory#get` decides whether a request path containing `..` stays inside the root by expanding it lexically with `File.expand_path`, but then joins the original, unnormalized path onto the root and passes it to `File.stat` and `Dir.foreach`. The operating system resolves a symbolic link before applying a `..` that follows it, so when a directory under the root is a symlink, a request such as `/system/../` passes the check while the filesystem lists the parent of the link's target, and `/system/../config/` lists a sibling of the target. Both are outside the root. This results in disclosure of file and directory names, sizes and modification times outside the served tree.

With `public/system` linked to `shared/system`, `File.expand_path("public/system/../")` is `public`, so the request is allowed, but `Dir.foreach("public/system/../")` is evaluated by the kernel as `shared/system/..`, which is `shared`. The climb is bounded to one level above each symlink target, but any further symlink discovered in a listing can be used to climb again. Percent-encoded forms such as `%2E%2E` behave the same way. The `Rack::Files` application that `Rack::Directory` delegates to for files normalizes the path with `Utils.clean_path_info` before touching the filesystem, so file contents outside the root are not readable through this path; only directory listings leak.

`Rack::Directory` documents that it follows symbolic links, meaning that the link's target is served. This issue goes further: the target's parent and siblings become browsable. All supported versions since 2.2.0 are affected. Earlier versions rejected every path containing `..`.

Operator rules:

1. **The check and the filesystem access use different paths.** `check_forbidden` expands lexically; `list_path` joins the original path. The two disagree whenever a symlink is present. Audit rule: on any Rack app with `Rack::Directory` and a symlinked directory under the root, request `/system/../` and `/system/../config/` and confirm the listing is not outside the root.
2. **The Capistrano convention is the common case.** Linking `public/system`, `public/uploads` or `public/assets` into a release-independent `shared/` directory is the common case, and `shared/` typically also holds `config/database.yml`, `config/master.key`, logs and PID files. An unauthenticated attacker obtains the names, sizes and modification times of those entries, and can walk further through any other symlinks found. Probe: `/system/../config/` and `/system/../logs/`.
3. **File contents are not readable through this path.** `Rack::Files` normalizes the path with `Utils.clean_path_info` before touching the filesystem, so only directory listings leak. Do not claim file-content disclosure from this leg.

Validation boundary: lab Rack app, synthetic symlinked directory; never read production data.

## December 4 follow-up: Rack multipart parser searches the load path for every unknown part `charset` (GHSA-58mf-c3jj-277p / CVE-2026-142592, high, Rack 3.0.0-3.1.23 / 3.2.0-3.2.8)

`Rack::Multipart::Parser#tag_multipart_encoding` calls `Encoding.find` once for every `charset` parameter in the `Content-Type` header of a multipart part. When the name is not a known encoding, Ruby's `Encoding.find` attempts to load an encoding library of that name, which searches every directory on `$LOAD_PATH` before failing. Rack rescues the resulting `ArgumentError` and falls back to binary, does not remember the failure, and does not limit the number of `charset` parameters a part may carry. An attacker can send a part whose `Content-Type` contains thousands of unknown `charset` parameters, and each one costs a full load-path search. This results in a denial of service condition for applications that accept multipart requests.

For a name absent from `Encoding.name_list`, `Encoding.find` calls `load_encoding` in `encoding.c`, which requires `enc/<name>.so` through Ruby's internal loader. The lookup is not cached, is not visible to RubyGems or Bootsnap, and costs roughly 3-5 µs per `$LOAD_PATH` entry: about 30 µs on a bare Ruby, about 500 µs in a Bundler application with 200 load-path entries on macOS, and about 2.5 ms per lookup measured on Linux with 167 entries. Each `;charset=x` costs 10 bytes. Existing limits do not bound the attack: the part limit (`RACK_MULTIPART_PART_LIMIT`, 4096) counts parts, not parameters; the 64 KiB part header limit is only enforced when a header spans two reads, so a single header of up to the 1 MiB buffer size is accepted; and part headers count toward the 16 MiB retained-size limit, which allows about 1.6 million lookups per request. A single part with 4000 unknown `charset` parameters (64 KB) takes about 1.7 s to parse in a mid-sized Bundler application; a 1 MB request with 16 such parts takes 27-40 s. Through Puma in a default Rails application, four concurrent 1 MB requests delayed an unrelated health-check endpoint by over 10 s. The result is binary regardless of how many unknown names appear, so none of the lookups beyond the first are useful.

Rack 3.0, 3.1 and 3.2 are affected. Rack 2.2 is not affected by the denial of service: it does not rescue the `ArgumentError`, so the first unknown `charset` aborts parsing after a single lookup.

Operator rules:

1. **The part limit counts parts, not parameters.** `RACK_MULTIPART_PART_LIMIT` (4096) does not bound the number of `charset` parameters in a single part. Probe: a single part with 4000 unknown `charset` parameters and confirm the parse time.
2. **The 64 KiB part header limit is only enforced when a header spans two reads.** A single header of up to the 1 MiB buffer size is accepted. Probe: a single part header with 4000 unknown `charset` parameters and confirm the parse time.
3. **The 16 MiB retained-size limit allows about 1.6 million lookups per request.** A 1 MB request with 16 such parts takes 27-40 s. Probe: a 1 MB request with 16 parts each carrying 4000 unknown `charset` parameters and confirm the parse time.

Validation boundary: lab Rack app, synthetic multipart body; never read production data.

## December 4 follow-up: Rack::QueryParser separator pattern allocates ~48 bytes per space after `&` (GHSA-f7cc-57h7-qrcg / CVE-2026-142591, medium, all supported versions)

`Rack::QueryParser` splits query strings and `application/x-www-form-urlencoded` bodies on the regular expression `/& */n`, which also consumes spaces following each `&`. Matching a long run of spaces with this pattern makes Ruby's regular expression engine allocate about 48 bytes of backtracking state per space, so an input consisting of `&` followed by spaces causes the process to allocate roughly 48 times the size of the input. This results in a denial of service condition through memory exhaustion for applications that parse query strings or form bodies.

A body of `a=1&` followed by 4 MiB of spaces then `b=2` is one separator match. The match is linear in time (about 20 ms) but allocates about 186 MB of transient memory on top of the 4 MiB input, a factor of 46-48 that holds from 256 KiB (14 MB) to 16 MiB (770 MB). The memory is released after the match, so the peak is set by concurrency: with the default 4 MiB `RACK_QUERY_PARSER_BYTESIZE_LIMIT` and Puma's default of five threads, five concurrent requests reach about 1 GB. Applications that raise the limit for large forms scale accordingly; a 30 MiB body allocates about 1.5 GB.

`RACK_QUERY_PARSER_BYTESIZE_LIMIT` bounds the input and therefore the cost per request, but the limit was introduced to cap parsing work at roughly the size of the input, and this multiplies it by about 48. `RACK_QUERY_PARSER_PARAMS_LIMIT` does not apply, since the input contains only one separator.

The same per-byte cost arises from a second pattern in the parser, without any spaces in the input. When a parameter name uses array syntax, `params_hash_has_key?` splits the name on `/[\[\]]+/`; the `+` quantifier makes a long run of `[` or `]` characters allocate the same backtracking state. A body of `a[][b]=1&a[][` followed by 4 MiB of `[` has two parameters, is within the default limits, and allocates about 200 MB while being parsed. Rack 2.2 is additionally affected through `normalize_params`, where the pattern `/\A[\[\]]*([^\[\]]+)\]*/` applied to a long parameter name has the same cost.

All supported versions are affected. The space-consuming separator dates from the first Rack release.

Operator rules:

1. **The byte-size limit bounds the input, not the work.** `RACK_QUERY_PARSER_BYTESIZE_LIMIT` (default 4 MiB) bounds the input, but the parse cost is ~48x the input size. Probe: a 4 MiB body of `a=1&` + spaces + `b=2` and confirm the transient memory.
2. **The params limit does not apply.** `RACK_QUERY_PARSER_PARAMS_LIMIT` does not apply, since the input contains only one separator. Probe: a 4 MiB body of `a[][b]=1&a[][` + `[` x 4 MiB and confirm the transient memory.
3. **Rack 2.2 is additionally affected through `normalize_params`.** The pattern `/\A[\[\]]*([^\[\]]+)\]*/` applied to a long parameter name has the same cost. Probe: a long parameter name with array syntax in Rack 2.2 and confirm the transient memory.

Validation boundary: lab Rack app, synthetic query string; never read production data.
