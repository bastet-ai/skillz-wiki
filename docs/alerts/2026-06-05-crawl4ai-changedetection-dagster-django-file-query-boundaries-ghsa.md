# Crawl4AI, changedetection.io, Dagster, and Django file/query boundary batch

Source: GitHub Security Advisories REST API, updated 2026-06-05.

This batch is durable because the advisories map to reusable offensive testing patterns: **browser automation APIs crossing `file://` into host file reads**, **backup/XML import paths crossing into local file disclosure**, **workflow gRPC notebook paths crossing directory boundaries**, and **Django ORM helper kwargs crossing into SQL syntax**. Use the workflows only in authorized labs or explicitly scoped assessments.

## What changed

- **Crawl4AI Docker API `file://` local file inclusion**, [GHSA-vx9w-5cx4-9796](https://github.com/advisories/GHSA-vx9w-5cx4-9796) / CVE-2026-26217: `crawl4ai` before `0.8.0` accepted `file://` URLs on Docker API endpoints including `/execute_js`, `/screenshot`, `/pdf`, and `/html`. When those endpoints are reachable without a strong access gate, a caller can make the browser/runtime read files from the server-side container or host filesystem context.
- **Crawl4AI Docker API hooks RCE**, [GHSA-5882-5rx9-xgxp](https://github.com/advisories/GHSA-5882-5rx9-xgxp) / CVE-2026-26216: the Docker API `/crawl` endpoint accepted a `hooks` parameter containing Python code executed with `exec()`, and allowed `__import__`, letting unauthenticated callers on exposed API deployments import modules and execute commands.
- **changedetection.io backup-restore local file read**, [GHSA-8757-69j2-hx56](https://github.com/advisories/GHSA-8757-69j2-hx56) / CVE-2026-43891: affected `changedetection.io` versions trusted restored watch snapshot paths from backup ZIP contents. A crafted backup could preserve attacker-controlled watch/history metadata that later resolves to local files readable by the application process.
- **changedetection.io XML/RSS XPath XXE**, [GHSA-v7cp-2cx9-x793](https://github.com/advisories/GHSA-v7cp-2cx9-x793) / CVE-2026-41895: XML/RSS include-filter parsing used `lxml` XML parsing without explicitly disabling external entity resolution in the affected path. Watches that parse attacker-controlled XML/RSS with XPath include filters may expose local-file or network-backed entity behavior, depending on runtime parser defaults.
- **Dagster gRPC notebook local file inclusion**, [GHSA-h7x8-jv97-fvvm](https://github.com/advisories/GHSA-h7x8-jv97-fvvm) / CVE-2025-51481: Dagster before `1.10.16` let callers with access to the gRPC server supply traversal sequences in `ExternalNotebookData.notebook_path`, bypassing the intended notebook extension check and reading arbitrary files reachable by the Dagster process.
- **Django ORM dictionary-expansion SQL injection family**, [GHSA-6w2r-r2m5-xq5w](https://github.com/advisories/GHSA-6w2r-r2m5-xq5w) / CVE-2025-57833, [GHSA-hpr9-3m2g-3j9p](https://github.com/advisories/GHSA-hpr9-3m2g-3j9p) / CVE-2025-59681, [GHSA-frmv-pr5f-9mcr](https://github.com/advisories/GHSA-frmv-pr5f-9mcr) / CVE-2025-64459, [GHSA-rqw2-ghq9-44m7](https://github.com/advisories/GHSA-rqw2-ghq9-44m7) / CVE-2025-13372, [GHSA-gvg8-93h5-g6qq](https://github.com/advisories/GHSA-gvg8-93h5-g6qq) / CVE-2026-1287, and [GHSA-6426-9fv3-65x8](https://github.com/advisories/GHSA-6426-9fv3-65x8) / CVE-2026-1312: multiple Django releases fixed SQL injection primitives where attacker-influenced dictionaries were expanded into ORM helper kwargs such as `QuerySet.annotate()`, `QuerySet.alias()`, `QuerySet.aggregate()`, `QuerySet.extra()`, `values()`, `values_list()`, `FilteredRelation`, `Q()`, `filter()`, `exclude()`, and `get()` across backend-specific paths.
- **Django PostGIS `RasterField` band-index SQL injection**, [GHSA-mwm9-4648-f68q](https://github.com/advisories/GHSA-mwm9-4648-f68q) / CVE-2026-1207: PostGIS raster lookups accepted a user-influenced band index that could cross into SQL syntax when applications expose raster lookup parameters.

## Operator triage

1. Search asset inventories for exposed Crawl4AI Docker/API deployments, AI crawling services, screenshot/PDF/HTML render workers, or agent tools that wrap Crawl4AI endpoints.
2. Prioritize Crawl4AI instances where `/crawl`, `/execute_js`, `/screenshot`, `/pdf`, or `/html` are reachable from user-controlled jobs, unauthenticated network positions, shared workspaces, or low-trust tenants.
3. Search changedetection.io targets for administrative backup restore access, watch import workflows, XML/RSS monitors, and XPath include filters applied to attacker-controlled feed responses.
4. Search orchestrator inventories for Dagster gRPC servers, user-code deployments, notebooks exposed through Dagster metadata, and network paths where a tester or lower-privileged service can call notebook data APIs.
5. Search Django code for patterns that unpack request, JSON, form, GraphQL, or tenant-config dictionaries directly into ORM methods: `annotate(**data)`, `alias(**data)`, `aggregate(**data)`, `extra(**data)`, `filter(**data)`, `exclude(**data)`, `get(**data)`, `Q(**data)`, or `FilteredRelation(..., **data)`.
6. For Django, prioritize PostgreSQL, MySQL, and MariaDB apps that expose advanced filtering, reporting, analytics, saved-search, data-grid, or admin-builder features where users influence field aliases, connectors, or annotation names.

## Replayable validation boundaries

### Crawl4AI `file://` API proof

Use a disposable Crawl4AI lab or an explicitly approved non-production service. Do not request real secrets.

1. Create an inert marker file in the Crawl4AI runtime context, for example `/tmp/skillz-crawl4ai-marker.txt` with a unique string.
2. Send the target API path a server-side URL of `file:///tmp/skillz-crawl4ai-marker.txt`. For `/execute_js`, use a harmless script that returns page/body text; for `/html`, request the rendered content directly.
3. Vulnerable result: the API response, screenshot/PDF text extraction, or HTML output contains the marker content from the local filesystem.
4. Capture endpoint, auth state, package version, container/runtime identity, exact `file://` URL, and marker-only output. Avoid `/etc/passwd`, `/proc/self/environ`, SSH keys, cloud credentials, and application config files.

### Crawl4AI hooks execution canary

1. In a lab Docker API instance, enable only the minimum feature set needed to reproduce `/crawl` hooks behavior.
2. Submit a `/crawl` request whose hook code does not run OS commands; instead have it import a harmless module and write/return a marker value inside the crawler result path.
3. Vulnerable result: hook code supplied by the API caller executes server-side and can import modules through `__import__`.
4. Capture endpoint exposure, auth state, hook configuration, package version, and marker-only output. Do not include command-execution payloads in public reports.

### changedetection.io crafted backup local-read proof

Keep this in a lab unless the client explicitly approves backup-restore testing.

1. Create a lab changedetection.io instance with a marker file outside the watch data directory.
2. Build a backup ZIP that restores a watch directory and a controlled `history.txt`/snapshot reference matching the advisory's trust-boundary pattern.
3. Restore the backup through the normal UI/API path using an authorized admin-equivalent account.
4. Trigger the restored watch history/snapshot display path.
5. Vulnerable result: the application reads or displays marker content from outside the intended restored watch data.
6. Capture backup structure, restored watch UUID, version, request path, and marker-only evidence. Do not use production backup archives or sensitive local paths.

### changedetection.io XML/RSS XXE canary

Use a canary XML feed and a marker file; do not exfiltrate real files.

1. Host a controlled XML/RSS response with a DOCTYPE/entity referencing only the marker file path available in the lab runtime.
2. Configure a watch that fetches the canary feed and enables an XPath include filter, forcing the XML helper path.
3. Trigger the watch fetch and compare parser output, diff text, logs, and outbound callbacks if using a network entity canary.
4. Vulnerable result: the marker entity is expanded or the parser attempts the controlled external lookup.
5. Capture parser behavior, dependency versions, watch configuration, and marker-only output.

### Dagster gRPC notebook path traversal proof

Only test gRPC paths where access is in scope.

1. Create a Dagster lab with a legitimate notebook path and a marker file outside the notebook directory.
2. Call the same notebook-data gRPC method used by the environment with a traversal value in `notebook_path`, adjusted to reach the marker file while preserving any extension constraints the target enforces.
3. Vulnerable result: the response returns marker file content rather than rejecting the path as outside the notebook root.
4. Capture Dagster version, gRPC reachability, caller identity, supplied `notebook_path`, and marker-only response.

### Django ORM kwargs injection proof

Prefer source review plus a tiny canary harness over blind production payloads.

1. Identify a route where user-controlled dictionaries flow into ORM kwargs by expansion.
2. Reproduce in a lab with the same Django minor version and database backend.
3. Use a harmless alias/connector canary that changes generated SQL shape without reading unrelated rows or modifying data. Confirm through query logging, generated SQL inspection, or a controlled fixture table.
4. Vulnerable result: attacker-controlled dictionary keys or `_connector` values appear as SQL syntax rather than quoted identifiers/validated operators.
5. Capture code path, Django version, database backend, generated SQL excerpt, and controlled fixture result. Do not run destructive SQL or time-based payloads against production.

## Reporting heuristics

- Frame Crawl4AI findings as **render/crawler API local-file boundary** issues. Include whether the vulnerable endpoint is unauthenticated, tenant-accessible, or shielded by an internal gateway.
- Frame changedetection.io backup findings as **trusted backup metadata crossing into application file reads**. Evidence should use a purpose-built backup and marker file only.
- Frame changedetection.io XXE findings as **untrusted feed XML parser configuration** issues. Record the exact watch settings and dependency/parser behavior; avoid overstating impact when entity expansion is blocked by runtime defaults.
- Frame Dagster findings as **workflow control-plane gRPC path containment** issues. Distinguish internet exposure, internal service exposure, and authenticated developer-only reachability.
- Frame Django findings as **user-controlled ORM dictionary expansion** issues, not generic SQL injection. The decisive evidence is the user-controlled dictionary key/value crossing into generated SQL syntax on an affected Django/database combination.
- Keep all proofs marker-only, non-destructive, and scoped to approved systems.

## Sources

- GitHub Advisory Database: [GHSA-vx9w-5cx4-9796 / CVE-2026-26217](https://github.com/advisories/GHSA-vx9w-5cx4-9796)
- GitHub Advisory Database: [GHSA-5882-5rx9-xgxp / CVE-2026-26216](https://github.com/advisories/GHSA-5882-5rx9-xgxp)
- Crawl4AI upstream advisory: [unclecode/crawl4ai GHSA-vx9w-5cx4-9796](https://github.com/unclecode/crawl4ai/security/advisories/GHSA-vx9w-5cx4-9796)
- GitHub Advisory Database: [GHSA-8757-69j2-hx56 / CVE-2026-43891](https://github.com/advisories/GHSA-8757-69j2-hx56)
- changedetection.io upstream advisory: [dgtlmoon/changedetection.io GHSA-8757-69j2-hx56](https://github.com/dgtlmoon/changedetection.io/security/advisories/GHSA-8757-69j2-hx56)
- GitHub Advisory Database: [GHSA-v7cp-2cx9-x793 / CVE-2026-41895](https://github.com/advisories/GHSA-v7cp-2cx9-x793)
- changedetection.io upstream advisory: [dgtlmoon/changedetection.io GHSA-v7cp-2cx9-x793](https://github.com/dgtlmoon/changedetection.io/security/advisories/GHSA-v7cp-2cx9-x793)
- GitHub Advisory Database: [GHSA-h7x8-jv97-fvvm / CVE-2025-51481](https://github.com/advisories/GHSA-h7x8-jv97-fvvm)
- Dagster fix reference: [dagster-io/dagster pull request 30002](https://github.com/dagster-io/dagster/pull/30002)
- GitHub Advisory Database: [GHSA-6w2r-r2m5-xq5w / CVE-2025-57833](https://github.com/advisories/GHSA-6w2r-r2m5-xq5w)
- GitHub Advisory Database: [GHSA-hpr9-3m2g-3j9p / CVE-2025-59681](https://github.com/advisories/GHSA-hpr9-3m2g-3j9p)
- GitHub Advisory Database: [GHSA-frmv-pr5f-9mcr / CVE-2025-64459](https://github.com/advisories/GHSA-frmv-pr5f-9mcr)
- GitHub Advisory Database: [GHSA-rqw2-ghq9-44m7 / CVE-2025-13372](https://github.com/advisories/GHSA-rqw2-ghq9-44m7)
- GitHub Advisory Database: [GHSA-gvg8-93h5-g6qq / CVE-2026-1287](https://github.com/advisories/GHSA-gvg8-93h5-g6qq)
- GitHub Advisory Database: [GHSA-6426-9fv3-65x8 / CVE-2026-1312](https://github.com/advisories/GHSA-6426-9fv3-65x8)
- GitHub Advisory Database: [GHSA-mwm9-4648-f68q / CVE-2026-1207](https://github.com/advisories/GHSA-mwm9-4648-f68q)
- Django security release archive: <https://docs.djangoproject.com/en/dev/releases/security/>

## September 16 follow-up: Crawl4AI Docker API hardcoded default JWT signing key (GHSA-8qrg-7j2f-rf2h / CVE-2026-56265)

`crawl4ai` before 0.8.7 ships a **hardcoded default JWT signing key** in the Docker API server: anyone who knows the published default can forge valid tokens for any user and reach every protected endpoint. This completes the Crawl4AI Docker-API story on this page, the same exposure class as the `file://` LFI and `hooks` RCE entries, but the auth gate itself was forgeable, so "it's behind the JWT gate" was never a mitigation on affected images.

Operator check: when you find an exposed Crawl4AI API server, test the auth layer before treating it as authenticated-only, attempt one request signed with the documented default key (or run unauthenticated first and compare 401 vs 200 surfaces), and record whether any key-configuration banner differs from the default. Positive: a forged-token request reaches a protected route. Proof stays marker-only (list/read a harmless endpoint); the forged token itself is the finding, never crawl real targets or read host files as evidence of auth bypass. Frame as **default-signing-key auth bypass** distinct from missing-auth findings; note that pre-0.8.0 images additionally carry the `file://`/hooks legs above.

- GitHub Advisory Database: [GHSA-8qrg-7j2f-rf2h / CVE-2026-56265](https://github.com/advisories/GHSA-8qrg-7j2f-rf2h)

## September 16 follow-up: changedetection.io browser-step Goto SSRF and browserless file-protocol non-enforcement

Two more fetch-worker advisories extend this page's browser-automation boundary axes (published 2026-09-16T21:32Z):

- **changedetection.io browser-step Goto SSRF**, [GHSA-4jg2-g9g4-7fpp](https://github.com/advisories/GHSA-4jg2-g9g4-7fpp) / CVE-2026-92815: through 0.60.6, the **Goto URL action in browser steps** never validates `optional_value`, so an attacker who can define/modify watch browser steps supplies arbitrary internal URLs and retrieves responses from restricted network locations. Validation note: the page-watch URL may be filtered while the *step-action* URL is a separate sink, enumerate every URL parameter a watch config accepts, not just the primary target field. Proof: lab instance, watch step Goto to an owned callback URL, capture the outbound hit; never probe real internal addresses.
- **browserless `file:` navigation despite `ALLOW_FILE_PROTOCOL=false`**, [GHSA-w2m9-jxm7-c4jp](https://github.com/advisories/GHSA-w2m9-jxm7-c4jp) / CVE-2026-92811: versions 1.44.0-2.56.7 fail to enforce the file-protocol restriction on the **Playwright websocket endpoints** (the CDP/Playwright wire path), even though the env default is deny. A token holder navigates the remote browser to `file://` URLs and reads any file the container process can. This is the protocol-guard parity pattern again: the HTTP navigation path enforced the flag, the websocket control path did not. Replayable check on an owned browserless instance: connect via Playwright over websocket, `goto("file:///proc/self/environ")`-adjacent lab marker file you created, compare against the HTTP-API verdict. Reading your own marker is the proof; never read app config or secret files.

Operator sweep update: for any hosted browser-automation service (Crawl4AI, browserless, Playwright/CDP grids), the protocol/URL guard must be verified **per transport** (REST endpoint vs websocket/CDP session) and **per URL-bearing parameter** (target URL vs step/action URLs). Same reporting discipline as above: marker content only, own callbacks only.

## October 19 follow-up: Crawl4AI Docker API, unauthenticated destination-check bypass via URL userinfo parsing drift on the `fetch_ssl_certificate` side channel ([GHSA-vjf2-p5h6-wg3v](https://github.com/advisories/GHSA-vjf2-p5h6-wg3v) / CVE-2026-112363, medium, 0.8.7-0.9.5)

The unauthenticated Docker API server's destination checks are bypassed with **crafted userinfo**: setting `fetch_ssl_certificate=true` alongside a URL whose userinfo section confuses guard-vs-fetch parsing makes `SSLCertificate.from_url` dial **internal hosts on port 443**, probing reachability and **leaking certificate details** back in the API response. Two durable axes:

1. **The cert-fetch option is a second, separately-unvalidated network sink.** The main crawl path has (imperfect) destination checks; the certificate-prefetch helper dials the URL independently. On any crawler/browser API, enumerate every option that triggers an *auxiliary* network action (SSL prefetch, favicon fetch, screenshot resource load, proxy health check) and re-run the SSRF battery against each, the primary-URL guard covers exactly one dialer.
2. **A TLS handshake is a half-open SSRF oracle.** Even without an HTTP response, the returned certificate (SANs, issuer, internal CA names, hostname) discloses internal topology and which host answered, a reachable/blocked decision table on port 443 plus cert-name fingerprinting, with no payload delivery. Replayable probe on an owned lab instance: `{"urls":["http://x@127.0.0.1/"],"fetch_ssl_certificate":true}`-shaped userinfo variants (guard parses host as `x@…`/empty-host, fetcher dials `127.0.0.1`), compare verdicts; genealogy: fast-uri `@`-split differential (Sept 4 page), mcp-atlassian `\@` userinfo leg (Sept 22 page), userinfo-parsing drift is now a three-product family.

Validation boundary: lab Crawl4AI Docker API only, loopback/synthetic marker listeners with self-signed certs you generate; never dial real internal hosts or harvest third-party certificates.

## November 30 follow-up: Crawl4AI Docker API coordinated seven-leg wave (GHSA-365w-hqf6-vxfg / CVE-2026-56266, critical, <=0.8.6, fixed 0.8.7)

The Nov 30 16:01Z coordinated wave (same 0.8.7 fix line as the JWT-key follow-up above) ships seven legs on the Docker API server, all marker-only:

1. **Arbitrary file write via `output_path`** on `/screenshot` and `/pdf` (CWE-22, 9.1): unvalidated `output_path` lets the caller overwrite any appuser-writable file. Fix: `validate_output_path()` restricted to `CRAWL4AI_OUTPUT_DIR` plus a Pydantic `..`-traversal validator. Operator check: enumerate every path-bearing parameter on every endpoint (`output_path`, `file_path`, `markdown_path`, `screenshot_path`) and confirm the resolved path stays inside the configured output dir; the fix is a per-parameter validator, not a global path check.
2. **SSRF via webhook URL** in `/crawl/job` and `/llm/job` (CWE-918, 8.6): webhook URLs accepted internal/private IPs with no validation; cloud metadata (169.254.169.254), internal services, and Docker networks reachable. Fix: `validate_webhook_url()` with RFC 1918/loopback/link-local/metadata blocklist, enforced at job submission AND send time, `follow_redirects=False`. Operator check: enumerate every outbound-fetch field (webhook URL, callback URL, notification URL), verify the validator runs at submission and at send (not just at enqueue), and confirm redirects are not followed.
3. **Auth bypass on monitor endpoints** (CWE-306, 6.5): monitor router mounted without `token_dep`, so `/monitor/*` (including destructive `/monitor/actions/cleanup`) and the `/monitor/ws` websocket are unauthenticated. Fix: `dependencies=[Depends(token_dep)]` on the router plus an explicit token check on the websocket. Operator check: enumerate every router registration site and diff the dependency lists; a router mounted without the auth dependency is a standing finding, not a one-off.
4. **Stored XSS in monitor dashboard** (CWE-79, 6.1): URLs and error messages rendered via `innerHTML` without escaping; crafted crawl URLs inject stored XSS. Fix: server-side `html.escape()` on all `innerHTML` template injections. Operator check: grep `innerHTML`/`insertAdjacentHTML`/`outerHTML` in the dashboard source and confirm every interpolation is escaped.
5. **Arbitrary JavaScript execution via `/execute_js`** (CWE-94, 8.1): `/execute_js` executes arbitrary JS in the server's browser with `--disable-web-security` enabled, combining JS execution with SSRF. Fix: disabled by default via `CRAWL4AI_EXECUTE_JS_ENABLED`, SSRF blocklist on destination URL, `--disable-web-security` removed from default browser args. Operator check: confirm the endpoint is disabled by default and that the browser args no longer include `--disable-web-security`; a single `/execute_js` call with a harmless script is the proof.
6. **Hardcoded JWT secret key** (CWE-798, 9.8): JWT signing key defaults to `"mysecret"` in public source; anyone can forge valid tokens. Fix: removed default, startup validation rejecting weak/short secrets, auto-generates ephemeral key when JWT enabled but no key set. Operator check: the JWT-key leg is now covered by the September 16 follow-up above; the new shape is the startup-validation + ephemeral-key fallback, which means an attacker who finds the endpoint with no key configured can still forge if the ephemeral key is predictable.
7. **SSRF via direct crawl endpoints** (CWE-918, 8.6): `/crawl`, `/crawl/stream`, `/md`, `/llm` fetch arbitrary user-supplied URLs with no destination validation; a blocklist that only inspects the literal hostname is bypassable via IPv6-mapped IPv4 (`[::ffff:169.254.169.254]`, `[::ffff:10.0.0.1]`), which resolve to blocked ranges but evade the string check. Fix: URL destination validation on all crawl/md/llm entry points, reusing the SSRF blocklist, with IPv6-mapped IPv4 normalized to IPv4 form before the check; `raw://` URLs skipped; validation at request entry, not only at fetch time. Operator check: enumerate every URL-bearing parameter on every crawl/md/llm endpoint, confirm the blocklist runs at request entry (not just at fetch), and test IPv6-mapped IPv4 forms against the blocklist.

Validation rails unchanged: lab Crawl4AI Docker API only, synthetic marker files, owned callbacks, marker-only output.

- GitHub Advisory Database: [GHSA-365w-hqf6-vxfg / CVE-2026-56266](https://github.com/advisories/GHSA-365w-hqf6-vxfg)

## December 10 follow-up: Crawl4AI Docker API body-size limit only checks Content-Length (GHSA-qg4g-7745-xjfg / CVE-2026-145585, high, <=0.9.5, fixed 0.9.6)

The Docker API server's `BodySizeLimitMiddleware` enforces `limits.max_body_bytes` against the `Content-Length` header only. A request with `Transfer-Encoding: chunked` and no `Content-Length` (or a small/forged `Content-Length`) bypasses the cap, and an authenticated caller can stream an oversized body to endpoints like `POST /crawl`, exhausting memory and stopping the single-worker API. The fix line is 0.9.6.

Operator check on any Crawl4AI Docker API deployment: send a chunked-transfer `POST /crawl` (or the equivalent endpoint) with a body larger than the configured `max_body_bytes` and confirm the server rejects it. If it accepts and the worker stalls or the process OOMs, the limit is header-only. Enumerate every request-body-bearing endpoint (`/crawl`, `/crawl/job`, `/llm/job`, `/screenshot`, `/pdf`, `/html`) and verify the body-size check runs on the actual streamed bytes, not just the declared length.

Validation rails unchanged: lab Crawl4AI Docker API only, synthetic marker bodies, marker-only output.

- GitHub Advisory Database: [GHSA-qg4g-7745-xjfg / CVE-2026-145585](https://github.com/advisories/GHSA-qg4g-7745-xjfg)
