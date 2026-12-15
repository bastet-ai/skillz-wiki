---
title: Tika and Leantime secondary file-reference boundaries
---

# Tika and Leantime secondary file-reference boundaries

Two July 30 records expose the same durable file-ingestion question: does an accepted dataset or import request contain a secondary filename that is later interpreted relative to the server filesystem or by a URL-capable file API?

Sources:

- [Apache Tika GHSA-vrmh-37mg-28h3](https://github.com/advisories/GHSA-vrmh-37mg-28h3): the ISA-Tab parser accepts `Study Assay File Name` references that can traverse outside the dataset directory and emit the referenced file into extracted text; and
- [Leantime GHSA-rfxf-9pcf-q3rq](https://github.com/advisories/GHSA-rfxf-9pcf-q3rq): the authenticated Blueprints import path passes caller-selected filenames to `file_get_contents()`, creating local-path and URL-wrapper interpretation boundaries.

The Tika record covers 1.8 through 3.3.1 and 4.0.0-alpha-1. Verify exact fixed releases from the upstream advisory before claiming a version is corrected.

!!! warning "Canary references only"
    Use disposable parser/import roots, one synthetic outside-root file, and owned callback URLs. Never reference environment files, keys, application source, cloud metadata, internal services, or another tenant's uploads.

## Preconditions

- Confirm the exact parser or import route is reached. Merely accepting an archive, directory, or blueprint is not enough.
- Record the service working directory, dataset/import root, path canonicalization, URL-wrapper configuration, process identity, and output channel.
- Create `inside-canary.txt` under the intended root and `outside-canary.txt` in a disposable sibling directory. Give each a random, non-secret marker.
- For URL behavior, run one owned HTTP listener that returns a harmless marker and cannot redirect to non-owned destinations.

## Tika ISA-Tab reference workflow

1. Build a minimal valid ISA-Tab dataset with ordinary investigation, study, and assay files. Establish the extracted-text baseline.
2. Change only `Study Assay File Name`: normal child name, missing name, `../` sibling reference, repeated traversal, absolute path, encoded separator if the surrounding ingestion layer decodes it, and symlink to the outside canary.
3. Instrument the raw field, decoded value, joined path, canonical path, containment decision, file-open target, and extracted output marker.
4. A bounded positive is **accepted investigation metadata -> secondary assay filename resolves outside the dataset root -> only the synthetic outside marker appears in extracted text**.
5. Compare patched and affected builds with the same fixture. Component-aware containment must be evaluated after decoding and symlink resolution.

Do not describe archive extraction traversal unless an archive entry itself writes outside the root; this issue is a secondary-reference read during parsing.

## Leantime blueprint file-selector workflow

1. Capture a normal authenticated Blueprints import request from the exact lab version. Identify the JSON-RPC method and the field that reaches `file_get_contents()` without guessing undocumented schemas.
2. Submit the inside canary, sibling canary, absolute temporary canary, and owned HTTP URL one dimension at a time. Test only URL wrappers enabled in the lab; never use process, archive-to-execution, or filter chains.
3. Record raw filename, PHP wrapper classification, normalized local path or parsed URL, open/fetch target, response marker, and import parser result.
4. Keep local read and outbound fetch claims separate. The owned listener proves server-side fetch; the random outside marker proves local opening.
5. Negative controls: unauthenticated request, unrelated low-role user if object ownership applies, disabled remote wrappers, out-of-root rejection, random nonexistent path, and corrected build.

## Evidence and reporting

Report **manifest secondary filename to outside-root parser read**, **blueprint filename to local file open**, or **blueprint filename to owned outbound fetch**. Include authentication state, exact route/parser, roots, canonical paths, wrapper configuration, marker hashes, callback logs, and fixed controls. Do not infer code execution from `file_get_contents()` or from parser output.

## November 16 follow-up: SSCMS `layerImageUpload`, a copy parameter turns an upload endpoint into an anonymous-download file read ([CVE-2026-129539 / GHSA-j86m-5x66-8h64](https://github.com/advisories/GHSA-j86m-5x66-8h64), high, 7.2.0 through 7.4.0)

Any registered user-center account sends `siteId 0` with crafted `filePaths` entries to the `layerImageUpload` endpoint, and the server **copies referenced server files into the caller's public `sitefiles/home` upload directory**, which is then downloadable anonymously. The endpoint validates the image workflow but never asks where the *source* path lives; the copy step is the read primitive, and the attacker-chosen destination is the exfil channel ([issue 3909](https://github.com/siteserver/cms/issues/3909), [sink at LayerImageUploadController.Submit.cs#L114-L130](https://github.com/siteserver/cms/blob/09ab59b9dd422782d9e1fe54f05088645f7c93e7/src/SSCMS.Web/Controllers/Home/Common/Form/LayerImageUploadController.Submit.cs#L114-L130)).

Operator rules:

1. **Any upload endpoint that accepts a path/URL *source* parameter instead of file bytes is a read primitive.** Validation typically covers the image format or the destination, never the source containment. Hunt pattern: grep upload/image/merge/preview controllers for parameters named `filePath|source|src|path|url` that feed a copy/move/open call.
2. **Pair the read with an attacker-controlled destination.** The escalation here is that the copy lands in a web-served directory the caller can fetch anonymously. Black-box probe (authorized lab only): point one `filePaths` entry at a disposable outside-root marker file you planted, then request the public upload URL for it; the marker reappearing is the whole proof.
3. **Sweep zero/default tenant parameters.** `siteId 0` selects site context from outside any legitimate tenant flow; on any site/tenant-scoped parameter, include 0, empty, and default values in the battery, they often resolve to a shared or root context with weaker checks.

Validation boundary: disposable SSCMS instance, planted marker files only; never copy application config, connection strings, or key material into a public directory even briefly on a shared host.

## November 25 follow-up: two reference-resolving sinks hand you the server's secret files (Eclipse Apoapsis ORT Server reporter-template:// and Posit Package Manager custom-homepage)

1. **ORT Server `reporter-template://` reads (CVE-2026-136863 / [GHSA-chwp-h8jc-px94](https://github.com/advisories/GHSA-chwp-h8jc-px94), high, server 0.1.0-0.83.0).** The file-based configuration providers do not restrict resolved paths to the configured directory: an authenticated user allowed to trigger an ORT run for a *single repository* puts `../` sequences or absolute paths into `reporter-template://` references in the reporter job config, and the reporter worker reads arbitrary files, embedding them **in the generated report**: environment variables, mounted secrets, and cross-tenant shared configuration. Rules: (a) on any CI/analysis/report platform, every URI-scheme config field (`template://`, `file://`, `config://`, scheme-shaped values in job YAML) is a file-read candidate; fuzz `../` and absolute paths in each and check whether the artifact *contains* the file, that is the whole PoC; (b) report artifacts are an exfil channel, the read lands in a downloadable output, no outbound network needed; (c) price by blast radius: single-repo trigger permission reaching **all tenants'** shared config is a horizontal-to-vertical ladder.
2. **Posit Package Manager `/__api__/custom/home/` traversal (CVE-2026-135888 / [GHSA-jp9r-h8vj-r627](https://github.com/advisories/GHSA-jp9r-h8vj-r627), critical, multiple bands before .2/.4/.6 patch levels).** The custom-homepage asset endpoint appends the request URI to a filesystem path; in the **default configuration** (`Server.LandingPage` unset) paths resolve from the filesystem root, so **no `../` sequences are needed at all**: simply request `/etc/passwd`-class paths appended to the endpoint. Scanners that test only for traversal sequences miss it entirely. Rules: (a) for every asset/static-file endpoint, try the plain absolute path appended first, before any encoding tricks, a "no traversal needed" default-config leg is the highest-severity shape; (b) the read runs as the service account, enumerate what that account can read (package store, config, tokens) and prove with one synthetic canary; (c) version-band fingerprinting here is per-branch (2025.09/2025.12/2026.04/05/06/08/09/10/11 each with its own fixed level), fingerprint the exact branch from the product's own version endpoint before claiming exposure.

## December 14 follow-up: Apache Tika Tesseract OCR path-list read, tika-server cert validation, tika-grpc missing auth ([CVE-2026-149058 / GHSA-9ch6-9r4q-99jp](https://github.com/advisories/GHSA-9ch6-9r4q-99jp), medium, Tika 1.7 through 3.3.3 and 4.0.0-alpha-1 through 4.2.0; [CVE-2026-149049 / GHSA-wh8h-fw8j-rr9m](https://github.com/advisories/GHSA-wh8h-fw8j-rr9m), medium, tika-server 4.0.0-alpha-1 and 4.0.0-beta-1; [CVE-2026-148997 / GHSA-3rj6-v66v-chhh](https://github.com/advisories/GHSA-3rj6-v66v-chhh), high, tika-grpc 3.0.0-BETA2 through 3.3.2 and 4.0.0-alpha-1/beta-1)

Three Tika surfaces, one rule: **the parser/server trusts a configuration or input field it never fully validates, and the failure mode is a read or an auth decision, not a crash.**

1. **Tesseract OCR path-list read.** Tika passes files it cannot recognize as images to the `tesseract` program, which treats them as a list of image file paths and OCRs each. A crafted non-image file (possibly embedded in another document) can therefore make tesseract read and OCR **other image files readable by the Tika process**, and the recognized text appears in the extracted output. Rules: (a) any parser that shells out to an external tool with attacker-influenced arguments is a file-read candidate; grep for `tesseract|ffmpeg|convert|gs|pdftotext` invocation sites and check whether the argument list is built from untrusted fields; (b) the probe is a crafted non-image file embedded in a valid document, with a synthetic outside-root image canary planted in a directory the Tika process can read; the canary's OCR text appearing in the extracted output is the whole proof; (c) only installations with Tesseract installed and OCR enabled are affected, fingerprint the OCR configuration before claiming exposure.
2. **tika-server improper certificate validation.** With `clientAuthenticationRequired` true and the trust store missing or incompletely configured, the server starts and validates client certificates against the JVM's default trust store, so a client holding a certificate issued by any public CA authenticates. Rules: (a) any TLS server that falls back to a default trust store when its configured one is missing is a silent-auth-bypass shape; (b) probe with a self-signed or public-CA-issued client certificate against a server whose trust store is deliberately absent or misconfigured, and record the exact trust-store path and JVM default behavior; (c) 3.x is not affected, fingerprint the version band before claiming exposure.
3. **tika-grpc missing authentication.** The gRPC service accepts client calls without a client certificate when started with `--client-auth-required` but without a readable `--trust-cert-collection` file, or with `--client-auth-required` but without `--secure`. Rules: (a) any service that gates on a flag plus a file dependency has a two-part precondition; test the flag-without-file and flag-without-secure branches independently; (b) probe with a plain gRPC client against the unauthenticated endpoint and record the exact flags and file state; (c) 3.3.3 and 4.0.0 fix it, fingerprint the version band.

Validation boundary: disposable Tika instances, synthetic canary images and certificates only; never OCR production documents, never trust a public CA certificate as proof of a Tika-specific bug.

## December 14 follow-up: Joomla JCE file-actions confinement ([CVE-2026-141963 / GHSA-jjcp-2p26-gm8g](https://github.com/advisories/GHSA-jjcp-2p26-gm8g), high, JCE 2.9.90-2.9.99.16 and 3.0.0-3.0.7)

The JCE filesystem used by the File Browser, Image Manager, and other plugins does not check that requested paths are inside the directories set in the user's JCE profile, so an authenticated user with filesystem access can rename, delete, overwrite, and upload files of the allowed types anywhere under the site root. Rules: (a) any CMS file-manager that exposes rename/delete/overwrite/upload through a profile-scoped path is a confinement candidate; (b) probe with a synthetic canary file planted outside the profile directory but inside the site root, then rename/delete/overwrite it through the JCE endpoint and verify the canary changed; (c) the profile directory is the intended boundary, so the proof is a canary outside it that is still reachable; (d) fingerprint the JCE version band before claiming exposure.

Validation boundary: disposable JCE instance, planted canary files only; never rename or delete production files, never overwrite application config.

## December 14 follow-up: Leantime file-download authorization bypass ([CVE-2026-151187 / GHSA-wr2q-49hx-qw4q](https://github.com/advisories/GHSA-wr2q-49hx-qw4q), medium, Leantime prior to 3.10.2)

The `GET /files/get?encName=<hash>` endpoint authorizes project-scoped and owner-restricted file modules but applies no check to files stored under the `client` module, so a low-privileged authenticated user (e.g. Commenter) who knows or obtains the `encName` of a client attachment downloads it without verifying the global `clients.view` permission that protects the client pages themselves.

Operator rules:

1. **Every file-serving endpoint is a separate authz surface from the browse/edit route.** Enumerate the file-serving verbs (`/files/get`, download, export, preview) per resource family and test each against a low-privileged principal; a route that authorizes the project but not the client module is a horizontal-to-vertical ladder.
2. **The encName/hash is the only gate.** The filename is opaque (`encName`), so the attacker needs the hash, not the path. Probe: capture the hash from a legitimate client-attachment context (e.g. a shared link, an email, a project page), then replay it with a low-privileged account and confirm the contents return.
3. **Fingerprint the module-scoped authorization table.** Grep the file-serving code path for the module-to-permission mapping; any module with no entry is a default-allow. The fix shape is a single `clients.view` check on the `client` module, not a per-module allowlist.

Validation boundary: disposable Leantime instance, synthetic client attachments only; never download production client files, never capture real encName values in report artifacts.

## December 15 follow-up: Cornerstone Site Builder `looper_provider_csv_content` directory traversal ([CVE-2026-77796 / GHSA-h7pj-7gxv-7hrm](https://github.com/advisories/GHSA-h7pj-7gxv-7hrm), medium, Cornerstone Site Builder 7.9.8 and earlier)

The `looper_provider_csv_content` parameter is validated with `filter_var` URL validation, which accepts PHP stream wrappers, so an unauthenticated attacker can read arbitrary files on the server via `php://filter` (base64-encoded exfiltration of otherwise unreadable files) and via `http(s)://` URLs (outbound SSRF). The builder is included in the x and pro themes by Themeco.

Operator rules:

1. **`filter_var` URL validation is not a confinement check.** PHP's `filter_var($x, FILTER_VALIDATE_URL)` accepts any scheme, including `php://filter`, `file://`, and `data://`. Grep for `filter_var` with `FILTER_VALIDATE_URL` (or `filter_var` with no scheme allowlist) in any path/URL-handling code and diff against the intended scheme set; the fix is an explicit scheme allowlist plus a resolved-path prefix check, not the validator.
2. **`php://filter` is the exfil channel.** A `php://filter/read=convert.base64-encode/resource=/etc/passwd`-shaped value returns base64 of the file, so even files the attacker cannot read directly (e.g. outside the web root) are exfiltratable through the same parameter. Probe with a synthetic outside-root marker file planted in a directory the builder process can read; the base64 of the marker appearing in the response is the whole proof.
3. **The same parameter is an SSRF sink.** `http(s)://` URLs are accepted, so the builder fetches attacker-controlled URLs server-side. Probe with an owned callback listener and record the exact URL and response handling; never fetch production URLs or internal services.

Validation boundary: disposable Cornerstone instances, synthetic marker files only; never read production config, never fetch internal services, never trust the validator as proof of confinement.
