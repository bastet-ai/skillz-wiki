# Auth-exemption parsing, callback write, and config injection wave (7 GHSAs)

**Wave in one line:** path-based auth exemptions that validate a different path form than the upstream resolves, an unauthenticated document callback that both fetches and overwrites, YAML injected through a template parameter into a device config, relational permission rules silently dropped at filter compilation, settings values written into an env file, and control characters smuggled into redirect targets.

All seven advisories were published 2026-12-24T00:30Z. No CVE IDs were assigned in the GHSA records at scan time; cite GHSA IDs. Severity per GHSA metadata. No PoC artifacts ship with the records; validation steps below are derived from the advisory descriptions and must be replayed against a lab instance before any external claim.

## GoDoxy: auth-exemption path form differs from upstream resolution (GHSA-5pqf-4ghr-v979, high)

Before 0.36.0, GoDoxy path-based exemption rules match the raw request path, while the upstream application resolves dot-segment and backslash forms. A request like `/public/..;/admin` matches an exemption for `/public` at the proxy and reaches a protected upstream handler, defeating OIDC or ForwardAuth.

**Operator value:** this is the general "auth filter sees one path, router sees another" pattern. The durable check is a decision table over path spellings (`..;`, backslash, doubled slashes, encoded dots) comparing what the auth layer exempts against what the upstream dispatches.

**Validation:** lab-only. Stand a mock upstream behind the proxy, send the spelling matrix, and record which spellings reach protected routes unauthenticated. Stop at route-reach evidence; do not read real protected content.

## libopenapi-validator: segment-unaware base-path stripping (GHSA-6c7v-9v63-cw3q, critical)

Before 0.16.3, `compatibilityCandidates()` and `stripBaseFromPath()` strip a configured server base path without checking segment boundaries, so `/apistatus` is validated as a public operation under base `/api` while the root router dispatches it to an authenticated handler.

**Operator value:** prefix matching on string boundaries rather than path segments is a recurring authz bypass in API gateways and validators. The probe is always "public prefix plus a suffix character" (no slash between prefix and protected segment).

**Validation:** lab-only with a disposable spec and mock handlers. Confirm the unsegmented concatenation dispatches to the authenticated handler without credentials.

## Filestash OnlyOffice event route: unauthenticated SSRF read-back and read-only save (GHSA-fvmc-q4rr-6chv, high; GHSA-r427-gwc7-qq5w, high)

The `OnlyOfficeEventHandler()` route accepts a status-6 callback with a `url` field and fetches it server-side, returning the response through the overwritten document. The same callback lets a read-only user (including a read-only share link) overwrite the document, because the write path consults a cached Save function rather than the caller's permission. The route is unauthenticated; document-key possession is the only gate.

**Operator value:** two boundaries in one route. First, "webhook/callback writes a file and the file content is readable" is a reliable SSRF read-back oracle that avoids blind SSRF. Second, cached-capability checks (a save function cached at session setup) drift from the live permission model.

**Validation:** lab-only with an owned internal listener as the `url` target and a read-only share account. Prove fetch and overwrite separately; do not point the callback at cloud metadata or production internal services.

## evcc: YAML injection through template parameters into device config (GHSA-2jrp-9xmv-g4w9, high)

`configHasCriticalPlugin()` lets an authenticated user inject YAML into template parameters of the config device or test endpoints. A newline-injected parameter declares a script plugin that executes as the evcc process, bypassing the admin password check.

**Operator value:** template/config endpoints that interpolate caller input into a structured config language are injection sinks, not just "config change" endpoints. The check is whether the parameter lands inside a YAML/JSON/TOML document that a later stage parses and acts on.

**Validation:** lab-only disposable instance. Send a newline-injected parameter and look for a declared script plugin in the resolved config; use a harmless marker command only.

## Directus: relational permission rules with `_and`/`_or` silently dropped (GHSA-m2wm-7cmj-8c83, high)

Between 11.7.0 and 12.8.0, the apply-query filter logic drops permission rules whose `_some` or `_none` sub-filters contain `_and` or `_or`. Users governed by such relational rules can read and update collection items the rule excludes.

**Operator value:** authorization rules expressed in a query DSL can fail open at rule compilation, not at request time. The durable test is to construct the most complex permitted rule (relational operators combined with boolean operators) and check whether enforcement still applies.

**Validation:** lab-only two-user setup with a synthetic relational permission rule. Compare allowed/denied item IDs against the intended policy table.

## Akaunting: settings values written into `.env` (GHSA-c92h-fhm2-8w2x, high)

`SettingController::oneCompany()` and `Installer::updateEnv()` allow an authenticated user to inject arbitrary `.env` keys by saving company name, email, or SMTP values containing double quotes and newlines, overriding `APP_KEY`, `DB_PASSWORD`, or setting `APP_INSTALLED=false` to reopen the installer.

**Operator value:** "config save" endpoints that serialize into an env file are second-order injection sinks. The probe set is quotes plus newline in every free-text setting.

**Validation:** lab-only disposable install. Save a canary newline value and diff the resulting `.env`; never test against a production instance or real credentials.

## Remix-utils: control characters normalize into protocol-relative redirects (GHSA-9vcm-g5f3-vmpf, medium)

Before 11.0.0, `safeRedirect()` does not reject ASCII tab, line feed, or carriage return. A value like slash, tab, then slash-prefixed host is normalized by browsers into a protocol-relative URL.

**Operator value:** redirect validation that only inspects the first character or a regex prefix misses control-character normalization. The durable probe family is tab/LF/CR inserted before the authority in redirect targets.

**Validation:** lab-only with an owned redirector and browser navigation evidence; record the final URL the browser lands on, not just the 302 body.

## What was deliberately not published

Heimdall roles-mode missing authorization (GHSA-92c3-x4f3-q6rg) and FreeScout attachment binding (GHSA-w9j2-wqm5-pcx7) were recorded but not promoted: both are generic authorization gaps without a reusable parsing or lifecycle pattern beyond "check the other route family."
