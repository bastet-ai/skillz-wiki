---
title: Laravel Backpack CRUD admin-panel authority boundaries
---

# Laravel Backpack CRUD admin-panel authority boundaries

Eight Laravel Backpack CRUD records published 2026-08-19/20 expose one durable operator pattern: a low-code Laravel admin panel that treats the `Host` header, the request body, and the client-supplied file extension as trusted input and that applies row-scope or upload-scope policy inconsistently between read, write, and reorder paths. The strongest record is a pre-auth OS command injection path that runs on every HTTP request in production when `exec()` and `curl` are available.

Source records:

- pre-auth OS command injection in `Stats::makeCurlRequest` via attacker-controlled `Host` header: [GHSA-mrc5-3mm3-45c5 / CVE-2026-54182](https://github.com/advisories/GHSA-mrc5-3mm3-45c5);
- CRUD panel query scopes not enforced on Update, Delete, and Reorder (cross-tenant IDOR): [GHSA-vgmv-8xjc-6rch / CVE-2026-54180](https://github.com/advisories/GHSA-vgmv-8xjc-6rch);
- arbitrary file deletion via attacker-controlled `clear_<attr>[]`: [GHSA-8xjm-wqrp-2f25 / CVE-2026-54178](https://github.com/advisories/GHSA-8xjm-wqrp-2f25);
- unverified password change via mass assignment in `MyAccountController`: [GHSA-xpv2-hrfc-hw62 / CVE-2026-54175](https://github.com/advisories/GHSA-xpv2-hrfc-hw62);
- `HasUploadFields` preserves the attacker-supplied file extension: [GHSA-8q2w-pv9p-mjvc / CVE-2026-54177](https://github.com/advisories/GHSA-8q2w-pv9p-mjvc);
- `SingleBase64Image` accepts any base64 payload behind a `data:image` prefix: [GHSA-8hw4-7qjr-3wxg / CVE-2026-54179](https://github.com/advisories/GHSA-8hw4-7qjr-3wxg);
- login-email change without a current-password check: [GHSA-9fw9-8c49-qch8 / CVE-2026-54176](https://github.com/advisories/GHSA-9fw9-8c49-qch8);
- cross-tenant record re-parenting in HasMany/MorphMany relation fields: [GHSA-42vx-43vc-x6pr / CVE-2026-57570](https://github.com/advisories/GHSA-42vx-43vc-x6pr).

Confirm the exact Backpack CRUD version, the `CRUDServiceProvider` / `CRUDServiceProvider::boot()` state, whether `exec()` is available to the web process, and the `public` disk configuration before testing. The `Host`-header RCE path requires `exec()` and `curl` to be available and a web server that does not strip malformed `Host` headers; default hardened nginx/Apache configurations reject many of the required payloads.

!!! warning "Lab-only, synthetic tenants, and marker-only sinks"
    Use a disposable Backpack CRUD install on a synthetic tenant, two lab users (one low-priv, one admin), a denied `exec()` recorder, a denied storage-deleter recorder, and a denied file-writer recorder. Never target production admin panels, real tenant data, shared `public` disks, or real user credential columns. Do not upload shell payloads or execute arbitrary OS commands on production systems.

## Boundary map

| Surface | Intended authority | Untrusted input | Bounded positive |
| --- | --- | --- | --- |
| `Stats::makeCurlRequest` | no user-controlled shell input | `Host` header value on any production request | `exec()` invoked with a crafted shell argument; denied recorder captures the command line |
| CRUD Update/Delete/Reorder | row-scope enforced via `addBaseClause` / `addClause` | record primary key on write operations | out-of-scope record primary key accepted on write path while read path rejects it |
| `clear_<attr>[]` | delete only files belonging to the current record | disk-relative paths in the `clear_<attr>[]` array | denied deleter records a delete outside the record's file set |
| `MyAccountController::postAccountInfoForm` | restricted to `AccountInfoRequest::validationData()` keys | arbitrary `fillable` columns via mass assignment | `password` or `email` field mutated through the account-info endpoint |
| `HasUploadFields` | extension allowlist at the uploader layer | client-supplied file extension | a `.php`-suffixed canary reaches the `public` disk |
| `SingleBase64Image::uploadFiles` | MIME-validated base64 image | any base64 payload behind `data:image` | a non-image payload lands on disk with no recognizable extension |

The finding is the broken binding, not the HTTP 200 or the UI rendering. Capture the input representation, the authorization or scope decision, the canonical database object or file path, and the harmless sink separately.

## 1. Pre-auth `Host`-header command injection

`Backpack\CRUD\Stats::makeCurlRequest` builds a shell command using unescaped input from the HTTP `Host` header and passes it to `exec()`. The vulnerable path is reached from `BackpackServiceProvider::boot()` on every production HTTP request when `exec()` and `curl` are available. A 1-in-100 random gate is the only guard; an attacker retries until the gate is open.

Replayable validation:

1. Stand up a disposable Backpack CRUD install on a lab web server that does **not** strip malformed `Host` headers. Confirm `exec()` is enabled for the web process and `curl` is on `PATH`.
2. Patch `exec()` with a recorder that captures the full command line and rejects before execution. Do not run the command.
3. Send a request with a crafted `Host` header that breaks out of the intended shell argument. The exact shape depends on the version; capture the raw command line the recorder observes.
4. Send a control request with a well-formed `Host` header. The recorder should observe the expected `curl` invocation.
5. Repeat on the fixed build where the `Host` value is escaped or the gate is removed.

A bounded positive is **malformed `Host` header -> `Stats::makeCurlRequest` -> `exec()` invoked with a shell argument containing the attacker's marker**, on the affected build only. Report the exact `Host` shape, the web server's `Host` handling, the `exec()` availability, and the recorder's command-line capture. Do not claim RCE from the `exec()` call alone; RCE additionally requires a reachable execution sink, which is a separate untested precondition.

## 2. Cross-tenant IDOR on write paths

Backpack CRUD's list and read operations apply any query scopes registered via `addClause()` / `addBaseClause()` (tenant isolation, user ownership). The Update, Delete, and Reorder operations fetch records directly from the unscoped model query, so an authenticated user who knows a record's primary key can modify or delete records outside their scope.

Replayable validation:

1. Use a lab Backpack CRUD install with two synthetic tenants and two lab users (one per tenant).
2. Configure a CRUD panel that uses `addBaseClause` to restrict rows to the caller's tenant.
3. Confirm the control: user A's list view shows only A's records.
4. Send user A an Update, Delete, or Reorder request for a record belonging to user B.
5. Record: the request path, the primary key used, the scope decision on the write path, and the final record state.

A bounded positive is **user A's write request for user B's primary key -> unscoped model query -> record state mutated or deleted**, while the same primary key is rejected on the read path. Do not target real tenant data or destructive operations; use marker records only.

## 3. Arbitrary file deletion via `clear_<attr>[]`

`HasUploadFields::uploadMultipleFilesToDisk` reads file paths from the `clear_<attribute>[]` request input and deletes them from the configured storage disk without verifying that the paths belong to the current model record. The safe pattern already exists in the codebase (`MultipleFiles.php` intersects the requested deletions against the stored file list); the trait method lacks that intersection.

Replayable validation:

1. Use a lab Backpack CRUD install with the `upload_multiple` field pattern and a `public` disk.
2. Create a synthetic model record with two marker files on the `public` disk.
3. Create a second synthetic file outside the record's file set.
4. As a user with Update access on the CRUD, submit a `clear_<attr>[]` array containing the out-of-scope file's path.
5. Patch `Storage::disk()->delete()` with a denied recorder that captures the requested path and rejects before deletion.

A bounded positive is **attacker-supplied `clear_<attr>[]` path -> trait method -> denied deleter records a path outside the record's file set**. Do not delete real files; the proof is the denied-sink record.

## 4. Unverified password and email change

Two `MyAccountController` records expose the same root cause: `postAccountInfoForm` uses `$request->except(['_token'])` or `$request->validated()` to update the user model, bypassing the restricted-key validation that `ChangePasswordRequest` enforces. The default Laravel 11 `User` model has `$fillable = ['name','email','password']`, so any of those fields can be mutated through the account-info endpoint without a current-password check.

Replayable validation:

1. Use a lab Backpack CRUD install with the default `User` model.
2. Create a synthetic admin account.
3. Send a `POST /admin/edit-account-info` request that includes a new `password` or `email` value and the session CSRF token.
4. Record: the request body, the mass-assignment decision, and the final user-model state.
5. Contrast with `POST /admin/change-password`, which requires `old_password` and uses `Hash::check`.

A bounded positive is **attacker's `edit-account-info` request -> user model's `password` or `email` field mutated -> account takeover path established**, while the `change-password` endpoint requires the current password. Do not target real accounts or real credential columns; use synthetic accounts only.

## 5. Extension-preserving uploads and SVG-with-script

Two upload records share the same shape: the uploader preserves the client-supplied file extension (or accepts any base64 payload behind a `data:image` prefix) without an allowlist or MIME check. On installations using a `public` disk with `php artisan storage:link`, this allows an authenticated administrator to upload a file with a server-executable extension that the web server will pass to the PHP interpreter.

Replayable validation:

1. Use a lab Backpack CRUD install with a `public` disk and `storage:link` enabled.
2. Create a synthetic CRUD panel that uses the `uploadFileToDisk` or `withFiles()` pattern.
3. As an authenticated lab admin, submit a canary file with a `.php` extension (for the extension-preservation record) or a base64 payload that decodes to a non-image type (for the `SingleBase64Image` record).
4. Patch the file-writer sink with a denied recorder that captures the written path and extension.
5. Confirm the file landed on the `public` disk with the attacker's extension or no extension.

A bounded positive is **attacker-supplied extension / base64 payload -> uploader -> file written to the `public` disk with the attacker's extension**, on the affected build only. Do not upload shell payloads or test execution on production systems; the proof is the file-on-disk evidence.

## 6. Cross-tenant record re-parenting

HasMany/MorphMany relation fields allow cross-tenant record re-parenting when the CRUD form exposes a relationship field. An authenticated, low-privileged admin user can submit a primary key for a related record outside their tenancy boundary, and Backpack will associate that record with the current parent model.

Replayable validation:

1. Use a lab Backpack CRUD install with two synthetic tenants and a CRUD panel that exposes a HasMany relation field.
2. Create a synthetic related record belonging to tenant B.
3. As a tenant A admin, submit an Update request for a tenant A parent record that includes tenant B's related record primary key in the relation field.
4. Record: the request body, the relation-processing decision, and the final related-record state.

A bounded positive is **tenant A's Update request -> HasMany/MorphMany relation processing -> tenant B's record associated with tenant A's parent**, while the read path rejects tenant B's record. Do not target real tenant data; use marker records only.

## Reporting heuristics

Lead with the crossed boundary, not the version:

- **`Host` header -> shell argument -> `exec()` invocation, pre-auth on every production request**
- **row-scope read path -> unscoped write path, cross-tenant IDOR**
- **record-bound file list -> attacker-supplied disk path, arbitrary file deletion**
- **restricted-key validation -> mass-assignment bypass, unverified password/email change**
- **extension allowlist -> client-supplied extension, `public`-disk file write**
- **record-scope relation picker -> unscoped relation primary key, cross-tenant re-parenting**

Strong reports include the exact Backpack CRUD version, the `public` disk configuration, `exec()` availability, the route and request shape, the scope or scope-decision trace, the denied-sink evidence, and the fixed-build negative control. For the `Host`-header RCE, state clearly whether the web server strips malformed `Host` headers and whether `exec()` is available to the web process; those two preconditions determine whether the path is reachable in a given deployment.

## October 1 follow-up: Laravel `APP_DEBUG=true` in production, the single-request .env disclosure (folded)

**Cadmos LTI application** ([GHSA-2h69-w2xf-8972](https://github.com/advisories/GHSA-2h69-w2xf-8972), 9.3, fixed on or before 2026-09-02): a publicly hosted Laravel app ran with `APP_DEBUG=true, APP_ENV=local`; one unauthenticated GET that triggers an unhandled exception returns the **entire server environment, every `.env` variable in plaintext**, in the debug page.

This is the exemplar for a first-touch check that costs one request per host: on every PHP/Laravel-fingerprinted target (error-page style, `laravel_*` cookie names, `/forge` paths, stack-trace formatting), append a request that predictably 500s (unauthenticated route that requires a parameter, malformed Accept header, oversized input) and inspect the error surface for Ignition/Whoops debug panels. The `APP_DEBUG` page leaks DB credentials, app keys, mail/API tokens, app-key exposure is not theoretical: it enables signed-cookie forgery against the same app. Decision table: production-looking error (generic 500) = clean; framework debug page = **immediate critical**, capture only the *names* of leaked variables in evidence, never their values, and report without re-triggering on shared tenants. Adjacent same-batch mobile items tracked without publication: Joyland AI Android pack (cleartext HTTP opt-in, trust-all TLS validators, on-path JS injection into Weex WebView bridge → clipboard/arbitrary HTTP via the `stream` module), each leg is an already-promoted mobile class (certificate-validation-absence, cleartext policy, WebView bridge authority; see the Aug 5 Electron/protocol-authority page for the bridge-privilege invariant).

## December 3 follow-up: Laravel empty-string array key bypasses wildcard validation (GHSA-cq3g-fj94-c8p3 / CVE-2026-142611, medium)

When validated input contains an array element whose key is an empty string, such as `{"items": {"": {"name": "..."}}}` in a JSON request, the rules attached to `items.*` are never applied to that element. `ValidationRuleParser` already matches empty segments with `[^\.]*`, but `ValidationData::extractValuesForWildcards()` and `Validator::getExplicitKeys()` still use `[^\.]+`, so the element is never gathered and wildcard parameters such as `required_if:users.*.role,admin` are not resolved for it. Rules like `Rule::forEach()` or `array:name,qty` on `items.*` are silently skipped for that element.

Durable axis for this page's validation-boundary family: **wildcard validation rules are only as strong as the key-extraction regex.** The fix (`[^\.]*` in `extractValuesForWildcards()` and `getExplicitKeys()`) closes the gap. Audit rule: on any Laravel app with wildcard validation rules (`items.*`, `users.*`, `fields.*`), test the empty-string key shape `{"items": {"": {...}}}` and confirm the wildcard rule fires. The decision table is: `items.*` rule present + empty-string key = rule skipped (vulnerable); `items.*` rule present + non-empty key = rule applied (correct). This is a validation-coverage gap, not a bypass of the rule itself: the rule exists but the element never reaches it.

Validation boundary: lab Laravel app, synthetic wildcard-validated endpoint, empty-string key canary; never validate production data.

## December 3 follow-up: Laravel mass-assignment guard bypass via attribute-name normalization mismatch (GHSA-6pxv-c29g-cc5h / CVE-2026-142634, medium, Laravel 12.x < 12.73.0 / 13.x < 13.43.0)

Eloquent's `$guarded` protection can be bypassed with an alternate spelling of a guarded attribute name, such as a hyphen or whitespace variant of `is_admin`. The guard check compared the raw key, while set-mutator resolution normalized it with `Str::studly()` or `Str::camel()`. Applications affected when a model uses a `$guarded` blacklist, defines a set-mutator (classic or `Attribute`-based) on a guarded attribute, and mass-assigns untrusted input such as `$request->all()`. A remote client can then write protected attributes such as role or privilege flags.

Durable axis for this page's mass-assignment family: **the guard check and the mutator resolution must normalize the same way.** The fix normalizes keys before comparing them against the guarded list. Audit rule: on any Laravel app with a `$guarded` blacklist + a set-mutator on a guarded attribute, submit the hyphenated/whitespace variant of the guarded key (`is-admin`, `is admin`, `is_admin`) and confirm the guard fires. Decision table: `$guarded` + set-mutator + alternate spelling = guard skipped (vulnerable); `$guarded` + set-mutator + canonical spelling = guard applied (correct). Validation boundary: lab Laravel app, synthetic guarded attribute, marker-only canary; never validate production data.

## December 3 follow-up: Laravel Sanctum guard resolves the lowest-ID user inside an eager-loaded relation definition (GHSA-vfxr-r8f8-gfmp / CVE-2026-142636, medium, Laravel 12.x < 12.73.0 / 13.x < 13.43.0)

When an authenticated user is first resolved while Eloquent is initializing an eager-loaded relation, Eloquent's relation constraints are temporarily disabled. A lazy key-constrained lookup made during that window, such as Sanctum's token owner lookup, runs without its key restriction. The guard can then return the lowest-ID user (often an administrator) instead of the token's owner. Routes where authentication middleware resolves the user first were not affected in testing.

Durable axis for this page's auth-boundary family: **the auth-resolution path is not the same as the eager-load path.** Eager-loading a relation that itself resolves the authenticated user (e.g. a `with('relation')` where the relation definition calls `auth()->user()` or a Sanctum token owner lookup) disables the key constraint during that window. Audit rule: on any Laravel app with optional-authentication routes + eager-loaded relations, check whether the relation definition touches the authenticated user; if so, the token owner may be the lowest-ID user. Decision table: eager-load + auth-resolution inside relation = guard can return wrong user (vulnerable); auth middleware resolves user first = correct. Validation boundary: lab Laravel app, synthetic users, marker-only canary; never validate production data.

## December 3 follow-up: Laravel temporary signed URL expiration bypass via max_input_vars (GHSA-v5ch-g375-82r6 / CVE-2026-142645, medium, Laravel 12.x < 12.72.0 / 13.x < 13.41.0)

When PHP's `max_input_vars` limit causes the `expires` query parameter to be dropped from the parsed query, Laravel's signed URL validation can still verify the signature against the raw query string. `signatureHasNotExpired()` then treats the URL as non-expiring, so an expired temporary signed URL may be accepted. Exploitation requires a request line long enough to exceed `max_input_vars`, which depends on server and proxy limits.

Durable axis for this page's signed-URL family: **the signature covers the raw query string, but the expiration check reads the parsed query.** When the two disagree (dropped `expires`), the URL is treated as non-expiring. Audit rule: on any Laravel app with temporary signed URLs, send a request line long enough to exceed `max_input_vars` (default 1000) with a valid signature and an `expires` parameter; confirm the URL is accepted. Decision table: `expires` dropped from parsed query + signature valid = accepted (vulnerable); `expires` present in parsed query = expiration enforced (correct). Validation boundary: lab Laravel app, synthetic signed URL, marker-only canary; never validate production data.

## December 3 follow-up: Laravel temporary signed URL expiration bypass via unencoded numeric-keyed route parameters (GHSA-6rv8-qj5v-p8ch / CVE-2026-142647, medium, Laravel 12.x < 12.72.0 / 13.x < 13.41.0)

When an application passes attacker-influenced, numeric-keyed parameters (for example a request's query array) to `temporarySignedRoute()` or `signedRoute()`, and those parameters do not fill a route placeholder, Laravel appended their values to the query string without URL encoding. An attacker can use this to add a second `expires` field to the signed URL. The signature covers that field, but request parsing reads it as the authoritative value, so the signed URL is treated as never expiring. Exploitation requires the application to forward such input into signed URL generation.

Durable axis for this page's signed-URL family: **numeric-keyed query parameters are appended unencoded, so an attacker-controlled value can inject a second `expires` field.** Audit rule: on any Laravel app that forwards request-derived arrays to `temporarySignedRoute()`/`signedRoute()`, submit a numeric-keyed parameter whose value contains `expires=<future>`; confirm the signed URL is accepted past its intended expiration. Decision table: numeric-keyed param with `expires=` in value = second `expires` field injected (vulnerable); string-keyed params only = correct. Validation boundary: lab Laravel app, synthetic signed URL, marker-only canary; never validate production data.

## December 3 19:1xZ follow-up: Laravel validation-rule and Blade-attribute boundary wave (12 GHSAs, 18:xxZ)

A 12-advisory Laravel wave (fixed 12.72.0/13.43.0 and later) exposes the same family this page already documents: validation rules and Blade attribute handling that trust the request shape more than the value. The strongest legs:

- **`in` / `Rule::in` loose comparison** ([GHSA-h2hg-mfj4-rg7q / CVE-2026-142649](https://github.com/advisories/GHSA-h2hg-mfj4-rg7q), medium): the scalar branch of `in` compares with non-strict `in_array()`, so whitespace-padded, leading-zero, signed, scientific-notation, and embedded-newline forms all pass an allowlist of numeric values. The array branch already compares as strings, so the inconsistency is internal. The value returned by `validated()` is the raw, un-canonicalized input. Audit rule: on any Laravel app with an `in:` allowlist of numeric values (feature flags, status codes, enum IDs), submit the equivalent-but-not-identical representation and confirm the rule fires. Decision table: numeric allowlist + alternate spelling = rule skipped (vulnerable); canonical spelling = correct.
- **`exists` / `unique` integer/boolean bypass on MySQL/MariaDB** ([GHSA-wwq3-m3j5-wv66 / CVE-2026-142643](https://github.com/advisories/GHSA-wwq3-m3j5-wv66), medium): integer and boolean JSON input passes `required|exists:invites,code` on a non-numeric string column because MySQL/MariaDB casts the column to a number. PostgreSQL and SQLite are not affected; form-encoded input is always a string and is not affected. Audit rule: on any Laravel app with `exists`/`unique` rules on string columns, submit JSON `0`, `false`, or `[0]` and confirm the rule fires. Decision table: JSON numeric/boolean + string column + MySQL/MariaDB = rule skipped (vulnerable); form-encoded or PostgreSQL/SQLite = correct.
- **`sometimes` + `__missing__` skips nested rules** ([GHSA-f3ph-5p6j-34xr / CVE-2026-142624](https://github.com/advisories/GHSA-f3ph-5p6j-34xr), medium): submitting the literal string `__missing__` as the value of a nested or wildcard attribute (`profile.age`, `items.*.quantity`) causes the attribute to be treated as absent, so all of its rules are skipped and the unvalidated value is returned by `validated()`. Top-level attributes and nested attributes without `sometimes` are not affected. Audit rule: on any Laravel app with `sometimes` on nested/wildcard attributes, submit `__missing__` and confirm the rules fire. Decision table: nested/wildcard + `sometimes` + `__missing__` = rules skipped (vulnerable); top-level or no `sometimes` = correct.
- **Blade component attribute bag does not escape non-`Htmlable` objects** ([GHSA-hv67-wfqj-w9xv / CVE-2026-142642](https://github.com/advisories/GHSA-hv67-wfqj-w9xv), medium): `ComponentAttributeBag::merge()` and `prepends()` did not HTML-escape non-`Htmlable` object values such as `Illuminate\Support\Stringable`. User-controlled `Stringable` values (e.g. `request()->string()`) placed into component attributes can break out of the attribute and inject event handlers. Audit rule: on any Laravel app that passes `request()->string()` or other `Stringable` values into Blade component attributes, confirm the value is escaped. Decision table: `Stringable` + component attribute = XSS (vulnerable); plain string = correct.
- **File validation bypass via empty input shadowing an upload** ([GHSA-hxc4-wvjf-r59p / CVE-2026-142641](https://github.com/advisories/GHSA-hxc4-wvjf-r59p), medium, Laravel 13.x): `Request::all()` let a text input with the same name as an uploaded file take precedence over the file. If an attacker submitted an empty value alongside the file, validation (including `FormRequest`) saw the empty value instead of the upload, so `nullable`, `image`, `mimes`, and `max` rules were skipped. Applications that validate an optional upload this way and then read it with `$request->file()` or `$request->hasFile()` could store files that bypassed type and size validation. Audit rule: on any Laravel 13.x app with optional uploads, submit an empty text field with the same name as the file and confirm the upload is validated. Decision table: empty text field + same-name upload = validation skipped (vulnerable); no empty field = correct.
- **Blade dynamic component bound attributes unescaped on class-based components** ([GHSA-9966-43cq-4mpr / CVE-2026-142638](https://github.com/advisories/GHSA-9966-43cq-4mpr), medium): `<x-dynamic-component>` did not HTML-escape bound attributes (`:attr="$value"`) when the target resolved to a class-based component. User-controlled data bound to an attribute that is not a constructor parameter, and the component outputs `{{ $attributes }}`, can break out of the HTML attribute and lead to XSS. Anonymous component targets were not affected. Compiled views keep the previous behavior until recompiled. Audit rule: on any Laravel app with `<x-dynamic-component>` + bound attributes + class-based targets, confirm the bound value is escaped. Decision table: class-based target + bound attribute + `{{ $attributes }}` = XSS (vulnerable); anonymous target = correct.
- **Storage signed URL mode confusion** ([GHSA-gvpq-g4gw-8p4x / CVE-2026-142648](https://github.com/advisories/GHSA-gvpq-g4gw-8p4x), medium): a temporary signed read URL for a private local-storage object can be replayed as a `PUT` upload to the same URL path. The route signature authenticates only the URL and query string, while the read/write mode is determined later from request input. Audit rule: on any Laravel app with temporary signed read URLs, replay the URL as a `PUT` and confirm the write is rejected. Decision table: signed read URL + `PUT` = write accepted (vulnerable); signed read URL + `GET` = correct.
- **SQL injection in PostgreSQL Query Grammar** ([GHSA-hmj2-jgmw-v4m4 / CVE-2026-142650](https://github.com/advisories/GHSA-hmj2-jgmw-v4m4), medium): Laravel's PostgreSQL Query Grammar does not escape embedded single quotes in JSON path attributes when compiling non-raw Query Builder APIs. A user-influenced JSON path / identifier segment can break out of the single-quoted SQL string literal context used by PostgreSQL JSON operators. Audit rule: on any Laravel app with user-influenced JSON path input into Query Builder APIs on PostgreSQL, submit a path containing a single quote and confirm the query is parameterized. Decision table: single-quote in JSON path + PostgreSQL = SQL structure injection (vulnerable); no quote = correct.
- **IP spoofing via Host header in TrustProxies middleware Forge/Vapor auto-detection** ([GHSA-559m-v249-7qw2 / CVE-2026-142635](https://github.com/advisories/GHSA-559m-v249-7qw2), medium): on applications with no trusted proxies configured, Laravel could treat a request as coming through a trusted Forge or Vapor proxy based on a header the visitor controls. An attacker could fake their IP address and make an insecure request look like HTTPS. Audit rule: on any Laravel app with no trusted proxies configured, submit a crafted `X-Forwarded-For` or `Host` header and confirm the IP decision. Decision table: no trusted proxies + crafted header = IP spoofed (vulnerable); trusted proxies configured = correct.
- **Markdown secured encoding bypassed when Blade views are cached** ([GHSA-5xc4-gpwg-p8wq / CVE-2026-142626](https://github.com/advisories/GHSA-5xc4-gpwg-p8wq), low): applications that enable `Markdown::withSecuredEncoding()` to escape user-controlled data in Markdown mail and mail notifications may not get that protection when views have been precompiled with `php artisan view:cache` or `php artisan optimize`. The cached view, compiled with the default echo format, is reused when mail views are rendered, so the secured encoder never runs. Audit rule: on any Laravel app with `Markdown::withSecuredEncoding()` + cached views, confirm the secured encoder runs. Decision table: cached view + secured encoding = encoder skipped (vulnerable); no cache = correct.

Tracked no-publish: unbounded `$ref` chain DoS ([GHSA-cgwv-q695-mj8g / CVE-2026-142623](https://github.com/advisories/GHSA-cgwv-q695-mj8g), medium, DoS class), email validation oversized Unicode domain DoS ([GHSA-cvfq-f547-rv2g / CVE-2026-142625](https://github.com/advisories/GHSA-cvfq-f547-rv2g), medium, DoS class).

Validation boundary: lab Laravel app, synthetic validation/Blade/signed-URL/PostgreSQL-JSON-path canaries, marker-only evidence; never validate production data.

## December 3 23:1xZ follow-up: Laravel broadcasting JSONP auth-token leak (GHSA-ww2c-pqp9-rvrq / CVE-2026-142622, low, Laravel)

The Pusher and Reverb broadcasters answered `/broadcasting/auth` with a JSONP response when a `callback` parameter was present. The endpoint also accepts GET requests without CSRF protection. A malicious page could load the endpoint as a script and read the channel auth token of a logged-in user. With that token, an attacker could subscribe to the user's private and presence channels and receive their events. With the default `SameSite=Lax` session cookie, the attacker's page has to be on a subdomain of the same site; applications using `SameSite=None` could be attacked from any domain.

Operator rules:

1. **JSONP callback parameter is a cross-origin read primitive.** Grep the broadcasting auth route for `callback` handling; the fix is to disable JSONP by default (`jsonp` broadcasting config option). Battery: request `/broadcasting/auth?callback=alert(document.domain)` from a subdomain or any origin (SameSite=None) and confirm the token is echoed inside the callback.
2. **SameSite=Lax still allows subdomain attack.** The cookie is sent on same-site subdomain requests, so a compromised or attacker-controlled subdomain of the target site is enough. Check the `SameSite` attribute on the session cookie and the `Access-Control-Allow-Origin` on the broadcasting endpoint.
3. **Validation boundary:** lab Laravel app with Pusher/Reverb broadcasting, synthetic channel subscription, marker-only canary; never validate production data.

## December 3 23:1xZ follow-up: Laravel fluent Rule::exists()/unique() where() values parsed as reserved predicates (GHSA-ch34-gjmh-c4hp / CVE-2026-142637, medium, Laravel)

When `Rule::exists()` or `Rule::unique()` is scoped with the fluent `where()` method, the condition is serialized into the string rule format and parsed again. A scalar value of `NULL`, `NOT_NULL`, or one starting with `!` could be evaluated as an IS NULL, IS NOT NULL, or not-equal predicate instead of a literal comparison. If an attacker can influence a scope value, such as a tenant key, and the application relies on the rule to verify ownership of a referenced record, the validation can accept records from other scopes. For `unique`, the scope can be widened. Applications that use independent authorization checks or closure-based `where()` conditions are not affected in the same way.

Operator rules:

1. **Fluent where() values are re-parsed, not compared literally.** Grep the fluent `where()` implementation on `Rule::exists()`/`Rule::unique()`; the fix is to read conditions from the rule object so `where()` values are compared literally. Battery: submit a scope value of `NULL`, `NOT_NULL`, or `!x` and confirm the rule fires.
2. **Tenant-key scope is the highest-value case.** If the app scopes `exists`/`unique` by a tenant key and the tenant key is attacker-influenced, the rule can accept records from other tenants. Decision table: scalar scope value `NULL`/`NOT_NULL`/`!`-prefixed = predicate mis-parse (vulnerable); closure-based where = correct.
3. **Validation boundary:** lab Laravel app, synthetic tenant-scoped `exists`/`unique` rule, marker-only canary; never validate production data.

## December 4 follow-up: Laravel numeric validation can exhaust resources via extreme exponent input (GHSA-c25c-x5r7-2v5m / CVE-2026-142610, high, Laravel < 12.74.0 / 13.x < 13.44.1)

The `multiple_of` validation rule, and the `gt`, `gte`, `lt` and `lte` rules when they compare against another numeric field, expand numeric input using arbitrary-precision arithmetic without bounding its exponent. A request containing a very small or very large exponent value, such as one in scientific notation, can cause excessive memory and CPU use and may exhaust PHP's memory limit. Applications are affected when these rules are applied to an unbounded numeric field, with no preceding bounding rule such as `min`, `max` or `between` combined with `bail`. Comparisons against literal numbers, and the `min`, `max`, `between` and `size` rules, are not affected.

The fix applies the framework's existing exponent range guard to these rules. It has been merged to the 12.x and 13.x branches.

Operator rules:

1. **The exponent is the attack surface.** `multiple_of` and the `gt`/`gte`/`lt`/`lte` rules when they compare against another numeric field expand numeric input using arbitrary-precision arithmetic without bounding its exponent. Audit rule: on any Laravel app with `multiple_of` or `gt`/`gte`/`lt`/`lte` rules on an unbounded numeric field, submit a scientific-notation value with an extreme exponent (e.g. `1e100000`) and confirm the rule fires.
2. **The bounding rule is the fix.** The workaround is to bound the value before the affected rule and stop on failure, for example `bail|numeric|min:0|max:100|multiple_of:2`. Audit rule: on any Laravel app with `multiple_of` or `gt`/`gte`/`lt`/`lte` rules on an unbounded numeric field, confirm the bounding rule is present and combined with `bail`.
3. **The fix is in 12.74.0 / 13.44.1; the current stable default is unaffected.** Test the exact Laravel version; do not assume the guard is effective.

Validation boundary: lab Laravel app, synthetic numeric field; never read production data.
