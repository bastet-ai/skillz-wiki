# Identity-assertion, MCP-metadata, and client-render late-wave boundaries

Source: hourly offensive-security scan of GitHub Security Advisories on 2026-09-16 (late/updated waves published 2026-09-11T21:31Z-2026-09-14T18:14Z, surfaced via the updated-advisories feed).

One shared axis across this cluster: **an authority decision trusts an attacker-influenced value, an asserted email domain, an unverified IdP email claim, a response object from the wrong request, a database name inside a metadata query, an object `type` used as a lookup key, marketplace package metadata rendered as HTML, or a slash-command handler that skipped the admin check.** Each is independently testable with synthetic principals and denied final sinks.

## Advisory table

| GHSA | CVE | Sev. | Boundary |
| --- | --- | --- | --- |
| [GHSA-h8m9-jgf8-vwvp](https://github.com/advisories/GHSA-h8m9-jgf8-vwvp) | CVE-2026-59151 | critical (9.6) | Prowler < 5.30.3: SAML ACS finish logic **re-derives the tenant from the asserted email domain** (`user.email.split("@")[-1]` → `SAMLConfiguration.get(email_domain=...)`) instead of the validated SAML configuration that selected the ACS route. A malicious tenant with its own IdP completes a valid SAML flow for its configured domain while asserting an address from a victim tenant's domain, and receives a token for the wrong tenant, cross-tenant account takeover. |
| [GHSA-992q-9gwp-7r79](https://github.com/advisories/GHSA-992q-9gwp-7r79) |, | high | ZITADEL: account auto-linking by email **does not check whether the external IdP actually verified that email address**. An identity provider that allows self-asserted or unverified addresses can link into (and take over) an existing local account with the same address. |
| [GHSA-v77h-2w3m-94hx](https://github.com/advisories/GHSA-v77h-2w3m-94hx) |, | medium | ZITADEL JWT IdP provider: `exp` not validated on IdP assertions → captured JWT assertions are replayable indefinitely (folded here from the Sept 15 wave's adjacent list). |
| [GHSA-j5gq-897m-2rff](https://github.com/advisories/GHSA-j5gq-897m-2rff) |, | high (8.4) | Okta Java SDK 11.0.0-20.0.0: `ApiClient` race condition under concurrency lets a status code or response header from **one request leak into another request's response**. When applications branch access-control decisions on response status, a concurrent-request adversary can steer authorization outcomes. Fixed in 21.0.0. |
| [GHSA-pqrj-4gwg-h5f7](https://github.com/advisories/GHSA-pqrj-4gwg-h5f7) | CVE-2025-66336 | high (8.1) | Apache Doris MCP Server < 0.6.1: user-controlled database name interpolated directly into a metadata SQL query, executed **without passing the caller's authorization context** → SQL injection plus auth-context loss on metadata scope. An MCP metadata tool is still a SQL sink. |
| [GHSA-325j-mg25-8q58](https://github.com/advisories/GHSA-325j-mg25-8q58) |, | critical (9.1) | yayson JSON:API client ≤ 4.2.0: internal lookup tables are plain objects keyed by document `type`/`id` → a document with `type: "__proto__"` writes model objects onto `Object.prototype` (attacker-controlled key **and** value, process-lifetime persistence). The malicious type can arrive through an `included` resource referenced by a relationship, **bypassing any `data.type` allow-list**. |
| [GHSA-v3mg-9v85-fcm7](https://github.com/advisories/GHSA-v3mg-9v85-fcm7) (+ [duplicate GHSA-24r3-p3x6-cqvx](https://github.com/advisories/GHSA-24r3-p3x6-cqvx)) | CVE-2026-56397 | medium | SiYuan ≤ 3.5.9 Bazaar marketplace: package `displayName`/`description` injected into the Bazaar page via template literals with **no HTML escaping (zero-click)**; README rendered with `lute.New()` without `SetSanitize(true)` (one-click). Executes in Electron with `nodeIntegration: true` / `contextIsolation: false` → OS command execution from browsing a package marketplace. |
| [GHSA-jqgv-39mg-7c2r](https://github.com/advisories/GHSA-jqgv-39mg-7c2r) |, | medium | Mattermost ≤ 11.7.0/10.11.17: `/ac/installed` (Atlassian Connect install callback) is **unauthenticated**, a remote attacker can inject a rogue `sharedSecret` during the pending-install window. |
| [GHSA-2g8v-grq3-hq2g](https://github.com/advisories/GHSA-2g8v-grq3-hq2g) |, | medium | Mattermost: the `/gitlab connect <instance>` slash command calls `setDefaultInstance` with **no administrator authorization** → any authenticated user overwrites the global default GitLab instance configuration. |
| [GHSA-mxq2-5jpg-7474](https://github.com/advisories/GHSA-mxq2-5jpg-7474) |, | medium | Mattermost: subscription edit `PUT` does not validate channel ownership of the existing subscription → authenticated user hijacks subscriptions in channels they cannot see. |
| [GHSA-g5vr-6pgg-74qv](https://github.com/advisories/GHSA-g5vr-6pgg-74qv) |, | low | Mattermost: `PUT /api/v4/users/{id}/active` skips the bot-specific Integrations permission → User-Manager-role users can deactivate bot accounts. |
| [GHSA-h998-hxxj-8q83](https://github.com/advisories/GHSA-h998-hxxj-8q83) |, | medium | Mattermost: global session revocation does not invalidate cached auth state on **already-open WebSocket connections** → revoked users keep receiving real-time events until reconnect. |
| [GHSA-chxj-gxww-q98w](https://github.com/advisories/GHSA-chxj-gxww-q98w) |, | high (7.2) | Apache NiFi 1.2.0-2.9.0 CaptureChangeMySQL: table names not properly escaped → SQL command injection through crafted table naming; the 1.8.0 quoting patch narrowed but did not close the identifier-escaping surface. |
| [GHSA-8vm2-c32j-mvfr](https://github.com/advisories/GHSA-8vm2-c32j-mvfr) |, | medium | Apache NiFi 0.0.1-2.9.0: qualified URL construction trusts `X-ProxyHost` / `X-Forwarded-Host` values; the 1.6.0 Host-header restriction property was **never applied to the alternate proxy headers** → attacker-steered redirect/data-reference URLs. |
| [GHSA-r2g5-993q-664g](https://github.com/advisories/GHSA-r2g5-993q-664g) |, | medium | Apache NiFi 1.12.0-2.9.0: replacing Process Groups skips the `@Restricted` authorization check → general-write users can add components that require elevated privileges. |
| [GHSA-qvj8-gwpm-4x49](https://github.com/advisories/GHSA-qvj8-gwpm-4x49) |, | medium | Apache NiFi 1.15.0-2.9.0: **read-only** users can submit configuration-verification requests with proposed property overrides → predefined verification methods run with settings the user could never save. |

## Why this is worth an operator page

- **"Tenant/authority from asserted attribute" is the recurring SAML/SSO design flaw.** Prowler validated the SAML signature but then picked the *victim's* tenant by string-splitting the asserted email. Test every IdP-backed multi-tenant app by asking: after all crypto checks pass, what value selects the account/tenant/role? If it is anything inside the assertion (email domain, subject, group name) rather than the configuration that authenticated the flow, you have cross-tenant ATO. Pairs directly with the [Sept 16 identity-provider page](2026-09-16-zitadel-keycloak-nezha-identity-provider-authority-boundaries-ghsa.md): provenance checks protect *who exchanged*; binding checks protect *where the token lands*.
- **Auto-linking by email turns every IdP into an ATO oracle if verification is not enforced on the IdP side.** Any "we found an account with this email, linking it" flow must require the IdP to assert verified=true, and must be tested against a fake IdP that self-asserts arbitrary addresses unverified.
- **Response-object confusion is a new-looking, testable axis** (Okta SDK): where a client library shares one mutable response slot across threads, an attacker racing requests can make decision code see the wrong status. Look for `if (response.status == 403) deny` patterns in multithreaded consumers.
- **MCP servers make metadata queries the soft SQL target.** The Doris record combines two misses, string interpolation of an identifier and dropping the caller's auth context on the metadata path. Audit every MCP tool that maps a user parameter to `SHOW`/`information_schema`-style queries separately from the "real" query tools.
- **JSON:API clients parse attacker-controlled *structure*, not just values.** `type`/`id` become object keys before any validation; `__proto__` survives `JSON.parse`, and `included` relationships bypass top-level type allow-lists. Any JS library keying plain objects on document fields inherits this.
- **Marketplace metadata is zero-click input into trusted UI renderers.** SiYuan's Bazaar renders package name/description/README into an Electron renderer with node integration, package-catalog XSS-to-RCE is the desktop-app supply-chain pattern, same axis as the wiki's existing Bazaar README/XSS entries.
- **Slash-command and callback handlers are the least-audited authorization surface** (Mattermost trio): command handlers, install-callback endpoints, and subscription-edit routes each skipped exactly one check (admin, authentication, ownership) that the "main" API surface enforces. Enumerate command/callback/subscription route families with a low-privilege canary user.
- **NiFi's four records repeat the wiki's alternate-header and read-path-write axes**: Host validation that never reached `X-Forwarded-Host`, identifier escaping that only narrowed injection, a replace-flow that skipped the restricted-component check, and a read-only role holding a "validate with proposed config" write primitive. Verification endpoints are write paths.

## October 20 late-wave follow-up: RHACS Central SAML, signed assertions are replayable indefinitely because used assertion/response IDs are never retained (xxr5/CVE-2026-103314, high)

Red Hat Advanced Cluster Security for Kubernetes (RHACS) Central's SAML authentication endpoint performs signature and expiry validation but **keeps no used-identifier store**, a captured valid, unexpired signed SAML response can be POSTed repeatedly, each time minting a **distinct** Central authentication token for the mapped identity. This is the assertion-side completion of this page's replay family (ZITADEL `exp`-not-validated JWT): one product forgot expiry, this one forgot the one-time-use ledger.

Operator checks this adds to the SAML audit above:

- **Replay ≠ forgery test matrix.** On any SAML-enabled lab login, run all three legs as a decision table: (a) fresh valid response → expect 200 once; (b) same response replayed within `SessionNotOnOrAfter`/`NotOnOrAfter` → **must** fail (ID-usage store present). Positive on (b) = finding, and note whether each replay mints a *fresh* app token (RHACS did, the artifact is a renewable token stream from one captured assertion, no re-touching the IdP); (c) response after expiry window → expect fail (catches the ZITADEL-style `exp`-skip separately).
- **Where ID stores live:** `Response/ID`, `Assertion/ID`, and `SubjectConfirmationData`'s `InResponseTo`/`NotOnRegion` cache are three separate retention points; a product that retains one (artifact resolution) often skips the others. Multi-token minting from one assertion is the observable that distinguishes "no store" from "racy store."
- **Capture surface:** SAML responses transit the browser via POST binding, anything that logs POST bodies (proxy, analytics, browser extensions, shared logging) is an assertion-theft path; on engagements, note whether the response arrives over TLS-stripped/legacy front-ends before claiming capture feasibility.
- Proof boundary: lab IdP you own, synthetic identities, replay only against your own RHACS/console deployment; never replay a real user's assertion.

## Validation workflows (authorized scope only)

!!! warning "Synthetic IdPs, tenants, packages, and lab instances only"
    Run every proof against lab deployments you own with fake IdPs, disposable tenants/users, synthetic packages with harmless markers, and denied final sinks. Never mint tokens into real tenants, never link real email identities, never install executable marketplace packages, never run SQL beyond inert canaries.

### 1. SAML tenant-binding decision table (Prowler-style)

Preconditions: lab multi-tenant SaaS with SAML, two disposable tenants (A yours, B victim-role) each with a controllable IdP, and two canary users.

1. Configure tenant A's SAML for a domain you own; note that tenant B's domain is separately configured.
2. Complete a valid SAML flow through A's ACS route while asserting an email address in B's domain.
3. Record the decision table: which tenant the issued token belongs to, which memberships were touched, and whether the token's tenant came from the validated configuration or the asserted email domain.
4. Positive: token issued for tenant B (or B memberships mutated) from a flow validated against A's configuration. Report as **validated configuration ≠ issuance tenant** with the exact assertion fields redacted.

### 2. Auto-link and assertion-replay checks (ZITADEL-style)

1. Stand up a fake IdP that issues assertions for arbitrary addresses **without** a verified-email claim (or with verified=false).
2. Attempt login → observe whether an existing local account with the matching address is auto-linked to the fake identity. Positive: link succeeds with no verification.
3. Separately, capture a valid IdP JWT assertion on the lab and replay it after its `exp` window; positive = acceptance (fold with the token-exchange matrix on the Sept 16 identity page).

### 3. MCP metadata-query audit

1. For any MCP database server, list tools whose arguments select databases/tables/schemas (metadata tools) as a separate family from data-query tools.
2. Pass an inert quote/paren/`information_schema`-fragment canary as the identifier and observe generated SQL via lab query logging, prove identifier-to-SQL-syntax crossing, not data exfiltration.
3. Compare the metadata call's backend authorization context against the data-query path (canary user with intentionally denied metadata scope; a positive is the metadata call succeeding where the same principal's query is denied).

### 4. JSON:API `__proto__` key check (yayson-style)

1. In a lab consumer, fetch/parse a synthetic document with `data.type = "__proto__"` and a marker attribute, and a second document carrying the same type inside `included` behind a `data.type` allow-list.
2. Positive: `Object.prototype` gains a marker property after parsing (check `({}).<id>`) or allow-listed-only behavior fails for `included` resources.
3. Stop at pollution detection, do not chain to app-specific gadgets or execute code.

### 5. Marketplace-metadata rendering check (SiYuan-style)

1. Serve a mocked package-catalog response with a harmless inert HTML marker (e.g., an `<img>` to an owned no-content observer, or a focus/pointer event canary) inside `displayName`/`description`/README fields.
2. Positive: the observer is hit (zero-click page load) or the marker survives to the DOM without escaping. Record whether the renderer's Electron/WebView context exposes node integration, state that as the impact ceiling, do not execute OS commands.

### 6. Command/callback/subscription route sweep (Mattermost-style)

1. With a low-privilege canary user, enumerate slash commands and integration callbacks; attempt privileged side effects (`/gitlab connect <owned-observer-instance>`, subscription edits referencing foreign channel IDs, unauthenticated `POST /ac/installed` with a fake secret).
2. Record per-route decision tables (principal → allowed/denied → side effect reached); positive = any handler whose side effect executes below its required role. Restore all mutated global config immediately.
3. For the WebSocket item: open a real-time session, trigger admin-side global session revocation from a second admin account, and record whether the open socket keeps streaming events after HTTP auth is dead, cached-auth-vs-reconnect differential.

### 7. NiFi header/verify-endpoint checks

1. Set the Host-restriction property to an allow-list, then request pages/APIs with `X-Forwarded-Host` / `X-ProxyHost` set to an owned observer domain; positive = generated qualified URLs (redirects, share links) follow the unvalidated header.
2. With a read-only user token, submit a config-verification request carrying a proposed property override pointing at an owned no-content listener; positive = the verification method executes with attacker settings.
3. Where CaptureChangeMySQL is in scope (lab MySQL + lab NiFi only), test one inert identifier canary for escaping into query structure via lab query logs; never inject live DDL/DML.

## September 16 late-wave follow-up: Concrete CMS authorization quartet (4 GHSAs)

The 2026-09-16T18:32Z unreviewed wave carried four Concrete CMS records that share the wiki's **alternate-route and token-lifecycle authorization** axes:

| GHSA | Sev. | Boundary |
| --- | --- | --- |
| [GHSA-f2mp-hj9g-qf89](https://github.com/advisories/GHSA-f2mp-hj9g-qf89) | high | < 9.5.4: public Form Block file-upload question accepted XML/XSLT with **extension-only validation**, stored files publicly and served them **inline from the application origin**. A stored XML document with an `xml-stylesheet` PI referencing an attacker-supplied same-origin XSLT transforms to HTML and executes attacker JS in the CMS origin when a victim opens the stored file (stored XSS); an admin victim yields full admin actions (reporter demonstrated creating an Administrators-group user). |
| [GHSA-3w9f-9wfp-x8gr](https://github.com/advisories/GHSA-3w9f-9wfp-x8gr) | medium | < 9.5.3: legacy Express entry search endpoint returned entry JSON **without the `canViewExpressEntries()` check** applied by the dashboard/CSV-export flow; entities that don't support entry-specific permissions also get `ignorePermissions()` → unauthenticated attribute disclosure by entity ID. |
| [GHSA-82fx-23wg-996j](https://github.com/advisories/GHSA-82fx-23wg-996j) | low | 9.2.0-9.5.3: `POST /ccm/api/1.0/users` performed **no permission check before creating accounts**, any OAuth token with `users:add` scope, *including a client_credentials token with no user context*, created active validated accounts bypassing email verification; default settings then grant page-edit (stored XSS path). |
| [GHSA-pmgv-hgv2-w69h](https://github.com/advisories/GHSA-pmgv-hgv2-w69h) | low | < 9.5.4: REST resource server authorized from the **bearer token alone**, existence + expiry + explicit-revocation only. Deactivating, deleting, or locking an account did not invalidate its outstanding tokens → full `/ccm/api/1.0/*` access persists for token lifetime. |

Operator patterns to reuse:

- **Public upload that serves inline from app origin = stored XSS vector even without HTML.** XML+XSLT (`xml-stylesheet` PI) is the classic non-HTML script-execution pair: test every "file upload, publicly served" surface for (a) extension-only MIME checks, (b) inline `Content-Type` serving, (c) whether the stylesheet/reference must be same-origin, here the attacker just uploaded the XSLT too.
- **Legacy/alternate endpoints drop the permission call.** The Express entry search route skipped the exact check its dashboard and export siblings invoke, the recurring wiki "enumerate route families, diff the checks" workflow; also note `supportsEntrySpecificPermissions() == false` silently widening to `ignorePermissions()`.
- **Scope-only OAuth authorization with machine tokens.** A `client_credentials` token has no user behind it; any admin-capable scope (`users:add`) on such a token converts an app credential leak into account minting. Audit scope→action maps for user-context assumptions.
- **Token lifecycle vs account lifecycle.** Any bearer-only API must re-check account state (deactivated/deleted/locked) at request time; test by issuing a token, deactivating the user, and replaying, a complete finding with a disposable account.

## November 19 follow-up: SAML SSO Login WordPress plugin <= 1.5.2, the assertion it signs is not the assertion it reads (CVE-2026-108687 / [GHSA-6883-p7cr-883r](https://github.com/advisories/GHSA-6883-p7cr-883r))

The plugin verifies the signature on **one** `saml:Assertion` element but reads the identity from **another**, so an unauthenticated attacker who holds *any* validly signed assertion for *any* identity (their own, from the same IdP connection) authenticates as any existing user, including administrators, through XML signature wrapping.

Durable rules:

- **Signature coverage vs identity source is a per-element check, not a document-level one.** The wrapping class is old (reference-fighting, `Signature` sibling injection), the recurring failure is that the verifier does "find a Signature, check it validates, done" while the identity extractor does "find an Assertion, read NameID, done," with no binding between the two. The reusable battery for any SAML SP, plugin, or SDK: (1) submit a document with two Assertions, one signed (attacker identity), one unsigned (victim NameID), swapped in both orders; (2) move `Signature` under `Response` instead of `Assertion`; (3) duplicate `Subject`/`AttributeStatement` blocks inside the signed element vs outside its digest range. Positive = session minted for the unsigned element's identity.
- **"Holds a validly signed assertion" is a weaker precondition than it reads.** On any SP with self-service IdP linkage, a free/trial IdP the target also trusts (or the org's own test realm) supplies attacker-minted signed assertions for themselves; on SPs using public IdP metadata, check whether *any* historically published IdP cert still validates. This turns "needs a signed assertion" into "needs an account somewhere," same price-in-reports rule as the Fleet session-store leg on the Fleet page.
- Test only against your own lab SP+IdP pair with disposable users; prove identity crossing by authenticating as a synthetic admin you created, and never target third-party SPs with wrapped assertions.

## November 19 follow-up: Elixir samly (dropbox) two-leg wave, the duplicate detector that ships unreachable and the request ID never persisted (CVE-2026-53424 / [GHSA-5x87-gf34-8ww7](https://github.com/advisories/GHSA-5x87-gf34-8ww7) critical, CVE-2026-53425 / [GHSA-4mhx-38g6-r4wq](https://github.com/advisories/GHSA-4mhx-38g6-r4wq) high, enrichment landed 2026-11-19T09:30Z)

The Elixir SAML SP library `samly` (affected v0.3.0 onward) published two legs that decompose bearer-assertion acceptance into two independently-missing checks, both landing as detailed enrichments on an otherwise quiet day:

- **Replay leg (53424):** `Samly.Helper.decode_idp_auth_resp/3` calls `esaml_sp:validate_assertion/2`, whose **default duplicate detector is a no-op**. The `/3` arity that accepts a `DuplicateFun` exists in the underlying `esaml` library and implements the SAML 2.0 "bearer assertion used once" requirement, but samly never calls it and exposes no configuration to supply one. Anyone holding a `SAMLResponse` from network capture, browser history, or logs resubmits the identical bytes repeatedly until `NotOnOrAfter` passes, minting a fresh session as the assertion's subject each time.
- **Unsolicited-response leg (53425):** `Samly.SPHandler.validate_authresp/3` validates the SP-initiated flow by comparing only RelayState, the IdP identifier, and presence of a session target URL. `SubjectConfirmationData/@InResponseTo` is **never compared to the AuthnRequest ID the SP issued, and that request ID is never persisted**, so the comparison is impossible by construction. `esaml` checks status, signature, recipient, audience, and staleness but likewise never inspects `InResponseTo`. A validly signed assertion for the **attacker's own account**, replayed with a RelayState matching the victim's session, authenticates as the victim. Signature stays intact, this is not forgery.

Durable rules:

- **"The check exists in the dependency" is not a finding of coverage, trace the call sites.** Grep the SP/verifier code for the duplicate/replay detector by function name and arity, not concept: a `/2` wrapper around a checked `/3` with a default no-op is the fingerprint. Same shape as the framework-constructed-reader XXE rule (app-level hardening does not cover what the library constructs for you) and the mssql-mcp pre-approval-execution rule (capability present, wiring absent).
- **Request-ID binding battery for every SP, unauthenticated, against your own lab IdP:** (1) capture one valid `SAMLResponse` for your own low-priv test user and resubmit it verbatim N times, positive = N sessions from one response; (2) start no flow at all (no AuthnRequest), present a signed own-account response with a RelayState copied from a victim session, positive = victim-context session without the victim ever requesting login. Both legs need only attacker-owned assertions, making this a cheap first battery on any Elixir/`samly`-based or custom SAML SP.
- **Unsolicited-response acceptance has a persistence tell:** if you cannot make the SP fail with an `InResponseTo` mismatch (e.g., by tampering a copied response's `InResponseTo` to garbage), it likely never stored the request ID at all. A control you cannot break from outside may be a control that was never built.

## November 19 follow-up: gosaml2, the AES-GCM decrypt path the CBC panic fix never touched, and decryption that runs before any validation (CVE-2026-128073 / [GHSA-5hj8-q7fv-qrj6](https://github.com/advisories/GHSA-5hj8-q7fv-qrj6), high, <= 0.11.0, fixed 0.12.0)

`gosaml2`'s `ValidateEncodedResponse()` **decrypts `EncryptedAssertion` nodes before signature or content validation completes**, at both the signed-Response and unsigned-Response call sites. The prior panic fix (GHSA-hwqm-qvj9-4jr2, v0.10.0) added a block-size check to the **AES-CBC branch only**; the AES-GCM branch in `EncryptedAssertion.DecryptBytes()` still slices `data[:NonceSize()]` with no length check, so a `CipherValue` decoding to fewer than 12 bytes panics the SP with `slice bounds out of range` pre-auth. All three GCM key sizes share the branch.

Operator rules:

- **Incomplete-fix branch-parity sweep.** When a parser crash was fixed in one algorithm branch (CBC), enumerate every sibling branch (GCM, CCM, ChaCha20-Poly1305, keywrap) and send the malformed-shape battery to each. A fix diff touching one `case` of an algorithm switch is the fingerprint that untested branches remain; for SAML this means sending short/empty/nonce-only `CipherValue` payloads per advertised transformation, not just the one previously fixed.
- **Decrypt-before-validate ordering gives you a pre-auth crash oracle.** Any response element that is decrypted before signature checks turns malformed crypto material into unauthenticated DoS and error-shape fingerprinting; on SAML SP recon, POSTing crafted `EncryptedAssertion` variants to the ACS URL distinguishes which branch (CBC vs GCM) and which validation stage a deployment reaches by the failure surface, without any IdP trust.
- Validation: lab SP with disposable IdP metadata and self-generated assertions; panic-reproducing payloads against your own instance only.

## December 6 follow-up: OpenSAML C++ ECP/SOAP forged-assertion endpoint (CVE-2026-145755 / [GHSA-w8pm-5f44-vc43](https://github.com/advisories/GHSA-w8pm-5f44-vc43), critical, OpenSAML C++ < 3.3.2, Shibboleth SP < 3.6.1 on Windows)

The OpenSAML C++ library (used by the Shibboleth Service Provider) combines message processing and security features such that an **unauthenticated remote attacker can submit forged SAML assertions to the SAML 2 Enhanced Client/Proxy (ECP) endpoint, which is enabled by default**. The forged messages can appear to come from any trusted Identity Provider and contain any attacker-chosen data, letting the attacker create a session and bypass access controls on protected resources. A similar flaw in the SOAP endpoint(s) allows forged messages such as logout requests.

Operator rules:

- **Enabled-by-default endpoints are the pre-auth surface.** ECP is on by default in Shibboleth SP; do not assume the "SAML endpoint" is only the ACS URL. Enumerate every SAML-aware route the SP exposes (ACS, ECP, SOAP, logout, metadata) and send the forged-assertion battery to each.
- **Forged-assertion battery against your own lab SP:** (1) capture one valid signed assertion for your own low-priv test user; (2) replay it verbatim to the ECP endpoint (not the ACS URL) and check whether a session is minted; (3) tamper the assertion body (NameID, attributes, subject) while keeping the signature intact by re-signing with your own IdP key; (4) test the SOAP endpoint with a forged logout/request and observe the response. Positive = session minted for an assertion the SP never saw the IdP issue.
- **SOAP endpoint parity.** The same flaw class applies to SOAP endpoints; a logout request that succeeds without a valid signed assertion is the observable. Test both directions (logout and request) and both endpoints (ECP and SOAP).
- **Proof boundary:** lab SP with disposable IdP metadata and self-generated assertions; never target third-party SPs with wrapped assertions.

## Adjacent records processed without publication

FrontMCP/`mcp-from-openapi` [GHSA-65h7-9wrw-629c](https://github.com/advisories/GHSA-65h7-9wrw-629c) (latest-version bypass of the external-`$ref` SSRF fix via name resolution, redirects, IPv4-mapped IPv6), Mockoon admin-API [GHSA-rqx4-3f6q-3x2v](https://github.com/advisories/GHSA-rqx4-3f6q-3x2v) and Mockoon sibling-prefix [GHSA-8wqc-v2q8-vff2](https://github.com/advisories/GHSA-8wqc-v2q8-vff2), Prowler beyond the table, and the Shopper siblings were already published on the [Sept 15 MCP/agent local-surface page](2026-09-15-mcp-dns-rebinding-alternate-auth-path-and-sandbox-boundaries-ghsa.md), the updated-feed re-surfacing is marked processed there. October CMS [GHSA-xv9m-fm3w-8w5x](https://github.com/advisories/GHSA-xv9m-fm3w-8w5x) completes the safe-mode trio already folded on the Sept 15 page: Laravel session store exposed to the Twig sandbox plus Eloquent `__call`-forwarded raw-SQL methods → arbitrary DB read and backend-session forgery, but gated on opt-in `cms.safe_mode` + untrusted markup editor + existing superuser session target (CVSS 3.3); the reusable reminder, **framework service objects reachable from template sandboxes carry their whole method surface, and `__call` forwarding hides raw SQL from method-name blocklists**, stays as a hygiene note rather than a new page. The two older October CMS scheme/deserialization legs remain folded on the Sept 15 page. Flowise `overrideConfig` [GHSA-5cph-wvm9-45gj](https://github.com/advisories/GHSA-5cph-wvm9-45gj) is a 2024 advisory with a 2026 duplicate marking the fix landed (disable/allow-list `overrideConfig`); its caller-controlled-config axis is already covered by the existing prediction-API coverage on the [Aug 4 Flowise page](2026-08-04-flowise-workspace-runtime-credential-boundaries-ghsa.md), no new workflow. LiteLLM and Crawl4AI late-wave items were folded into their existing product pages this run.

## Reporting heuristics

- Name the exact value that carried authority: *asserted email domain → tenant*, *unverified IdP email → linked account*, *prior thread's response status → authorization branch*, *document `type` key → prototype slot*, *package metadata field → trusted-renderer HTML*, *slash-command handler → global config write*. The value, not the CVE, is the report's spine.
- For tenant/linking findings, prove with a second disposable tenant/account pair and show the issuance-side artifact (token tenant claim, membership row presence), never real user identities.
- Keep the Mattermost/NiFi sweeps to route-family decision tables; a single denormalized handler is a complete finding, restore all lab state afterward.
- Mark the Okta-SDK item as a *library-consumer* finding: impact depends on how the integrating app branches on status codes; report the race primitive plus the consuming pattern, not a platform RCE claim.

## Sources

- GitHub Advisory Database: [GHSA-h8m9-jgf8-vwvp / CVE-2026-59151](https://github.com/advisories/GHSA-h8m9-jgf8-vwvp)
- GitHub Advisory Database: [GHSA-992q-9gwp-7r79](https://github.com/advisories/GHSA-992q-9gwp-7r79), [GHSA-v77h-2w3m-94hx](https://github.com/advisories/GHSA-v77h-2w3m-94hx)
- GitHub Advisory Database: [GHSA-j5gq-897m-2rff](https://github.com/advisories/GHSA-j5gq-897m-2rff); fix reference [okta-sdk-java 21.0.0](https://github.com/okta/okta-sdk-java/releases)
- GitHub Advisory Database: [GHSA-pqrj-4gwg-h5f7 / CVE-2025-66336](https://github.com/advisories/GHSA-pqrj-4gwg-h5f7)
- GitHub Advisory Database: [GHSA-325j-mg25-8q58](https://github.com/advisories/GHSA-325j-mg25-8q58)
- GitHub Advisory Database: [GHSA-v3mg-9v85-fcm7 / CVE-2026-56397](https://github.com/advisories/GHSA-v3mg-9v85-fcm7), duplicate [GHSA-24r3-p3x6-cqvx](https://github.com/advisories/GHSA-24r3-p3x6-cqvx)
- GitHub Advisory Database: Mattermost [GHSA-jqgv-39mg-7c2r](https://github.com/advisories/GHSA-jqgv-39mg-7c2r) (MMSA-2026-00654), [GHSA-2g8v-grq3-hq2g](https://github.com/advisories/GHSA-2g8v-grq3-hq2g) (MMSA-2026-00644), [GHSA-mxq2-5jpg-7474](https://github.com/advisories/GHSA-mxq2-5jpg-7474) (MMSA-2026-00650), [GHSA-g5vr-6pgg-74qv](https://github.com/advisories/GHSA-g5vr-6pgg-74qv) (MMSA-2026-00667), [GHSA-h998-hxxj-8q83](https://github.com/advisories/GHSA-h998-hxxj-8q83) (MMSA-2026-00664)
- GitHub Advisory Database: Apache NiFi [GHSA-chxj-gxww-q98w](https://github.com/advisories/GHSA-chxj-gxww-q98w), [GHSA-8vm2-c32j-mvfr](https://github.com/advisories/GHSA-8vm2-c32j-mvfr), [GHSA-r2g5-993q-664g](https://github.com/advisories/GHSA-r2g5-993q-664g), [GHSA-qvj8-gwpm-4x49](https://github.com/advisories/GHSA-qvj8-gwpm-4x49)
- GitHub Advisory Database: October CMS [GHSA-xv9m-fm3w-8w5x / CVE-2026-46696](https://github.com/advisories/GHSA-xv9m-fm3w-8w5x)
- GitHub Advisory Database: Concrete CMS [GHSA-f2mp-hj9g-qf89](https://github.com/advisories/GHSA-f2mp-hj9g-qf89), [GHSA-3w9f-9wfp-x8gr](https://github.com/advisories/GHSA-3w9f-9wfp-x8gr), [GHSA-82fx-23wg-996j](https://github.com/advisories/GHSA-82fx-23wg-996j), [GHSA-pmgv-hgv2-w69h](https://github.com/advisories/GHSA-pmgv-hgv2-w69h)
- GitHub Advisory Database: Elixir samly [GHSA-5x87-gf34-8ww7 / CVE-2026-53424](https://github.com/advisories/GHSA-5x87-gf34-8ww7), [GHSA-4mhx-38g6-r4wq / CVE-2026-53425](https://github.com/advisories/GHSA-4mhx-38g6-r4wq)
- Related wiki pages: [Sept 16 identity-provider authority boundaries](2026-09-16-zitadel-keycloak-nezha-identity-provider-authority-boundaries-ghsa.md), [Sept 15 AI/agent local-surface week](2026-09-15-mcp-dns-rebinding-alternate-auth-path-and-sandbox-boundaries-ghsa.md)

## December 11 follow-up: FrontMCP transparent JWT issuer/audience validation bypass (GHSA-hvvp-67p3-j379 / CVE-2026-67532, high, @frontmcp/auth and @frontmcp/sdk < 1.5.4)

`verifyTransparentToken()` in `@frontmcp/auth` v1.4.0 decodes the JWT payload **before** any cryptographic verification and appends the decoded `iss` claim to the issuer allowlist passed to `jwtVerify`, making the issuer check a tautology: a token's own claimed issuer is always accepted. The `session:verify` flow in `@frontmcp/sdk` additionally never validates the `aud` claim after a successful transparent-mode verification, so a token issued for service A (audience `https://service-a.example`) is accepted unchanged by service B. Both flaws are remotely exploitable by a low-privileged attacker who holds a JWT signed by a configured JWKS key.

Operator rules:

- **An issuer allowlist that is built from the token's own claims is not an allowlist.** For any JWT verifier that derives its `issuer` array from the decoded payload (draft payload, unverified claims), the issuer check is trivially satisfied for any JWKS-signed token. Grep fingerprint: `verifyTransparentToken`, `decodeJwtPayloadSafe`, `jwtVerify` with an `issuer` array that includes a payload-derived element. Battery: mint a token with `iss` set to an arbitrary value signed by the same JWKS key; the positive is `verify()` returning `ok: true` with the configured issuer.
- **Audience validation is a separate gate from issuer validation and must be checked independently.** For any MCP/HTTP route protected by transparent auth mode, enumerate the claims the verifier reads (`iss`, `aud`, `scope`, `exp`) and confirm each is enforced. The `session:verify` flow checks `scope` but never `aud`, so a cross-service token replay succeeds. Battery: mint a token with `aud` set to a different service's audience; the positive is the token being accepted by the victim service.
- **Transparent auth mode is the documented default for external IdP integration**, so this is not an edge case. Treat every MCP server using `@frontmcp/sdk` in transparent mode as an issuer/audience-bypass candidate until the verifier is audited.
- **Proof boundary:** lab FrontMCP with disposable RSA keys and self-generated JWTs; never target third-party IdPs or collect real tokens.
