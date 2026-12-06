# LiteLLM, Authlib, Dash uploader, and Vitest boundary batch

Source: hourly offensive-security scan, 2026-06-08. Primary entries: CISA KEV [CVE-2026-42271](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) for BerriAI LiteLLM command injection; GitHub advisories [GHSA-w8p2-r796-3vmq](https://github.com/advisories/GHSA-w8p2-r796-3vmq), [GHSA-3rf6-x59v-5jfv](https://github.com/advisories/GHSA-3rf6-x59v-5jfv), [GHSA-5xrq-8626-4rwp](https://github.com/advisories/GHSA-5xrq-8626-4rwp), and [GHSA-g868-j3qm-4j28](https://github.com/advisories/GHSA-g868-j3qm-4j28).

This batch is durable because the items share reusable operator patterns: AI gateway command surfaces, OAuth authorization endpoint redirect handling before client validation, resumable-upload path traversal into write-to-RCE primitives, exposed developer test APIs, and plugin-gated SQL injection.

## What changed

- **LiteLLM command injection entered CISA KEV**, CISA added CVE-2026-42271 for BerriAI LiteLLM command injection on 2026-06-08. Treat it as a high-priority validation target only where LiteLLM is an in-scope AI gateway, proxy, or model-routing component.
- **Authlib OAuth 2.0 open redirect**, Authlib authorization endpoints could return a `302 Location` to attacker-controlled `redirect_uri` when an unsupported `response_type` is supplied, before client lookup and redirect-URI validation.
- **dash-uploader path traversal**, unauthenticated `POST /API/dash-uploader` handling in `dash-uploader` can join attacker-controlled form values into filesystem paths. The advisory describes write primitives that can become RCE when a dropped `.pth`, WSGI module, web asset, SSH key, or similar interpreter-consumed file lands in a writable target.
- **Vitest UI/API exposure**, exposed Vitest UI or Browser Mode can allow arbitrary file read/write and script execution through privileged API features, with a Windows file-serving bypass involving `\\?\\..\\` path handling called out in the advisory.
- **TYPO3 news date-menu SQL injection**, the `georgringer/news` extension can expose unauthenticated SQL injection through a URL parameter on pages using the "Date Menu of news articles" plugin when the required plugin setting does not disable override demand.

## June 23 LiteLLM privilege-boundary update

GitHub Advisory Database added two LiteLLM authorization-boundary items: [GHSA-wpfp-gwwc-vwq6](https://github.com/advisories/GHSA-wpfp-gwwc-vwq6) / CVE-2026-47102 and [GHSA-qrc4-49gv-mv9m](https://github.com/advisories/GHSA-qrc4-49gv-mv9m) / CVE-2026-47101.

- **Self role mass assignment:** prior to 1.83.10, `/user/update` lets a reachable user update their own `user_role` field. An `org_admin` or other user who can access the endpoint can set `proxy_admin`, crossing from account profile editing into global proxy administration.
- **API key route inflation:** prior to 1.83.14, an authenticated `internal_user` can create keys with `allowed_routes` that exceed that user's role permissions. The generated key then authorizes routes the original session should not reach.

Operator validation: in an owned LiteLLM lab, create disposable users for each role, attempt only harmless role/route canaries, and compare direct-session denials against generated-key access. Do not read model provider keys, prompt history, team secrets, or production user records as evidence.

## Operator triage

1. **Map AI gateway surfaces:** look for `litellm`, LiteLLM proxy containers, `/chat/completions`-style model gateways, admin UIs for model routing, and internal agent platforms that accept model/provider configuration from users or tenants.
2. **Confirm OAuth library ownership:** identify Flask, Django, or custom OAuth authorization servers using Authlib. Prioritize public `/authorize` endpoints and products that expose Bring Your Own OAuth or identity-broker functionality.
3. **Fingerprint Dash upload endpoints:** search for Dash apps serving `/API/dash-uploader`, `dash-uploader` static assets, or Python dependency metadata for `dash-uploader` versions `0.1.0` through `0.7.0a2`.
4. **Find exposed dev/test APIs:** scan in-scope hosts and preview environments for Vitest UI routes such as `/__vitest__/`, `/__vitest_attachment__`, and browser-mode RPC endpoints. Prioritize hosts bound beyond localhost or reachable from shared VPN/build networks.
5. **Gate TYPO3 testing on plugin use:** confirm the `news` extension and the "Date Menu of news articles" plugin are active before spending time on SQLi validation. Version-only evidence is weaker than a reachable plugin route.

## Replayable validation boundaries

### LiteLLM command-injection checks

- Start with passive evidence: package manifests, container image tags, server banners, route names, or admin screenshots showing LiteLLM.
- Use a lab clone or explicitly authorized tenant before sending payloads to model/provider configuration, callback, tool, or command-adjacent fields.
- Prove execution with a benign marker such as `id`, `whoami`, DNS canary, or writing to a disposable temp path. Do not read real secrets, prompt logs, model API keys, or cloud metadata.
- Capture the exact feature path that crosses the boundary: user role, endpoint, parameter, model/provider/plugin setting, and whether execution occurs in the proxy, worker, or sidecar context.

### LiteLLM role and generated-key checks

- Preconditions: owned LiteLLM lab, affected version, disposable `internal_user`, `org_admin`, and `proxy_admin` accounts, and non-sensitive test routes.
- For `/user/update`, attempt to update only the current user's `user_role` field and record whether the API accepts a transition outside the user's assigned role envelope.
- For key generation, request an API key whose `allowed_routes` includes a harmless admin-only route the session cannot access directly, then compare direct-session and key-auth responses.
- Positive evidence: before/after user role, generated key metadata with redacted token value, route-decision table, and patched negative control.
- Stop before listing real users, teams, spend logs, provider keys, models with sensitive prompts, or production prompt history.

### Authlib authorization redirect checks

- Build a harmless request to the authorization endpoint using an unsupported `response_type` and a tester-controlled `redirect_uri`.
- Confirm whether the server returns a `302` to the unregistered redirect URI without requiring a valid client, login session, consent, or pre-registered callback.
- Preserve only the status line, `Location` header, request path, and synthetic domain. Avoid including real OAuth client secrets, authorization codes, or tokens.
- Impact is strongest when the redirect can be chained into phishing-resistant login confusion, OAuth mix-up, token-leak preconditions, or trusted-domain redirect allowlist bypasses.

### dash-uploader write-primitive checks

- First verify the endpoint exists with a non-destructive upload to the intended uploads directory.
- Test traversal only inside a disposable lab or a target-provided test path. Use a canary filename and content; do not overwrite application code or system files in production.
- If RCE validation is explicitly approved, prefer a controlled restart path in a clone and a single benign marker. Document whether `.pth`, WSGI overwrite, Dash `assets/` JavaScript, or another interpreter-consumed path created impact.
- Record the process user, destination permissions, traversal form fields, and cleanup steps.

### Vitest UI/API checks

- Treat exposed Vitest as a development-interface finding, not just a package-version finding. Validate network reachability and whether the API token can be recovered from `/__vitest__/`.
- For file-read checks, use synthetic files in the project or lab filesystem. On Windows targets, include the `\\?\\..\\` path-shape only when authorized.
- For write/execute checks, stay within test files and use the UI/API rerun path with a benign marker. Do not execute arbitrary payloads or read developer secrets.
- Include binding evidence (`localhost` versus network host), `allowWrite` / `allowExec` configuration if visible, and route transcripts.

### TYPO3 news SQLi checks

- Confirm the `news` extension, vulnerable version range, and Date Menu plugin route are present.
- Use low-impact boolean, timing, or error-differential probes against the documented URL parameter only after confirming scope.
- Avoid dumping table data. A single controlled predicate difference plus version/plugin evidence is enough for a high-quality bug-bounty report.
- Include the TypoScript/plugin setting evidence when available, especially whether `disableOverrideDemand` changes exploitability.

## Reporting heuristics

- Separate **reachability** from **impact**: exposed endpoint, vulnerable component, exact parameter, and role/session requirements first; command execution, file write, redirect abuse, or SQLi impact second.
- Prefer canaries and synthetic markers over sensitive reads. The best reports prove the boundary break without collecting secrets.
- Include negative controls where possible: unsupported versus supported OAuth `response_type`, traversal versus normal upload path, Vitest local-only versus network-bound behavior, and Date Menu route present versus absent.
- For CISA KEV items, cite the KEV listing as exploitation-in-the-wild prioritization, but still provide product-specific proof from the authorized environment.

## Notes on skipped items from this scan

- Prometheus remote-read snappy payload DoS (GHSA-8rm2-7qqf-34qm) remains processed without publication because it is availability/resource-exhaustion-only for this wiki's offensive operator focus.
- The ProjectDiscovery blog RSS endpoint checked during the scan returned HTTP 404; the main ProjectDiscovery RSS remained available and unchanged.
- PortSwigger Research, Trail of Bits, GitHub Security Blog, and Disclosed had no separate new promotable deltas beyond items already represented in the wiki or not aligned to durable operator workflows.

## July 22 LiteLLM guardrail, MCP, OIDC-file, and Skills follow-up

Four advisories add concrete AI-gateway boundaries. Fixed versions differ: Custom Code Guardrails require 1.82.0, Skills extraction 1.83.7, request-supplied OIDC file references 1.83.10, and MCP OAuth2 passthrough 1.84.0. Confirm the route, role, and feature before validation.

| Advisory | Boundary to validate |
| --- | --- |
| [GHSA-72m8-9m7m-h278](https://github.com/advisories/GHSA-72m8-9m7m-h278) / CVE-2026-59821 | Production `POST /guardrails` and `PUT /guardrails/{id}` did not apply the custom-Python checks used by the test endpoint; an unset master key could also widen who was treated as proxy admin. |
| [GHSA-7488-6r32-c95q](https://github.com/advisories/GHSA-7488-6r32-c95q) / CVE-2026-59822 | MCP Streamable HTTP OAuth2 passthrough could replace failed LiteLLM-key validation with an empty auth object, allowing an arbitrary bearer value to establish a tool-capable session. |
| [GHSA-4g5m-c9r5-49xf](https://github.com/advisories/GHSA-4g5m-c9r5-49xf) / CVE-2026-59819 | A privileged `/health/test_connection` caller could place an `oidc/file/` reference in `litellm_params` and make the proxy resolve a local file. This is a privileged feature boundary, not an unauthenticated read. |
| [GHSA-5jmr-gcrj-2c9q](https://github.com/advisories/GHSA-5jmr-gcrj-2c9q) / CVE-2026-59820 | A user/key allowed to call Skills or broad LLM routes could upload ZIP entries that escape the skill staging directory during extraction. |

Run a disposable proxy with fake provider keys, a synthetic MCP tool that returns a constant, one canary file under a temporary directory, and a Skills staging root plus adjacent outside-canary directory. Test with and without a master key and with separate proxy-admin, internal-user, and route-limited keys.

For guardrails, submit only Python that writes a fixed marker in the disposable container; compare the test endpoint with production create/update. For MCP, compare no header, malformed/random bearer, valid LiteLLM key, and valid upstream OAuth token; invoke only one inert tool. For OIDC references, point only to the synthetic canary and capture redacted field presence or a canary hash. For Skills, prove only that one marker lands in the adjacent disposable directory and compare slash, backslash, absolute, dot-segment, and symlink entries where supported. Never inspect environment variables, connect production MCP servers, or target startup files, credentials, package paths, or host services.

Name **test-only code validation to production guardrail execution**, **failed LiteLLM auth to authenticated MCP session**, **connection-test parameter to local canary file**, or **skill archive member to outside-stage write**. A marker-only file or tool response is sufficient; do not turn proof into secret collection or persistence.

## October 27 follow-up: the empty-signatures fail-open sibling in the same library family ([GHSA-6v38-4h7w-rj9h](https://github.com/advisories/GHSA-6v38-4h7w-rj9h) / CVE-2026-96760, critical, Authlib < 1.9.0)

`JsonWebSignature.deserialize_json()` initializes `is_valid = True` and only ever flips it to `False` **inside** the loop over `obj["signatures"]`. A JSON Serialization JWS with `"signatures": []` iterates zero times, the flag survives, and the payload returns as "verified" with no key consulted at all. Duplicate marker GHSA-6m87-8wg6-hh8w.

Operator rules this adds to the Authlib rows above:

1. **Empty-collection fail-open is a first-class probe shape.** Anywhere a validator loops over a collection of proofs (signatures, certificates, chain elements, approvals) and starts from `valid = True`, submit the **zero-element** variant before any forged one. The battery for any JWS JSON-serialization verifier: `signatures:[{}]` (malformed), `signatures:[<valid-for-wrong-key>]`, `signatures:[]`, key absent. The third leg is where libraries with a `count == 0` semantic gap die.
2. **Cross-library same-primitive sweep.** When one library fails an empty-collection or default-flag check, re-run the identical canary against sibling implementations of the same RFC (python-jose, jose-node, Nimbus, java-jose), parser parity across languages is this wiki's standing rule, and JSON-vs-compact serialization are two parsers to test separately (compact JWS has no signature array at all, so only the JSON form carries this defect).
3. Validation boundary: local harness only, forged payload is a synthetic `{"role":"admin"}` marker; never point forged tokens at production verifiers.

## September 16 late-wave LiteLLM follow-up: MCP spec loader SSRF, async guardrail `call_type` mismatch, SSO session retention, user-enumeration fix gap (4 GHSAs)

Four additional records (published 2026-06-21, surfaced via the updated feed 2026-09-14) extend the LiteLLM boundary set. All affect ≤ 1.82.x lines; confirm the deployment version and route before validating.

| Advisory | Boundary to validate |
| --- | --- |
| [GHSA-c693-x898-5g4h](https://github.com/advisories/GHSA-c693-x898-5g4h) / CVE-2026-12798 | MCP OpenAPI spec loader `load_openapi_spec_async` accepts an unvalidated `spec_path` URL → server-side fetch of arbitrary destinations (SSRF). Same loader pattern as the July 22 MCP OAuth entry: an MCP-config field is an egress control point. |
| [GHSA-p897-vf7j-f5h8](https://github.com/advisories/GHSA-p897-vf7j-f5h8) / CVE-2026-12797 | BannedKeywords / AzureContentSafety guardrails bypass via `call_type` mismatch on async endpoints, the pre-call hook keys off a call-type field that async routes set differently, so the guardrail silently no-ops. Guardrail coverage must be tested per endpoint family (sync, async, streaming), never assumed from one passing test. |
| [GHSA-w2mh-qq9q-453x](https://github.com/advisories/GHSA-w2mh-qq9q-453x) / CVE-2026-12796 | SSO login does not invalidate previous UI session tokens, re-authenticating via SSO leaves old session tokens live. Session-rotation differential: capture token A, SSO re-login, confirm token A still authorizes. |
| [GHSA-m2v5-74w2-qhcj](https://github.com/advisories/GHSA-m2v5-74w2-qhcj) / CVE-2026-12799 | `ui_view_users` incomplete fix for CVE-2025-0628 → UI user enumeration still yields system-wide disclosure. **Incomplete-fix follow-up pattern:** re-run the original enumeration matrix on the fixed build rather than trusting the advisory history. |

Validation stays inside the July 22 discipline: disposable proxy with fake provider keys, owned no-content callback for the `spec_path` leg, benign marker keyword for the async guardrail leg (compare sync vs async endpoint outcomes), and two disposable UI sessions for the rotation check. Never enumerate real users, never point `spec_path` at internal services or metadata endpoints, never retain real session tokens in evidence. The reusable axes, **per-endpoint guardrail parity**, **SSO re-auth session invalidation**, **config-field SSRF on MCP loaders**, are already the page's audit checklist; these four are added rows, not a new page.

## September 17 follow-up: `user_config` nesting defeats the `api_base` SSRF guard (GHSA-hx8v-g79f-8w5f)

[GHSA-hx8v-g79f-8w5f](https://github.com/advisories/GHSA-hx8v-g79f-8w5f) / [CVE-2026-59823](https://nvd.nist.gov/vuln/detail/CVE-2026-59823) (affected ≤ 1.83.8, fixed 1.83.9): `is_request_body_safe` blocks top-level `api_base` and `base_url` keys, but the `user_config` request-body object is also used to build the outbound router, smuggling `api_base` **inside `user_config`** redirects the proxy's outbound request to any host. Exploitation requires a valid virtual key (authenticated-caller SSRF).

Operator value: the guard is a **flat key-blocklist applied only at the top level of a nested JSON body that is itself merged into router construction**. The audit rule generalizes to any request body with config-object passthrough: enumerate which nested objects reach outbound-request construction (`user_config`, `litellm_params`, `deployment`, model config) and re-test every blocked top-level key at each nesting depth, blocklists that do not walk the tree are bypassed by one level of nesting. Validation: disposable proxy with fake provider keys, one owned no-content callback as the nested `api_base` target, one virtual key; evidence is the callback hit with the redacted key attached. Never point at internal services or metadata endpoints. Same shape as the `spec_path` MCP-loader row above, a body field is the egress control point, but this one proves the depth gap, not the missing check.

## October 1 follow-up: the denylist grows holes faster than the router does (GHSA-3cv6-jpf6-8222)

[GHSA-3cv6-jpf6-8222](https://github.com/advisories/GHSA-3cv6-jpf6-8222) (medium, fixed across 1.88.6-1.96.2): request-body validation remained a **denylist** that (a) missed sensitive routing/credential parameters and (b) did not inspect parameters **nested inside other request fields**; and when a caller-supplied routing value was applied, the proxy did **not clear the operator's stored provider key**, so the outbound call carried provider credentials to the caller-chosen destination. Any authenticated proxy user → SSRF + operator provider-credential exfiltration.

Operator value beyond the Sept 17 nesting lesson: this proves the **credential-relay leg**, a body-level destination override is not just blind SSRF, it is an *authenticated credential-delivery* primitive whenever the guard's fail-action is "apply value, keep the configured key." Audit rule for any AI gateway/proxy with authenticated users: (1) diff the denylist against every field consumed by outbound-request construction, at every nesting depth; (2) for each accepted override (or override the guard merely fails to see), verify the outbound request's credential state, does the operator key ride along? Proof shape: disposable proxy, fake provider key, owned no-content callback as the nested destination, evidence = callback hit carrying the fake key header. Never test with live provider credentials. Vendor workaround note (`allow_client_side_credentials: false`) doubles as a fingerprint: check whether the toggle exists and its default on any deployed LiteLLM-class gateway.

## October 27 follow-up: one key, two jobs, salt-key cross-domain reuse turns API-key minting into admin-token minting ([GHSA-7hp6-4w63-5g45](https://github.com/advisories/GHSA-7hp6-4w63-5g45) / CVE-2026-114612, high, > 1.91.0 exploitable in default config; 1.87.0-1.90.x only with `EXPERIMENTAL_UI_LOGIN=true`)

An `internal_user` requests a new API key with a crafted metadata field containing a forged admin credential as the "secret" value. The proxy encrypts it with the **same salt key** it uses to mint session tokens and returns the ciphertext; presenting that ciphertext as a bearer token makes the proxy decrypt it, trust the forged `proxy_admin` identity, and hand over full admin, including arbitrary command execution via the MCP stdio endpoint. Discovered by OPSWAT Unit 515.

Operator rules this adds:

1. **Credential-domain separation audit.** Anywhere one symmetric key serves both "seal secrets at rest" and "mint auth tokens," every encrypt-or-encrypt-and-return endpoint is a token-forgery oracle. Fingerprint: grep the codebase/config for one key/env var (`SALT_KEY`-class) consumed by both a secret-encryption module and a session/token module; then ask which authenticated endpoints encrypt *caller-supplied* content and echo the result.
2. **Encrypt-anything probe.** With the lowest privileged account you hold, submit a synthetic forged-identity blob as every "secret"-shaped input (key metadata, custom values, webhook secrets) and replay the returned ciphertext in every bearer/session slot the product accepts. Success shape: an admin-scoped call succeeds with a token you never issued.
3. **Config-gate fingerprint:** `EXPERIMENTAL_UI_LOGIN` presence/absence is remotely observable via login-flow shape; version-band the exploitability before spending time. Validation stays in a disposable proxy with fake provider keys and synthetic admin-identity markers; never mint real user keys on shared deployments.

## October 27 16:1xZ follow-up: the alias hole in the same denylist, `vertex_ai_credentials` reaches the credential loader ([GHSA-g5ff-637f-6q2m](https://github.com/advisories/GHSA-g5ff-637f-6q2m), high, < 1.95.0)

`internal_user_viewer` (SSO-obtainable on many deployments) POSTs a crafted `vertex_ai_credentials` value to `/utils/transform_request`. The request-body safety blocklist rejected `vertex_credentials` but **missed its alias `vertex_ai_credentials`**; the value reached the Vertex AI credential loader, which performed an arbitrary local file read and shipped contents to an attacker-controlled URL, `/proc/self/environ` yields `LITELLM_MASTER_KEY` and provider API keys, escalating to proxy-admin (same destination as the salt-key leg below).

Operator rule extending the October 1 denylist audit: **enumerate field aliases, not just fields.** For every blocked parameter name, generate the alias vocabulary the loader code itself accepts (`<prefix>_ai_<name>`, `_`/`-` swaps, plural/singular, provider-prefixed spellings like `vertex_`/`bedrock_`/`azure_`) and re-run the blocklist probe per spelling. The fingerprint is any code path where a *validator* and a *consumer* each maintain their own name list, diff the two sets from the fix diff (this fix merely added the missing alias, confirming the validator-side enumeration model). Proof shape: disposable proxy, synthetic file outside the app tree, owned no-content callback as egress sink; never read real env/keys on shared deployments.

## November 16 follow-up: LiteLLM OIDC userinfo cache keyed on `token[:20]`, JWT header prefix collision turns cache hit into identity inheritance ([GHSA-jjhc-v7c2-5hh6](https://github.com/advisories/GHSA-jjhc-v7c2-5hh6) / CVE-2026-35030, critical, fixed 1.83.0, enrichment landed 2026-11-16)

Original April advisory, enriched with full mechanics this wave. With `enable_jwt_auth: true`, the OIDC userinfo cache keyed entries on the **first 20 characters of the JWT**. Every token from the same issuer shares an identical header prefix (`eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9`-shaped, well over 20 chars), so an unauthenticated attacker crafting *any* token whose first 20 characters match a legitimately cached token's prefix lands on the victim's cache entry and inherits their identity and permissions.

Operator rules:

1. **Cache-key entropy audit for every identity cache you meet.** Ask: what fraction of the credential actually lands in the key? Prefix-of-token, truncated-hash, first-N-chars keys are the same bug in different clothes, this is the sibling of the Sept/Oct cache-key-collision family (OpenFGA, Angular TransferState) with a *predictable prefix* twist: JWT headers are canonical, so the "collision" is guaranteed, not lucky.
2. **Probe shape for JWT-auth gateways:** log in as a low-priv lab user to populate the userinfo cache, then present a synthetic token you built yourself (valid header prefix, garbage payload) and check whether the gateway resolves the *victim's* identity instead of rejecting. Success shape = authorization decisions matching the cache-priming user while your signature never validated. Disposable LiteLLM, synthetic canary identities, no live tokens.
3. **Config-gate fingerprinting:** `enable_jwt_auth` is off by default, "most instances are not affected" per the vendor, so version-band and config-shape the target (login flow exposes whether OIDC/JWT is the auth path) before spending time, same pre-band discipline as the October 27 salt-key leg above.
4. **Enrichment-landing tell re-confirmed:** an April sparse advisory resurfacing in the updated feed with full mechanics is the signal that details went public; re-read old sparse AI-gateway advisories on update events.

## November 18 follow-up: ALTCHA PHP skips its HMAC check entirely when the signature field is *absent*, the absent-proof leg of the CAPTCHA-battery (CVE-2026-71481 / [GHSA-82w8-65qw-gch6](https://github.com/advisories/GHSA-82w8-65qw-gch6), high, altcha v2 < 2.0.3)

- **ALTCHA PHP `verifySolution` treats a missing `signature` key as "no HMAC configured"**: when `hmacSignatureSecret` *is* configured but the submitted challenge JSON simply omits the signature field, the condition evaluates false, signature verification is skipped, and the PoW check runs against unverified parameters, so the attacker **self-issues a trivial-difficulty challenge, solves it locally, and submits a payload that verifies true**. Complete CAPTCHA bypass on the recommended production configuration. Operator rules, extending the empty-collection list above: (1) the absent-proof battery now has a *field-level* sibling to the zero-element collection: for every signed/verified structure, run the three-shape table **present-valid / present-invalid / key-absent**, and the absent leg is where `if (sig) verify(sig)` shapes die; (2) the fix shape is the tell: patch split the condition so absent-signature is *explicitly rejected when a secret is configured*, meaning the vulnerable code conflated "no signature" with "no secret configured", grep any verifier for `if (.$sig` / `if (payload.signature)` guard patterns that branch to success rather than failure; (3) CAPTCHA/PoW bypasses matter offensively beyond spam framing: these gates front login, signup, and password-reset endpoints, bypassing them re-enables unbounded credential spraying and account enumeration, so on engagements test CAPTCHA integrity as an auth-rate control (self-issue low-difficulty challenge, replay against `/login`) before pricing rate-limit findings. Validation boundary: your own lab deployment with your own disposable accounts; never defeat a third-party CAPTCHA gate at volume against production endpoints.

## November 24 follow-up: LiteLLM six-leg ZDI wave, pass-through module import, MCP stdio config injection, env-name secret resolver, and the key-management authz gaps (6 GHSAs, published 2026-11-24T21:31Z)

A coordinated ZDI engagement (ZDI-CAN-29838, 31433, 31482, 31815, 32342, 32649) published six LiteLLM advisories in one minute. All require authentication, none require admin: a standard API key is the entry ticket. Legs: (1) **pass-through endpoints code injection** ([hq8p](https://github.com/advisories/GHSA-hq8p-44jw-2jhm) / CVE-2026-136539, high): `pass_through_endpoints` config lacks validation of code before it is executed via module import, attacker-supplied module/spec material reaches an import sink, RCE as the service account; (2) **MCP stdio command injection** ([r292](https://github.com/advisories/GHSA-r292-cv88-8fr7) / CVE-2026-136535, high): MCP stdio server configuration strings are passed unvalidated into a system call, a user who can register an MCP server config gets command execution; (3) **secret-manager OIDC resolver env disclosure** ([x6vw](https://github.com/advisories/GHSA-x6vw-qjh5-j25m) / CVE-2026-136540, medium): the secret-resolution handler resolves user-supplied values against **environment variables** without validation, so a secret-reference field becomes an env-read oracle, chained by the reporter toward service-account code execution; (4) **`is_request_body_safe` api_base SSRF** ([vh8q](https://github.com/advisories/GHSA-vh8q-246j-mm6f) / CVE-2026-136536, medium): the `api_base` parameter in chat-completion requests still reaches the outbound fetch despite the guard, continuing the September/October denylist lineage on this page; (5) **key_management_endpoints missing authorization** ([4529](https://github.com/advisories/GHSA-4529-qrqc-pjwp) / CVE-2026-136537, medium): key-management routes act without the authorization check; (6) **virtual key model-alias incorrect authorization** ([mgxv](https://github.com/advisories/GHSA-mgxv-x66r-gh74) / CVE-2026-136538, medium): model aliases escape their key's model scope, cross-tenant model access via alias resolution.

Operator rules this adds:

1. **Config-to-import is the newest AI-gateway RCE grammar.** Pass-through/custom-endpoint features let authenticated users declare "fetch this provider via this module." Grep any AI gateway for config fields consumed by `import`/`importlib`/entry-point loaders, then register a lab provider config pointing at a module *you* control (local file or owned package index) and watch for the import. Same audit shape as the vLLM/LMDeploy `trust_remote_code` family: the config plane of inference tooling is a code plane.
2. **MCP stdio config = argv, again.** Any product that lets a user register an MCP server stores a command plus args and later spawns it. This leg plus the November 23 MCP-parser wave says: treat MCP server config fields as shell material, test metacharacters and leading-dash shapes at *registration time with a denied process recorder*, and check whether the spawn goes through a shell or argv.
3. **Secret resolvers are env oracles.** Where a product resolves `os.environ/NAME`-style secret references for *user-supplied* names, enumerate which namespaces a low-priv user can read; `LITELLM_MASTER_KEY`-class variables and cloud credential names are the prize. Battery: request resolution of a synthetic marker variable you injected into the lab process env, diff against a name that should be denied.
4. **Route-family authorization parity sweep.** Two of six legs are plain missing-authorization on *management* route families (key management, alias scoping) reachable with a normal key. The replayable probe: with the lowest-privilege token you hold, run the full admin-route inventory collected from OpenAPI/routes code against the token and diff expected-403 vs observed-act, the same REST-vs-MCP parity discipline used across this page's earlier follow-ups.

## December 6 follow-up: LiteLLM OIDC file-reference read and Skills archive extraction traversal ([GHSA-4g5m-c9r5-49xf](https://github.com/advisories/GHSA-4g5m-c9r5-49xf) / CVE-2026-59819, low, fixed 1.83.10-stable; [GHSA-5jmr-gcrj-2c9q](https://github.com/advisories/GHSA-5jmr-gcrj-2c9q) / CVE-2026-59820, medium, fixed 1.83.7-stable)

Two LiteLLM file-boundary legs, both request-supplied and both reachable with a normal API key or privileged proxy caller:

- **OIDC file-reference local read** (`/health/test_connection`): `litellm_params` values containing `oidc/file/` references are resolved against the local filesystem, so a proxy administrator or privileged caller can point the resolver at an arbitrary path and read it. Defense-in-depth framing, not cross-tenant, but the probe shape is the same as the October 27 `vertex_ai_credentials` leg: enumerate file-reference prefixes the resolver accepts, then re-run the read per spelling.
- **Skills archive extraction traversal** (`POST /v1/skills`): uploaded skill ZIP archives are extracted without sufficient path validation, so an authenticated user with `allowed_routes` including `/v1/skills`, `anthropic_routes`, or `llm_api_routes` can write files outside the intended extraction/staging directory. Arbitrary file write, potentially RCE depending on deployment configuration and writable paths.

Operator rules:

1. **Enumerate file-reference prefixes, not just fields.** For every resolver that accepts `<scheme>/<path>`-style values, generate the prefix vocabulary the loader itself accepts (`oidc/file/`, `vertex_ai_credentials`-class aliases, `file://`, `path:`) and re-run the read per spelling. The validator-side enumeration model is the tell.
2. **Archive extraction is a write-primitive check.** For any product that accepts uploaded archives, upload a crafted ZIP with traversal entries (`../`, absolute paths, symlinks) and verify where files land. Stop at a disposable staging directory; do not overwrite application code or system files in production.
3. **Route-scoped access is the gate.** Both legs require the caller's key to carry the relevant route (`/health/test_connection` for the OIDC read, `/v1/skills` for the archive write). Confirm the route-scoping before spending time; a key with `allowed_routes` excluding the route is a negative control, not a finding.
