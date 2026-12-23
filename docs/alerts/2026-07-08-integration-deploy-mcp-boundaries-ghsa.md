---
title: Integration, deployment, agent, CMS, and MCP boundary checks from July 8 GHSA wave
---

# Integration, deployment, agent, CMS, and MCP boundary checks from July 8 GHSA wave

This batch turns a July 8 GitHub Advisory wave into replayable validation ideas for authorized pentests and bug-bounty work. The common thread is parser, browser, route, or filesystem state that operators trusted to constrain an integration boundary, but which did not apply on every input path.

Sources:

- [GHSA-vmfc-9982-2m45: Weblate SSRF private-range bypass](https://github.com/advisories/GHSA-vmfc-9982-2m45)
- [GHSA-2jcc-mxv7-p3f9: oasdiff git-revision external `$ref` bypass](https://github.com/advisories/GHSA-2jcc-mxv7-p3f9)
- [GHSA-6w3m-4hhp-775q: KEDA PostgreSQL connection-string parameter injection](https://github.com/advisories/GHSA-6w3m-4hhp-775q)
- [GHSA-f66q-9rf6-8795: Flask-Security-Too WebAuthn freshness bypass](https://github.com/advisories/GHSA-f66q-9rf6-8795)
- [GHSA-4g5x-hcwm-82jw: Goploy file-diff path traversal](https://github.com/advisories/GHSA-4g5x-hcwm-82jw)
- [GHSA-26rh-24rg-j3vv: Goploy cross-namespace project/file IDOR and git-remote RCE primitive](https://github.com/advisories/GHSA-26rh-24rg-j3vv)
- [GHSA-q855-8rh5-jfgq: ha-mcp unauthenticated add-on settings routes](https://github.com/advisories/GHSA-q855-8rh5-jfgq)
- [GHSA-v3q9-hj7j-63hq: aiosmtplib SMTP CRLF command injection](https://github.com/advisories/GHSA-v3q9-hj7j-63hq)
- [GHSA-gvhc-wv3v-7pf8: Kite cluster overview RBAC bypass](https://github.com/advisories/GHSA-gvhc-wv3v-7pf8)
- [GHSA-m557-wrgg-6rp4: phpseclib X.509 AIA certificate-validation SSRF](https://github.com/advisories/GHSA-m557-wrgg-6rp4)
- [GHSA-gr75-jv2w-4656: LangChain file-search and loader path traversal](https://github.com/advisories/GHSA-gr75-jv2w-4656)
- [GHSA-5j6p-jrrm-6x94: Apache Airflow KubernetesExecutor Execution API JWT exposed in worker pod command-line arguments](https://github.com/advisories/GHSA-5j6p-jrrm-6x94)
- [GHSA-vr7m-c6v4-8cx8: Apache Airflow FAB / Keycloak logout paths leave API JWTs valid until expiry](https://github.com/advisories/GHSA-vr7m-c6v4-8cx8)
- [GHSA-vqc2-c9jh-3jjv: Apache Fesod `UrlImageConverter` user-supplied image URL SSRF](https://github.com/advisories/GHSA-vqc2-c9jh-3jjv)
- [GHSA-37h2-6p4f-mp3q: Serena fixed-port unauthenticated Flask dashboard DNS-rebinding to agent memory/RCE](https://github.com/advisories/GHSA-37h2-6p4f-mp3q)
- [GHSA-xqhv-chqm-fhcc: Joro wildcard-CORS local API plugin upload RCE](https://github.com/advisories/GHSA-xqhv-chqm-fhcc)
- [GHSA-v5px-423j-pf7p: Nuclio cron trigger headers/body shell-command injection](https://github.com/advisories/GHSA-v5px-423j-pf7p)
- [GHSA-9x82-rm84-c6x7: DSpace LDN Velocity template RCE chain](https://github.com/advisories/GHSA-9x82-rm84-c6x7)
- [GHSA-9qm4-rh6w-pq5x: DSpace LDN template path traversal](https://github.com/advisories/GHSA-9qm4-rh6w-pq5x)
- [GHSA-c827-pw3m-67w7: DSpace ORE resource URI scheme validation gap](https://github.com/advisories/GHSA-c827-pw3m-67w7)
- [GHSA-v66x-68f2-pxf5: DSpace curation reporter output path traversal](https://github.com/advisories/GHSA-v66x-68f2-pxf5)
- [GHSA-35rm-7j9c-2f7m: async-tar PAX extension-header desync and entry/content smuggling](https://github.com/advisories/GHSA-35rm-7j9c-2f7m)
- [GHSA-wf93-45jw-7689: pip entry-point script path traversal](https://github.com/advisories/GHSA-wf93-45jw-7689)
- [GHSA-rmxx-v9rj-vpvg: Casdoor local filesystem storage provider arbitrary file write](https://github.com/advisories/GHSA-rmxx-v9rj-vpvg)
- [GHSA-75w3-gmqx-993q: Waku cross-origin CSRF on RSC server action dispatch](https://github.com/advisories/GHSA-75w3-gmqx-993q)
- [GHSA-43fc-v873-qw85: Waku `unstable_redirect()` open redirect](https://github.com/advisories/GHSA-43fc-v873-qw85)
- [GHSA-659f-rgp5-w4wf: Skipper OPA request-body authorization bypass on chunked / HTTP/2 requests](https://github.com/advisories/GHSA-659f-rgp5-w4wf)
- [GHSA-4jhm-jv67-739f: `lxml_html_clean.Cleaner` namespaced URL attribute sanitizer bypass](https://github.com/advisories/GHSA-4jhm-jv67-739f)
- [GHSA-6h3c-r723-7fx3: NL Portal task IDOR and tampering](https://github.com/advisories/GHSA-6h3c-r723-7fx3)
- [GHSA-qpm9-h556-mwxm: NL Portal GraphQL document and decision IDOR](https://github.com/advisories/GHSA-qpm9-h556-mwxm)
- [GHSA-vmwx-m75v-qvch: Sharp Quick Creation Command missing authorization](https://github.com/advisories/GHSA-vmwx-m75v-qvch)

!!! warning "Authorized validation only"
    Keep every proof in a lab or customer-approved environment. Use canary URLs, marker files, fake SMTP servers, disposable clusters, inert project repositories, throwaway browser profiles, and synthetic portal records. Do not read secrets, redirect live production integrations, alter real deployment remotes, upload executable plugins, poison real agent memories, submit another user's real forms, or approve dangerous MCP actions.

## Operator use

Use this page when a scope includes:

- translation/localization platforms that fetch repositories or remote VCS URLs;
- OpenAPI diff or review pipelines that claim to disable external `$ref` resolution;
- Kubernetes event-driven autoscaling where tenants can submit `ScaledObject` or `TriggerAuthentication` metadata;
- Flask apps that rely on WebAuthn reauthentication freshness for sensitive actions;
- self-hosted deployment dashboards with project namespaces and remote server inventories;
- Home Assistant MCP add-ons or other MCP tools exposed through trusted-LAN assumptions;
- Python mail integrations that pass user-influenced envelope addresses into `sendmail()`-style APIs;
- multi-cluster Kubernetes dashboards that select a target cluster from headers, query strings, or cookies;
- certificate-enrollment, SAML, mTLS, webhook-signature, or document-signing flows that parse caller-supplied X.509 certificates server-side;
- LLM agents, RAG tools, or developer assistants that expose LangChain filesystem search, prompt loaders, or chain/agent config loaders to untrusted prompts, shared repositories, or tenant workspaces;
- Apache Airflow deployments where the `KubernetesExecutor`, `FabAuthManager`, or `KeycloakAuthManager` joins Kubernetes read permissions, worker pod specs, and Execution API authorization;
- spreadsheet, report, document, or workflow importers that fetch remote images through Apache Fesod `fesod-sheet` or equivalent URL-to-image converter components;
- local developer/agent dashboards that listen on predictable loopback ports and trust browser same-origin policy, CORS, Host headers, or DNS stability as their only boundary;
- serverless or platform controllers where tenant-supplied trigger metadata is rendered into Kubernetes Jobs, CronJobs, shell wrappers, or generated config;
- repository, archive, package-manager, CMS, or identity platforms that turn user-controlled path names, entry-point names, URI schemes, templates, storage providers, or object IDs into file reads/writes or privileged records;
- React Server Components / server-action frameworks where cross-origin forms or safelisted content types can reach state-changing server actions.
- Waku apps that pass callback, return, or `next` parameters to `unstable_redirect()` after login, invite, checkout, or OAuth-like flows.
- Skipper reverse proxies where `opaAuthorizeRequestWithBody` policies are expected to deny or allow requests based on JSON/body fields.
- HTML sanitization pipelines using `lxml_html_clean.Cleaner` or legacy `lxml.html.clean` with `safe_attrs_only=False` but still relying on JavaScript URL-scheme stripping.

## Recon checklist

| Boundary | What to look for | Safe canary |
| --- | --- | --- |
| Outbound URL filters | Transitional IPv6 ranges, multicast, semi-private IPv4 ranges, IPv4-mapped IPv6, and hostname aliases not covered by the allowlist/denylist | Owned callback host and a synthetic internal canary service approved for the test |
| OpenAPI `$ref` loading | Separate file, URL, git-revision, GitHub Action, and library load paths with different external-ref settings | `$ref` to an owned callback and a disposable local marker file in a temp workspace |
| Libpq-style connection strings | Tenant fields concatenated as `key=value` with only literal spaces escaped | Mock PostgreSQL listener and fake credentials |
| WebAuthn freshness | Reauthentication route verifies a credential but does not bind the proven credential owner to the current session user | Two disposable users with separate WebAuthn credentials |
| Deployment namespaces | Body-supplied project IDs, file IDs, server IDs, namespace headers, or git remote URLs accepted without server-side ownership checks | Two disposable namespaces/projects and inert repository URLs |
| MCP settings routes | Settings, policy, approval, backup, restart, or tool-visibility endpoints mounted both under a secret path and at a bare root path | Route/status matrix and inert policy toggles in a lab add-on |
| SMTP envelope APIs | Sender/recipient values copied into SMTP commands without rejecting `\r` or `\n` | Local fake SMTP server and a benign marker command sequence |
| Cluster dashboards | `x-cluster-name`, query, or cookie target selection before RBAC middleware | Two disposable clusters or mocked clientsets with aggregate-only canaries |
| Certificate-chain fetching | X.509 AIA `caIssuers` URLs fetched during validation of an untrusted certificate | Owned HTTP callback and an approved synthetic internal canary, never metadata endpoints |
| Agent file tools | Glob patterns, prompt/config path fields, symlinks, or path-prefix checks that are validated before canonicalization | Temp workspace with in-root and sibling marker files plus symlink canaries |
| Airflow orchestration tokens | Worker pod command-line args expose Execution API JWTs, or UI logout does not revoke API JWTs for FAB / Keycloak auth managers | Disposable Airflow namespace, fake DAG/Variable markers, and redacted token-prefix evidence |
| Spreadsheet image URL converters | Cell, template, CSV/Excel, report, or API fields interpreted as remote image URLs by Fesod-style converters | Owned callback image endpoint and, only when approved, a synthetic internal canary URL |
| Browser-to-loopback agent APIs | Fixed local ports, wildcard CORS, missing Host/Origin checks, unauthenticated dashboard routes, memory-write APIs, plugin upload APIs, and restart endpoints | Disposable browser profile plus inert memory/plugin markers; never live shell payloads |
| Serverless trigger rendering | Cron trigger headers, bodies, environment fields, or labels concatenated into `/bin/sh -c`, `curl`, or generated Kubernetes specs | Lab namespace and marker-only command arguments captured from generated manifests |
| CMS/repository file boundaries | Template paths, ORE/LDN resource URIs, curation output paths, local storage roots, or package entry-point names escaping intended directories | Synthetic templates, marker files, and disposable package wheels/sdists |
| Archive parser differentials | PAX, GNU longname/longlink, symlink, or extension headers parsed differently by scanners and extraction libraries | Offline tar fixtures and extraction into temp directories only |
| Cross-origin server actions | `text/plain` or `multipart/form-data` POSTs reaching state-changing server actions without `Origin` / `Sec-Fetch-Site` checks | Harmless server-action marker and owned attacker page in a lab app |
| Redirect helpers | User-controlled return/callback/next values reflected into `Location` headers without path-only enforcement | Owned redirector domain and a same-site benign path control |
| OPA body gates | Proxy authorization policy reads `input.parsed_body`, but chunked HTTP/1.1 or HTTP/2 requests reach upstream with a body the policy did not parse | Lab Skipper route, mock upstream, and a harmless denied-field canary |
| Namespaced sanitizer attributes | Sanitizer URL rewriting only visits ordinary `href` / `src` attributes while SVG `xlink:href` or other namespaced URL attributes survive | Offline render fixture with a non-executing marker URL and DOM diff |
| Portal/API object IDs | Task IDs, document IDs, decision IDs, entity IDs, or quick-create command IDs accepted without per-user or per-entity authorization | Two disposable users and synthetic records with unique canary fields |

## Validation patterns

### Weblate and URL guard canonicalization

1. Confirm the target actually enables a private-network restriction such as Weblate `VCS_RESTRICT_PRIVATE`.
2. Build a decision table for representative forms: regular public hostname, loopback, RFC1918, link-local, IPv4-mapped IPv6, transitional IPv6, multicast, and decimal/octal/hex IPv4 aliases.
3. Point only to owned callback infrastructure unless the program explicitly provides an internal canary endpoint.
4. Evidence should show the submitted URL form, the server-side canonical form if visible, and whether the callback fired.

Do not probe arbitrary internal addresses. The finding is strongest when you show one normalization form that bypasses a policy which blocks its equivalent canonical address.

### oasdiff git-revision `$ref` path

The advisory is specifically about the `rev:path` input form, not every oasdiff load path.

1. Create a disposable repository with an OpenAPI document containing one external `$ref` to an owned callback, for example `https://canary.example.test/schema.json`.
2. Run the same policy through the file path and git-revision path:

```bash
oasdiff diff ./openapi.yaml ./openapi.yaml --allow-external-refs=false
oasdiff diff main:openapi.yaml HEAD:openapi.yaml --allow-external-refs=false
```

3. Capture whether the file path blocks the external reference while the git-revision path resolves it.
4. For local-file tests, use only a temp marker file created for the assessment.

### KEDA PostgreSQL scaler parameter injection

Focus on string-to-wire behavior, not credential theft.

1. Stand up a disposable PostgreSQL-compatible listener you control.
2. Submit a `ScaledObject` or `TriggerAuthentication` in a lab namespace where tenant metadata is allowed.
3. Place non-space whitespace such as a tab between injected libpq parameters in a tenant-controlled field, for example a fake `dbName` or `host` value that appends `host=<owned-listener>`.
4. Evidence should be limited to the listener receiving a connection attempt with fake credentials or to KEDA logs showing the parsed target.

Never redirect production KEDA credentials or downgrade live database TLS as a proof.

### Flask-Security-Too WebAuthn freshness

This is a cross-user credential-binding test.

1. Create two disposable accounts, each with its own WebAuthn credential.
2. Put user A's session into a state where a sensitive action requires fresh reauthentication.
3. Attempt to complete the WebAuthn reauthentication challenge using user B's credential.
4. A vulnerable app marks user A's session fresh even though the assertion proved user B's credential.

Report the precondition clearly: you still need a way to drive requests inside the victim session, such as an existing same-origin gadget, CSRF against cookie-authenticated endpoints, session fixation, or direct test control of the lab browser.

### Goploy namespace, file, and git-remote boundaries

Keep Goploy proofs marker-only.

1. Create two namespaces with separate projects and a low-privilege or manager-role user in only one namespace.
2. Enumerate whether body-supplied `projectId`, `projectFileId`, `id`, `serverId`, or namespace headers select objects outside the caller's namespace.
3. For file-read checks, create synthetic canary files on the Goploy host and on a disposable managed server; do not target `/etc/passwd`, SSH keys, deployment secrets, or application config.
4. For write/RCE-adjacent checks, use a fake git remote URL or wrapper repository that logs argv and creates an inert marker. Do not deploy or execute payloads on production servers.

Useful evidence is a before/after namespace matrix: caller namespace, requested object namespace, expected authorization result, actual result, and marker-only impact.

### ha-mcp add-on root route exposure

1. Identify whether the installation is the Home Assistant add-on mode with port `9583` published.
2. Compare route behavior under the secret path and at the bare root path.
3. Test only low-impact endpoints first, such as reading tool visibility or feature flags.
4. If policy routes are enabled, use an inert policy marker and show whether unauthenticated requests can read or modify it.

Do not invoke real high-risk tools, restore backups, delete backups, or restart shared add-ons unless the assessment scope explicitly permits that action.

### aiosmtplib SMTP command framing

1. Use a local fake SMTP server that records raw command lines.
2. Exercise the application's exact mail path: direct `SMTP.mail()`/`rcpt()`, `sendmail()`, or higher-level wrappers that pass envelope addresses through.
3. Submit sender or recipient canaries containing CRLF plus a harmless SMTP verb, such as a second `RCPT TO:<marker@example.test>`.
4. Evidence should be a raw transcript from the fake server proving the injected bytes became a separate command line.

Do not use third-party SMTP servers, real recipients, or authentication commands in proofs.

### Kite cluster selector RBAC

1. Configure or request a test deployment with at least two clusters and a user authorized for only one.
2. Send the overview request with `x-cluster-name` set to the unauthorized cluster.
3. Capture whether aggregate node, pod, namespace, service, CPU, or memory data is returned instead of `403`.
4. Keep evidence aggregate-only; do not request pod names, secret data, kubeconfigs, or bearer tokens.

### phpseclib X.509 AIA certificate-validation SSRF

This is a certificate-content-to-outbound-fetch boundary. The interesting target is not a generic URL input; it is a server path that accepts a certificate and then calls phpseclib `X509::validateSignature()` or equivalent chain validation on that untrusted certificate.

1. Identify certificate ingestion points: SAML metadata/cert upload, mTLS client-certificate enrollment, webhook signing keys, PDF/document-signature validation, package-signing portals, or admin import workflows.
2. In a lab, generate a disposable certificate whose Authority Information Access `caIssuers` URI points at an owned callback host.
3. Submit the certificate through the same application path that performs server-side validation.
4. Capture only callback metadata proving the validator fetched the AIA URI: timestamp, method, path, source network, and a unique assessment token.
5. If the program explicitly provides an internal canary service, repeat with that canary to show policy bypass. Do not target cloud metadata IPs, loopback admin panels, or arbitrary private addresses.

Useful negative controls: a certificate with no AIA URI, a certificate where the issuer is already trusted locally, and a blocked ordinary URL-fetch feature in the same app. The report should make clear that the outbound request was triggered by certificate validation, not by a user-visible URL field.

### LangChain filesystem-search and loader containment

Treat LangChain file tools as agent sandbox boundaries: prompts, repository files, or retrieved content can influence path selection even when the application intended to expose only one workspace root.

1. Build a disposable workspace with:
   - `workspace/allowed.txt` as the expected readable file;
   - `workspace-link -> ../outside-marker.txt` as a symlink canary, when the platform permits symlinks;
   - `workspace-sibling/outside-marker.txt` to catch string-prefix checks such as `/tmp/work` allowing `/tmp/work-sibling`.
2. Exercise each exposed path separately: file-search middleware start directory, search pattern/glob, prompt loader path fields, chain/agent configuration loader paths, and any path-prefix authorization helper.
3. Submit canary patterns that should remain in-root, then patterns or config values that try to resolve through `..`, symlinks, absolute paths, or prefix-sibling names.
4. Evidence should be a table of requested value, resolved path if observable, expected allow/deny, actual result, and whether only the synthetic marker was returned.

Do not aim the proof at `/etc/passwd`, cloud credentials, notebooks, model weights, SSH keys, or customer files. The strongest bug-bounty report shows one positive in-root read, one blocked control, and one bypass that returns a disposable marker outside the intended root.

### Apache Airflow KubernetesExecutor and logout token boundaries

These advisories are useful when a target treats Airflow as an internal workflow control plane but also grants users read-only Kubernetes visibility or long-lived browser/API sessions. The bug-hunting question is whether a token minted for one Airflow trust context remains usable from another context.

#### KubernetesExecutor worker pod command-line leakage

1. Confirm the deployment uses Apache Airflow with `KubernetesExecutor` and that the test account has authorized `pods/get` or equivalent read-only access in the Airflow namespace.
2. Trigger or wait for a disposable DAG task that creates a worker pod. Use a DAG, Variable, Connection, and XCom set created only for the assessment.
3. Inspect the worker pod spec or `kubectl describe pod` output for an Execution API JWT passed as a command-line argument.
4. If the program permits active validation, replay only against harmless Execution API operations tied to the disposable DAG, such as reading a synthetic Variable or attempting a marker-only state transition.
5. Evidence should redact the token to a short prefix/suffix and show the authority boundary: Kubernetes read permission -> token visibility -> Airflow API action.

Do not harvest production task tokens, Connections, Variables, XComs, or DAG outputs. A strong report does not need secret disclosure; it needs a minimal proof that pod-spec read access becomes Airflow API authority.

#### FAB / Keycloak logout residual API token validity

1. Confirm the Airflow auth manager is `FabAuthManager` or `KeycloakAuthManager`; SimpleAuthManager is not the reported affected path.
2. In a lab or disposable user session, capture a short-lived API JWT through the normal authenticated UI/API flow.
3. Click logout in the UI and then retry one low-impact authenticated API request with the same JWT before natural expiry.
4. Compare expected behavior (`401` or revoked token) with actual behavior (token still accepted until expiry).

Frame this as session-boundary drift, not as a request for longer token lifetimes. Keep proof requests read-only or marker-only and avoid clearing real DAG runs or touching production workflow state.

### Apache Fesod spreadsheet image URL SSRF

This is a document-content-to-outbound-fetch boundary. The interesting path is not a generic URL field; it is a spreadsheet, report, or import workflow where a user-controlled cell/template/API value is passed to Apache Fesod `UrlImageConverter` or a similar converter that resolves remote image URLs server-side.

1. Identify whether the application uses Apache Fesod `fesod-sheet` before `2.0.2-incubating`, or another server-side converter that embeds remote images into generated sheets or reports.
2. Build a disposable sheet/report input with one normal HTTPS image URL and one unique owned callback URL that serves a tiny benign image.
3. Submit through the same import/export path the application exposes to tenants or low-privilege users.
4. Capture callback metadata proving the converter fetched the URL: timestamp, method, path, source network, and a unique assessment token.
5. If the program explicitly provides an internal canary endpoint, repeat with that canary to show the private-resource boundary. Do not point at cloud metadata services, loopback admin panels, databases, or arbitrary private hosts.

Useful evidence is a comparison table: direct URL-fetch feature blocked or filtered, spreadsheet/report image field accepted, callback fired, and patched version rejected or proxied safely. Keep images synthetic and never embed production secrets in generated documents.

### Serena and Joro browser-to-loopback control planes

Treat loopback agent and developer dashboards as browser-reachable attack surfaces. The reusable bug-hunting pattern is a trusted local API exposed to any page the operator visits.

1. Fingerprint whether the tool starts a local dashboard automatically and whether the port is fixed or predictable. For Serena, the advisory identifies TCP `24282`; for Joro proxy mode, the advisory identifies `127.0.0.1:9090`.
2. From an owned test page in a disposable browser profile, attempt only low-impact probes first: route existence, `Host` handling, `Origin` handling, CORS policy, and whether safelisted content types avoid preflight.
3. For memory-write paths, use a harmless marker such as `SKILLZ_CANARY_DO_NOT_EXECUTE` and verify only that the marker appears in the intended lab memory store.
4. For plugin upload or restart paths, stop at route reachability and request acceptance unless the lab explicitly permits inert plugin loading. If a plugin proof is necessary, use a plugin that writes a temp marker file and performs no network or shell action.

Evidence should show: local service version/mode, browser origin, request content type, CORS/Host/Origin decision, accepted route, and marker-only effect. Do not run shell commands through the agent, modify real project memories, upload production plugins, or rely on secret exfiltration as proof.

#### October 8 follow-up: DeepSeek Harness, Host header as the loopback credential ([GHSA-8m2g-8cgm-3vcp / CVE-2026-82533](https://github.com/advisories/GHSA-8m2g-8cgm-3vcp), critical, `< 0.1.2-alpha.1`)

DeepSeek Harness's local HTTP control-plane API gated access by validating the **client-supplied `Host` header** value rather than the actual TCP connection origin. Any client that sets `Host: localhost` (or the expected name) passes the check with no credential or API key and gains full agent control: invoke privileged `commands/execute` with `danger-full-access` permissions, escalate session approval policies to unconfined execution, and retrieve all stored conversations.

This is the header-spoof branch of the browser-to-loopback family above, and it changes the threat model: browser-origin assumptions (same-origin, CORS, DNS rebinding) no longer bound the attack. Anything that can deliver an HTTP request with an attacker-chosen `Host` value reaches the control plane, an SSRF chain on the same host, a shared-hosting front proxy, a co-tenant with local network access, or a plain `curl` if the socket is bound beyond loopback.

Operator rules:

1. **`Host` is data, not identity.** When probing any local agent/developer control plane, run a `Host` decision table before anything else: expected loopback value, public hostname, empty, absent, numeric `127.0.0.1:PORT`, arbitrary token. A control plane that changes its auth decision on `Host` alone is unauthenticated for anyone who knows the expected string.
2. **Fingerprint the guard implementation, not the docs.** "Localhost-only" claims need a check against socket peer (`getsockname`/peer IP) or an OS-verified transport (UDS peer credentials). Grep the served binary/source for `Host` reads in auth code paths; header-read + string-compare = the DeepSeek shape.
3. **Scope the blast radius by capability names.** Grep API surfaces for `danger`, `full-access`, `unconfined`, `approval` policy fields, a control plane that can *widen its own execution policy* turns an auth-gate miss into host execution without any second bug.
4. Harness: run the lab instance, probe from your own host with the `Host` matrix above, record only route-acceptance and auth decisions against inert canary conversations. Prove policy-escalation acceptance with a synthetic session on a disposable profile; never invoke real shell commands or read another user's stored conversations.

Same-product watch: the pre-1.0 alpha version line means every fix window is a rebuild of the control plane, re-run the `Host` matrix after each release.

#### October 19 follow-up: LoopX `serve-status`, wildcard-CORS branch of the loopback family, read routes exfiltrate operator notes ([GHSA-vx2m-gpq4-8j5q / CVE-2026-108372](https://github.com/advisories/GHSA-vx2m-gpq4-8j5q), high, fixed 0.4.5)

LoopX's local status server sends `Access-Control-Allow-Origin: *` on **every** response, including its unauthenticated `GET` routes, on hardcoded well-known loopback ports `8765` (project) and `8766` (global). Any website the operator visits reads, with a plain `fetch()` and zero interaction: `/status.json` (full control-plane projection, goal ids, run history, local absolute paths, and with `--global-registry` every project registered on the machine), `/review-material?goal_id=…&path=…` (content of **any** `.md`/`.markdown` file under a goal's repo/state/runtime dirs, private design notes, handoff docs, evidence write-ups), `/` (endpoint discovery including which write APIs are enabled), and `POST /control-plane/configure-goal/dry-run` which has **no Origin check at all** and preflight-permissive `Access-Control-Allow-Headers: Content-Type`, leaking the before/after control-plane config for a goal. The write endpoints were correctly Origin-checked, the leak is strictly the read paths, and the project's own `public-private-boundary.md` classifies all of it as must-stay-private.

Operator rules, this is the **permissive-CORS branch** of the family (DeepSeek above was the `Host`-spoof branch, Serena/Joro the plain-trusted-API branch), so the loopback probe matrix must cover all three gates independently:

1. **Read and write routes get separate CORS/Origin audits.** Partial hardening (Origin checks on writes, `*` on reads) is the shape here, a fix-diff or "it blocks my POST" test proves nothing about the GET surface. On any loopback control plane: enumerate every route, then run cross-origin `fetch()` for each verb from an owned page; record a per-route CORS/Origin decision table.
2. **Fixed well-known ports kill the discovery step.** Attack pages iterate `127.0.0.1:8765/8766` blind. Standing fingerprint for agent-harness tools: grep source for default port constants + `ACAO`/`Access-Control` middleware wiring; wildcard + unauthenticated read + fixed port = browser pivot with no user interaction.
3. **File-serving query params on a local status UI inherit the repo's private namespace.** A `path=` param scoped to "goal repos" reads whatever the operator keeps there; on authorized engagements test whether notes/docs/evidence files render through the same route class as status JSON, and whether a `dry-run`/preview verb skips the Origin gate that its committed sibling enforces (dry-run-vs-commit parity is a new gate axis, dry-run handlers frequently get looser guards than the mutating endpoint they mirror).

Proof discipline: own the browser page, own the repo contents (synthetic markdown markers), lab instance on a disposable profile; never read real operator notes or exercise write routes.

#### October 21 follow-up: Storybook dev server, the postMessage/iframe-embedding branch of the loopback family ([GHSA-f2ph-cmg5-wxc8 / CVE-2026-114125](https://github.com/advisories/GHSA-f2ph-cmg5-wxc8), critical, 8.x < 8.6.19, 9.x < 9.1.21, 10.x < 10.6.2, 11 alpha < 11.0.0-alpha.6)

Storybook's dev-mode manager/preview iframes accepted `postMessage` from **any origin**, and the `highlight` event API (used by the a11y addon to inject clickable highlights) was permissive enough to **trigger arbitrary events, including events processed by the developer's dev server**. A malicious website that embeds a running dev-server preview iframe can therefore drive the dev server into unauthorized **writes to the developer's own story/source files**; combined with any local runtime that executes those files (HMR, test runner, story auto-eval), that is code execution with the developer's privileges. Vendor's own framing: worst-case chain assembled from a responsible disclosure plus an ongoing audit, several layers, no observed exploitation, but the fix set is a confession of the whole surface: cross-host **iframe embedding of dev servers is now rejected by default**, preview/manager only send/receive `postMessage` to their own origin plus other `localhost` services, and the `highlight` event signature was reworked (built Storybooks intentionally keep the loose behavior).

Operator rules, this is the **message-channel branch**, a fourth gate family next to Host-spoof (DeepSeek), wildcard-CORS (LoopX), and plain-trusted-API (Serena/Joro):

1. **The loopback probe matrix must include the iframe/postMessage gate, not just HTTP gates.** A local dev tool that correctly refuses cross-origin `fetch()` can still accept cross-origin `postMessage` from an embedded iframe it loaded, CORS governs reads, message channels govern *writes and control*. On any lab dev-server on the developer's own machine: check whether the page can be framed cross-host (`X-Frame-Options`/`frame-ancestors` absent = embeddable), then enumerate `window.addEventListener('message')` handlers reachable via `contentWindow.postMessage` with no origin field binding.
2. **Dev-server file-write routes are the payload leg, hunt the write channel, then name the executor.** The Storybook shape is "event API → dev server writes project file → local runtime executes it." On any dev tool with a browser-reachable channel (HMR websocket, storybook/vite/webpack-dev-server panels, MCP addon, note `@storybook/addon-mcp` is in the same advisory's package list), prove with a marker written to a scratch story file in a disposable repo, and separately identify which watched processes would execute that file. Do not prove RCE on a machine whose repo you do not own.
3. **Chrome/Firefox local-network access prompts are friction, not a gate.** The vendor explicitly notes the permission prompt "reduces the risk, but does not remove it." Treat browser local-network permission as a user-interaction prerequisite to record in scope notes, never as a mitigating factor that closes a finding.
4. **Version-band tell for recon:** dev-server tools that shipped feature flags to *re-disable* the new origin restrictions (`security.insecureRemoteIframeEmbed`, `security.insecureIframeMessaging`) mean real-world fleets will persistently re-expose this surface, fingerprint targets by banner/changelog, not only version string, since teams on patched versions may re-open the gate.

Proof discipline: disposable repo + lab dev server on your own machine, synthetic marker story files only; never drive this against a teammate's or a client's workstation.

#### October 23 follow-up: Google ADK for Java web server, wildcard-CORS REST *and* wildcard-WebSocket on the same unauthenticated agent control plane ([GHSA-2pr8-78jh-mm95 / CVE-2026-107858](https://github.com/advisories/GHSA-2pr8-78jh-mm95), high, `google-adk-dev` 0.1.0-<1.13.0, `google-adk-maven-plugin` 0.3.0-<1.13.0)

The Agent Development Kit's dev web server (`adk web`) shipped **no authentication at all**, plus two simultaneously permissive gates: the `/run_live` WebSocket endpoint accepted **any origin** (hardcoded `setAllowedOrigins("*")` in 0.1.0-1.5.0, then defaulting to `*` via `adk.web.cors.origins` in 1.6.0-1.12.0), and since 0.4.0 the REST API returns `Access-Control-Allow-Origin: *` by default. A malicious web page a developer visits can therefore **send messages to the running agent (triggering registered tools), stream agent responses, and list/read/create/delete sessions and artifacts**, using the developer's own browser as the relay, so loopback binding prevents nothing. Fixed in 1.13.0 with same-origin defaults for both REST and WS plus DNS-rebinding rejection over loopback.

Operator rules:

1. **This is the rare shape where both branches of the family are open at once**: wildcard-CORS reads (LoopX branch) *and* cross-origin WebSocket message-channel writes (Storybook branch) on one control plane. When probing any agent dev server, test the REST ACA surface and the WS `Origin` handshake **independently**, one being locked down (the 1.6.0+ property exists for CORS but WS stayed `*`-defaulted through 1.12.0) says nothing about the other. Record a per-channel gate table: REST-GET / REST-POST / WS-handshake, each tested cross-origin from an owned page.
2. **Tool-triggering is the payload leg without any second bug.** Unlike file-write→executor chains, a WS message that makes the agent invoke its registered tools is already capability abuse: the developer's configured toolset (shell, HTTP, code exec, whatever the agent registers) runs server-side with the developer's privileges. In a lab ADK agent, prove with an inert registered echo tool invoked from a cross-origin test page; never drive a real teammate's agent.
3. **Vendor-shipped mitigation properties are fingerprint material.** `adk.web.cors.origins` was the documented knob 1.6.0-1.12.0, fleets that never set it are unauthenticated-by-default even on "patched for other CVEs" versions; recon check for the ADK dev banner/port and treat 1.6.0-1.12.0 as exposed unless config review proves an allowlist was set. Same rule generalizes: a security property that defaults permissive is exposure, not mitigation.

### Nuclio cron trigger command construction

This is a controller-to-Kubernetes command-boundary check. The advisory describes tenant-controlled cron trigger `event.headers` keys and `event.body` values entering a generated `/bin/sh -c` `curl` command.

1. Work in a disposable Nuclio namespace with a canary function and no production credentials.
2. Submit two cron-trigger variants:
   - a safe control with ordinary headers/body;
   - a marker variant containing shell metacharacters in a header key or command-substitution-looking text in the body.
3. Inspect the generated CronJob manifest or controller-rendered args before execution when possible.
4. If execution is authorized in a lab, make the marker write only to a disposable temp path inside the test container or send only to an owned callback.

Do not publish working destructive command payloads. The useful operator evidence is the string-to-manifest diff showing that untrusted trigger metadata crossed into shell syntax.

### DSpace LDN, ORE, and curation file/template chains

The DSpace advisories are admin- or collection-admin-reachable boundaries, not unauthenticated bugs. They are still useful in assessments where delegated repository administrators can configure harvesting, LDN, or curation features.

1. Create a lab DSpace collection with a disposable Collection/Community/Site Administrator.
2. For ORE URI scheme checks, configure only a controlled OAI/ORE source that references a synthetic local marker or owned web resource. Do not use `/etc/passwd` or application config.
3. For LDN template path traversal, use a synthetic template outside the intended `$dspace.dir/config/ldn` directory whose content is a fixed harmless Velocity marker.
4. For Velocity execution checks, stop at proving that an unintended template is parsed and evaluated with a benign marker expression. Do not run Java reflection payloads in shared systems.
5. For curation reporter paths, write only to a lab temp directory or static marker path expressly created for the test.

Report the minimum delegated role required, the configured feature path, the intended base directory or URI scheme policy, and the marker-only read/write/render result.

### async-tar parser differential fixtures

Use this when an ingestion pipeline scans tar files with one parser but extracts with Rust `async-tar` or a service built on it.

1. Build an offline fixture corpus with simple tar entries, PAX `x` headers, GNU longname `L` headers, and the reported `x -> L -> file` ordering.
2. Compare file listings and extracted hashes between the production-equivalent extractor and a reference parser such as GNU tar in isolated temp directories.
3. Keep payloads inert: text files with unique marker bytes, not scripts, symlinks to real paths, or executables.
4. Evidence should be a table of parser, visible entry list, extracted path, extracted hash, and whether the validator and extractor disagree.

The finding is strongest when a scanner says one harmless file exists but the actual extractor writes a different marker file or content blob.

### pip and Casdoor filesystem write boundaries

These are path-to-write checks. For pip, the path comes from `console_scripts` / `gui_scripts` entry-point names. For Casdoor, it comes from Local File System storage provider paths available to an authenticated administrator.

1. Use disposable sandboxes only: an isolated virtualenv for pip and a throwaway Casdoor instance with a fake storage provider.
2. For pip, create a synthetic package whose entry-point name attempts to escape the target script directory and write a marker script path under a temp parent directory.
3. Install with explicit target/prefix options inside the sandbox and capture the resolved script path. Do not target shell startup files, real PATH directories, or user dotfiles.
4. For Casdoor, configure a lab local-storage provider and attempt to write only `casdoor-canary.txt` under an approved temp directory outside the nominal storage root.
5. Record expected root, submitted path, canonical resolved path, and marker presence.

### Waku server-action CSRF and redirect helpers

For React Server Components and server-action frameworks, test whether browser-safelisted cross-origin requests can invoke state changes with victim cookies. Also check whether redirect helpers enforce the documented path-only contract before writing the `Location` header.

1. Build or request a lab route with a harmless `'use server'` action that increments a canary counter or stores a marker string.
2. From an owned cross-origin page, send `POST` requests with `Content-Type: text/plain` and a plain HTML form using `multipart/form-data`.
3. Include controls with absent, foreign, and `Origin: null` contexts such as sandboxed iframes when scope permits.
4. For redirect paths, identify callback-style parameters passed to `unstable_redirect()`, then compare a same-site path such as `/account/canary`, an absolute external URL, and a scheme-relative URL such as `//owned.example.test/canary`.
5. Capture response status, whether the canary action executed, and the exact `Location` header for redirect cases.

Do not test against account, payment, admin, or content-destruction server actions in production. For redirects, use only owned domains and do not collect real OAuth codes, session tokens, or credentials. The report should tie the impact to whatever action or redirect flow the target app exposes, not to Waku generically.

### Skipper OPA request-body authorization bypass

This is a proxy/parser differential: the policy engine may evaluate an empty body while the upstream receives the full chunked or HTTP/2 payload.

1. Confirm the route uses Skipper with `opaAuthorizeRequestWithBody` and a Rego rule that reads `input.parsed_body` or body-derived fields.
2. Build a mock upstream or lab route that records only synthetic marker fields.
3. Send three controls: fixed `Content-Length` JSON with an allowed marker, fixed `Content-Length` JSON with a denied marker, and the same denied marker over HTTP/1.1 `Transfer-Encoding: chunked` or HTTP/2 without an explicit content length.
4. Evidence should show the OPA decision, response status, upstream receipt, protocol/framing variant, and the marker field value.

Keep proofs to lab routes or explicit customer-approved canaries. Do not use this to bypass production business controls, submit real forbidden content, or reach private upstream actions outside the assessment scope.

**Third variant (Sept 22 fold, [GHSA-5gpm-rgj3-9q76](https://github.com/advisories/GHSA-5gpm-rgj3-9q76) / [CVE-2026-86043](https://nvd.nist.gov/vuln/detail/CVE-2026-86043), Skipper ≤0.27.33, current HEAD):** the published *mitigation* for the second variant is itself bypassable. Advisory GHSA-8qqm-fp2q-v734 told policy authors to guard on `input.truncated_body`, but the `truncated_body` flag is computed by the OPA envoy plugin **only when a `content-length` header is present**. `Transfer-Encoding: chunked` (HTTP/1.1) and HTTP/2 requests carry no content-length, so oversized bodies arrive at the policy with `truncated_body` **absent** (≠ `false`), and the recommended `input.truncated_body == false` guard fails open exactly on the transports the original bypass used. Operator lesson for every "guard on flag X" remediation: test the guard's behavior when the flag is **absent vs false vs true**, a deny-on-`false` policy treats an uncomputed flag as not-false, and mitigation guidance is an attack map once you know which field it asks you to trust. Sweep the whole fix chain (GHSA-659f-rgp5-w4wf → GHSA-8qqm-fp2q-v734 → this) as three attempts to close one policy/parser gap; the framing dimension (fixed-length vs chunked vs H2) is the branch that keeps getting missed. Validation stays per the three-control protocol above; add the fourth control: oversized chunked body **with** the vendor-recommended Rego guard in place, that is the fail-open proof.

### `lxml_html_clean` namespaced URL-attribute sanitizer bypass

Use this when a target sanitizes user-controlled rich HTML/SVG and then renders it back as trusted content.

1. Confirm the sanitizer stack: `lxml_html_clean.Cleaner` or legacy `lxml.html.clean`, whether `safe_attrs_only=False` is enabled, and whether SVG or namespaced attributes are preserved.
2. Build an offline fixture containing a harmless ordinary `href` control and a namespaced URL attribute such as SVG `xlink:href` with a clearly marked non-production URL.
3. Compare sanitizer output: ordinary JavaScript-style URLs should be stripped or rewritten; the bug is that namespaced URL attributes can survive the same URL-scheme check.
4. If browser validation is in scope, use a local static page and a non-credentialed disposable browser profile. Stop at DOM/output evidence or a click on an owned marker URL; do not attempt credential theft or persistent payloads.

Report the sanitizer configuration, raw input, sanitized output, and rendering context. This is strongest when the application explicitly promised URL-scheme sanitization while allowing rich SVG or lenient attributes.

### NL Portal and Sharp authorization drift

These are object-ownership and entity-permission checks for authenticated low-privilege users.

1. Create two disposable portal users with separate tasks, documents, decisions, or Sharp entity permissions.
2. Capture each user's authorized object IDs from normal UI/API flows.
3. Replay only marker updates or read requests by substituting user B's object ID into user A's task, document, decision, or Quick Creation Command request.
4. Evidence should show expected `403`/empty result versus actual read, form submission, record creation, or returned object fields.

Never use real citizen, customer, or production form data as proof. Seed synthetic records with clear canary values and redact tokens/cookies from screenshots.

## Reporting notes

A strong report for this wave should include:

- the exact input path that bypassed the expected guard, such as git-revision loading versus file loading;
- a normalization table for URL, host, cluster, namespace, or connection-string parsing;
- the minimum role or tenant permission required;
- marker-only evidence from owned callbacks, fake listeners, temp files, disposable namespaces, mocked clusters, certificate AIA callbacks, or agent-workspace canaries;
- for Airflow, a role matrix showing Kubernetes namespace read permissions, Airflow role, auth manager/executor mode, redacted token exposure or residual validity, and marker-only API impact;
- for browser-to-loopback bugs, the exact browser origin, local port, route, content type, CORS/Host/Origin behavior, and inert marker effect;
- for redirect, proxy-body, and sanitizer bypasses, a control-vs-bypass table showing same-site path versus external `Location`, fixed-length versus chunked/HTTP2 body parsing, or ordinary versus namespaced URL attributes;
- for package/archive/filesystem bugs, a canonical path or parser-differential table rather than a sensitive file read;
- for IDOR and authorization drift, a two-user object matrix with synthetic canaries only;
- clear negative controls showing the intended blocked path still blocks when the parser variant is not used.

#### October 22 follow-up: Storybook dev server, second wave, LAN token theft over plain page load plus the validated write-event chain ([GHSA-px85-f4q5-jh77](https://github.com/advisories/GHSA-px85-f4q5-jh77) / CVE-2026-114126, high, 8.x <8.6.19, 9.x <9.1.21, 10.x <10.6.2, 11-alpha <11.0.0-alpha.6)

Same version bands as the October 21 postMessage leg on this page, a second, complementary wave: the WebSocket auth token is served **to any client that can load the dev server's HTML pages**, and pre-fix the server bound to all interfaces, so *any host on the LAN (or an evil-twin WiFi network) can open the app by IP and steal the token*, no browser-driving of the victim, no postMessage gate needed. With the token, the WS allows code injection into story files / new file creation, and with the Vitest addon installed (especially old Vitest) a triggered test run escalates to arbitrary filesystem writes and execution.

Fix-set is the confession, and it doubles as a fingerprint for vulnerable fleets: dev server now binds `127.0.0.1` by default (`--host` opt-out with host/origin validation), Vitest Browser mode now **disables `browser.api.allowWrite`/`allowExec` by default**, and `saveStoryRequest` input validation was narrowed to serialized args/titles only (the pre-fix over-broad validation was the file-write leg).

Operator rules:

- **Token delivered by an unauthenticated page load is not a token.** Any dev/agent tool that boots an auth token into the HTML/JS it serves has zero network-ACL-based protection: enumerate open dev ports on LAN/evil-twin engagements like any service (`http://<ip>:6006`), load the page, and look for bootstrap tokens/config blobs in HTML before testing gates.
- **Write-event APIs are the payload leg; a test-runner addon is the executor.** The chain shape (WS write event → file written → test runner writes more → local runtime executes) matches this page's "hunt the write channel, then name the executor" rule from the f2ph leg; note the vendor had to *remove* `allowWrite`/`allowExec` Vitest browser APIs, feature-API capability names are recon greps for self-widening tools.
- **Precondition enumeration for recon:** dev server reachable + token in page + (Vitest addon in package list + old Vitest) = full-chain; without the addon the chain stops at story-file writes. Grep `package.json`/lockfile for `@storybook/addon-vitest`, `@storybook/experimental-addon-test`, and `@storybook/addon-mcp` when assessing a discovered dev server.
- Same-wave tracked: Black's bundled GitHub Action installs `tool.black.required-version` from a PR-edited `pyproject.toml` without validation ([GHSA-cg8m-r9f2-5wm2](https://github.com/advisories/GHSA-cg8m-r9f2-5wm2) / CVE-2026-114134, high, <26.10.1, explicit sibling of CVE-2026-31900), promoted on the June 12 build-context page as repo-controlled-install-source third generation.

#### November 16 follow-up: RStudio Server / Posit Workbench port-proxy, a documented obfuscation token mistaken for an authorization boundary ([GHSA-45mx-vf84-77ww / CVE-2026-121880](https://github.com/advisories/GHSA-45mx-vf84-77ww), medium, before 2026.08.0)

The multi-user app server's localhost port-proxy `/p/<token>/` let any remote authenticated user reach web apps bound to `127.0.0.1` **under a different user's session** by constructing a proxy URL from their own port token with an arbitrary port number: the token is a documented *obfuscation* measure, not an authz check, and the proxy never verified the requested port belongs to the requesting user's session. Vendor notes make the reach explicit: exploitation needs only an authenticated account on the same server plus a live localhost listener, `allow-shell=false` does not prevent it, and **no setting restricts the port-proxy without disabling all application proxying**.

Operator rules:

1. **"Obfuscation, not authorization" is vendor-confirmed when you read the fine print.** On any multi-user host with a service proxy (RStudio/Posit, JupyterHub-style service hubs, notebook gateways, CI artifact tunnels), enumerate the proxy URL grammar first, then run the cross-user port/ID battery: own-token + arbitrary-target-id. Per-tenant/per-session binding on the *destination*, not just the token, is the check to demand.
2. **Multi-user dev/analytics hosts are localhost-service aggregators.** Enumerate what each tenant runs on 127.0.0.1 (databases, model servers, dashboards, cloud-metadata sidecars) and treat the proxy as the pivot; on engagements, any authenticated low-tier account is a localhost-reach foothold once the proxy lacks ownership checks.
3. **No-toggle finding is a reportable hardening gap:** when the vendor states no configuration disables the unsafe behavior, include it; scope-creep findings (co-located privileged localhost services raise blast radius) strengthen severity narratives.

Lab proof shape: two disposable accounts on your own instance, service A binds a marker page to 127.0.0.1, account B fetches it through A's port with B's own token; read-only marker, never user data.

#### November 23 follow-up: Gradio history endpoints, the SSR proxy is a Host-header laundering channel for the operator's HF token ([GHSA-4cx6-qfwr-9vfq / CVE-2026-134825](https://github.com/advisories/GHSA-4cx6-qfwr-9vfq), high, 6.27.0 before 6.32.0)

Gradio 6.27.0-6.31.x gated the `gradio/history.py` run-history endpoints behind a **loopback check on the request's `Host` header**. With `ssr_mode` enabled (the default in many deployments), legitimate page renders are proxied through a **local Node SSR server**, so remote attackers simply route their request through that SSR channel (or set `Host: localhost` where the proxy forwards it) and the server-side fetch appears to originate from loopback. The history endpoints then operate with the **operator's locally saved Hugging Face token**: list buckets, read records and assets, and write buckets under the operator's account, unauthenticated.

Operator rules:

1. **Any documented local proxy hop in the request path is a Host-header laundering channel.** Before trusting a `Host`-based (or `X-Forwarded-For`-based) loopback check on a dev/AI tool control plane, enumerate internal proxies: SSR/Next-style render servers, sidecar APIs, WebSocket bridges, MCP transports. Send your request through each hop and watch whether the loopback verdict flips. This is the DeepSeek Harness `Host: localhost` leg from October 8 generalized: the guard trusts a header a *middlebox will set for you*.
2. **"Uses the operator's saved token" is the impact amplifier to name in reports.** The finding is not "history endpoints reachable"; it is full read/write of cloud buckets under a human's credential. When assessing local AI tooling (Gradio, JupyterLab-adjacent dashboards, model-UI servers), grep which server-side features carry ambient user tokens (HF, cloud, registry) and test those routes first through every loopback-laundering path you found.
3. **Fingerprint `ssr_mode` remotely where possible** (SSR asset URLs, hydration markup, `/static/` response shapes); the vulnerable posture is config-dependent, and stating the precondition you proved is what keeps the report accurate. Lab: your own Gradio app with a disposable HF account token and a scratch bucket.

#### December 3 follow-up: `lxml_html_clean` `safe_attrs_only=False` keeps `javascript:` in `srcdoc` and SVG animation values, and `comments=False` keeps a comment that closes `<noscript>` ([GHSA-5gvf-7wqf-r4cv](https://github.com/advisories/GHSA-5gvf-7wqf-r4cv) / CVE-2026-141556, medium, 0.4.6; [GHSA-vfhw-gfwp-vxfj](https://github.com/advisories/GHSA-vfhw-gfwp-vxfj) / CVE-2026-141555, medium, 0.4.6)

Two more `link_attrs`-style gaps in the same Cleaner, both in `safe_attrs_only=False` configurations (the default `Cleaner()` is unaffected because it removes all comments and strips `srcdoc`/`to`/`values`).

- **`srcdoc` on `<iframe>`** ([GHSA-5gvf-7wqf-r4cv](https://github.com/advisories/GHSA-5gvf-7wqf-r4cv)): `rewrite_links` only visits attributes in `lxml.html.defs.link_attrs`, which does not include `srcdoc`. With `host_whitelist` set, the `<iframe>` itself is kept, `srcdoc` takes priority over `src`, and the whitelisted `src` no longer matters. A `srcdoc` containing `<b>MARK</b>` renders in the frame; a `srcdoc` containing `javascript:`-bearing markup runs script on page load, no click. Same root cause as the `xlink:href` leg above: an attribute missing from `link_attrs` (CWE-184).
- **SVG `<set>`/`<animate>` `to`/`values`/`from`/`by`** ([GHSA-5gvf-7wqf-r4cv](https://github.com/advisories/GHSA-5gvf-7wqf-r4cv)): with `attributeName="href"`, these set the `href` of the enclosing SVG `<a>` at runtime, so `javascript:` ends up on the link even though the Cleaner removed it from `href` itself. Needs `remove_unknown_tags=False`, plus one click on the link.
- **`comments=False` keeps a comment that closes `<noscript>`** ([GHSA-vfhw-gfwp-vxfj](https://github.com/advisories/GHSA-vfhw-gfwp-vxfj)): `comments=False` removes only IE conditional comments and keeps every other comment. libxml2 parses `<noscript>` content as markup, so `<!--</noscript><img src=x onerror=...>-->` is a single comment node and is returned unchanged. A browser with scripting enabled treats `<noscript>` as raw text, closes it at the first `</noscript>`, and parses the rest as live markup. The `<img onerror>` handler runs on page load, no click. The `</noscript` check added for the earlier parser-difference leg (GHSA-5jfw-gq64-q45f) is applied to `<style>` text only, not to `<noscript>`.

Operator rules:

1. **The `link_attrs` allowlist is the attack surface.** Any `safe_attrs_only=False` sanitizer that relies on `rewrite_links` for scheme stripping is missing every attribute not in `lxml.html.defs.link_attrs`: `srcdoc`, SVG animation `to`/`values`/`from`/`by`, and any future attribute. Enumerate the attribute set the target's sanitizer keeps, then check each against the browser's script-bearing attribute list, not against `link_attrs`.
2. **`host_whitelist` + `srcdoc` is the dangerous combination.** The whitelist keeps the `<iframe>`; `srcdoc` overrides `src`; the whitelisted `src` is irrelevant. Test with a whitelisted `src` and a `srcdoc` that carries the payload.
3. **`comments=False` is a no-op on `<noscript>`.** The default `Cleaner()` removes all comments; `comments=False` keeps them, and a comment containing `</noscript>` closes the raw-text element in the browser. Test with a `<noscript>` wrapper around a comment containing `</noscript>` and a live `<img onerror>`.
4. **Default-config controls.** The default `Cleaner()` is not affected by any of these; the findings require `safe_attrs_only=False` (and `comments=False` for the noscript leg). State the configuration in the report.

Sibling genealogy: this page's `xlink:href` leg (GHSA-4jhm-jv67-739f), the earlier `</noscript` parser-difference leg (GHSA-5jfw-gq64-q45f), and the December 2 HyperText Mischief methodology page. The sentence stays: a sanitizer that strips `javascript:` from a known attribute list is only as safe as the attribute list is complete.

#### December 3 follow-up: KiCad MCP Pro variant export tools write outside `KICAD_MCP_WORKSPACE_ROOT` ([GHSA-wfmg-598x-58c5](https://github.com/advisories/GHSA-wfmg-598x-58c5) / CVE-2026-141546, high, kicad-mcp-pro 4.20.0)

The three variant export tools (`variant_export_bom`, `variant_export_schematic`, `variant_export_manufacturing_package`) build their output path by joining an unvalidated tool argument onto the output directory, so the write lands wherever that argument points. `KICAD_MCP_WORKSPACE_ROOT` does not contain it. Both `variant` and `output_name` work: `variant` has a suffix appended (`_bom.csv`, `_gerber`), while `output_name` has none, so with `output_name` the caller controls the entire final path component. The same class as GHSA-h93v-ccrj-58fw (fixed in 4.15.1) in a module that fix did not touch.

Operator rules:

1. **The workspace-root guard is per-module, not global.** The fix for GHSA-h93v-ccrj-58fw changed only `src/kicad_mcp/project/creation.py` and two test files, adding no shared guard, so the pattern survives in 4.20.0. Grep fingerprint: `resolve_within_project` or equivalent called in one module but not in sibling modules.
2. **`output_name` is the full-path-control leg.** With `output_name`, the caller controls the entire final path component (no suffix appended). Battery: (1) `output_name='../../../../outside/pwned.pdf'`; (2) `output_name='/absolute/path/outside.pdf'`; (3) `variant='../../../../outside/victim'` (suffix appended, still escapes). The positive is a file written outside the workspace root.
3. **Directory creation outside the root with no KiCad installed.** `variant_export_manufacturing_package` creates the output directory before the kicad-cli check, so a missing CLI does not prevent the write. Battery: (1) call the tool with a `variant` that escapes the root; (2) confirm the directory exists outside the root even when the tool raises `FileNotFoundError`.
4. **The documented resolver and the tool's own `pcb_export_stats` both refuse the same strings.** The control is the documented resolver (`resolve_within_project`) and the tool's own `pcb_export_stats`, both of which refuse `../../../outside/control.csv` and `/work/outside/control.csv`. The export tools do not call either.

Validation boundary: disposable MCP instance with a synthetic workspace root, marker files in scratch dirs, no real KiCad projects; never read host files or execute kicad-cli.

## zeep WS-Security signature verification XSW (GHSA-26xg-pprf-xrpv)

zeep's WS-Security signature verification (`zeep.wsse.signature.Signature`, `MemorySignature`, `BinarySignature`, `verify_envelope()`) is vulnerable to XML Signature Wrapping. Verification confirmed the signature was cryptographically valid for the elements it referenced, but never checked that the SOAP Body (the direct child of the Envelope) was among the signed elements, nor that the referenced `wsu:Id` was unique. An attacker holding any message signed by the trusted party could make zeep accept a message with an arbitrary unsigned SOAP Body.

**Operator test:** against an authorized SOAP lab, move a legitimately signed Body into a nested element and insert a second unsigned Body under the Envelope, then confirm the server processes the unsigned body. Signature verification that does not bind the signed reference set to the element actually processed accepts wrapped messages.
