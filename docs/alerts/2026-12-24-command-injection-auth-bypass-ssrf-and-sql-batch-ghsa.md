# Command injection, auth bypass, SSRF, and SQLi batch (14 GHSAs): eval-sink and cache-poison bypasses

**Wave in one line:** A single advisory drop covers three reusable operator patterns: command substitution reaching an eval sink (Dagu, Movable Type), authentication state poisoned or skipped at the lookup layer (FileGator, facileManager, SonicJS), and SSRF with read-back through crawler and discovery endpoints (LibreCrawl, Reva), plus SQLi and path traversal with concrete sink detail.

## Dagu command substitution in eval sink

- **GHSA:** [GHSA-9929-28pf-76w3](https://github.com/advisories/GHSA-9929-28pf-76w3)
- **CVE:** CVE-2026-15562
- **Severity:** high
- **Affected:** Dagu before 2.29.0
- **Operator note:** `params[].eval` and `preconditions[].eval` expand DAG parameters and step outputs through `internal/cmn/value/pipeline.go`; backticks or `$(...)` in supplied values execute as the Dagu process. Test eval-capable workflow fields with inert command-substitution markers and confirm the process identity from the sink, not the role label.

## Movable Type mt-wizard.cgi command injection

- **GHSA:** [GHSA-6w78-4xv6-7ccm](https://github.com/advisories/GHSA-6w78-4xv6-7ccm)
- **CVE:** CVE-2026-12215
- **Severity:** critical
- **Affected:** Movable Type (version band per advisory)
- **Operator note:** A specially crafted request to `mt-wizard.cgi` executes arbitrary OS commands. On legacy CMS installs, enumerate wizard/setup CGI endpoints and test their request parameters for shell metacharacters before assuming the install is inert.

## FileGator cache-poison authentication bypass

- **GHSA:** [GHSA-8jv9-9h7m-j2rg](https://github.com/advisories/GHSA-8jv9-9h7m-j2rg)
- **CVE:** CVE-2026-15631
- **Severity:** high
- **Affected:** FileGator 8.0.0-rc1 before 8.1.3
- **Operator note:** `Provider.fetch()` caches SQL user lookups under lowercased usernames without verifying the requested name; on case-sensitive databases like PostgreSQL, case-variant usernames poison the cache to lock out accounts or hijack sessions through linked SSO sign-ins. This is a cache-key normalization differential: test login with case variants of a valid username and compare session outcomes.

## facileManager unauthenticated SSH key retrieval

- **GHSA:** [GHSA-m7cc-28m6-8hr2](https://github.com/advisories/GHSA-m7cc-28m6-8hr2)
- **CVE:** CVE-2026-15621
- **Severity:** critical
- **Affected:** facileManager before 6.0.11
- **Operator note:** The `client-installer` branch of `admin-servers.php` accepts `ssh=key_priv` with a fixed default account key and returns stored `ssh_*` options including the SSH private key, yielding root on managed servers as `fm_user`. On appliance admin panels, test installer/setup branches for credential-returning parameters.

## SonicJS password reset poisoning

- **GHSA:** [GHSA-gcfc-93vw-h7vj](https://github.com/advisories/GHSA-gcfc-93vw-h7vj)
- **CVE:** CVE-2026-15618
- **Severity:** high
- **Affected:** SonicJS through 3.0.1
- **Operator note:** `POST /auth/request-password-reset` builds reset links from the unvalidated `Origin` header; an attacker requests a reset for the victim's email with a malicious `Origin`, captures the emailed token, and completes takeover via `POST /auth/reset-password`. Test reset-link construction against `Origin`, `Referer`, and `Host` headers on any auth API.

## LibreCrawl unauthenticated SSRF with read-back

- **GHSA:** [GHSA-7xpm-pqq7-m3r5](https://github.com/advisories/GHSA-7xpm-pqq7-m3r5)
- **CVE:** CVE-2026-15640
- **Severity:** medium
- **Affected:** LibreCrawl through 2.72
- **Operator note:** `POST /api/start_crawl` fetches internal URLs without loopback or private-address filtering; a session from `/api/guest-login` plus a crawl of internal URLs returns page titles, body text, status codes, and sizes. Crawler products that read back fetched content are SSRF-with-oracle; verify the filter against the crawl sink, not the login check.

## Reva unauthenticated SSRF via discovery domain field

- **GHSA:** [GHSA-qpwp-83g8-4rfp](https://github.com/advisories/GHSA-qpwp-83g8-4rfp)
- **CVE:** CVE-2026-15647
- **Severity:** medium
- **Affected:** Reva 2.40.0 before 2.46.9 and 2.47.0 before 2.52.0
- **Operator note:** `wayfHandler.DiscoverProvider()` takes the `domain` field of `POST /sciencemesh/discover` and forces requests to loopback, private, or link-local addresses; differing errors map internal hosts and ports, and `inviteAcceptDialog` values are returned. Federated/discovery endpoints that resolve a caller-supplied domain server-side are a standing SSRF probe target.

## Chainlit SQL injection reading other users' history

- **GHSA:** [GHSA-7jh7-3x69-ffqp](https://github.com/advisories/GHSA-7jh7-3x69-ffqp)
- **CVE:** CVE-2026-15654
- **Severity:** unknown
- **Affected:** Chainlit through 2.12.0
- **Operator note:** `SQLAlchemyDataLayer.get_all_user_threads` allows any authenticated user to read other users' chat history through SQL injection. In AI-chat products, thread/history list endpoints are a common under-validated query sink; test them with a second account's object IDs.

## openDCIM SQL injection with stacked statements

- **GHSA:** [GHSA-h4wf-3gfj-96m7](https://github.com/advisories/GHSA-h4wf-3gfj-96m7)
- **CVE:** CVE-2026-15613
- **Severity:** high
- **Affected:** openDCIM 26.01 before 26.02
- **Operator note:** `PowerDistribution::UpdatePDU()` injects SQL through the unquoted `PanelPole2` property, editable via `devices.php`; stacked statements can read administrator API keys and grant site administrator rights. Unquoted property interpolation in object-update handlers is a reliable SQLi probe; confirm stacked-statement support before claiming escalation.

## Tanq16 local-content-share path traversal

- **GHSA:** [GHSA-q8wh-xwgm-7cp6](https://github.com/advisories/GHSA-q8wh-xwgm-7cp6)
- **CVE:** CVE-2026-15626
- **Severity:** critical
- **Affected:** Tanq16 local-content-share through 37
- **Operator note:** The `/raw/`, `/download/`, `/delete/`, `/edit/`, and `/rename/` handlers in `main.go` accept encoded `../` sequences that `filepath.Join` resolves outside `data/`, allowing unauthenticated read, overwrite, delete, and rename of server-accessible files. LAN content-share servers are a forgotten local attack surface; test all five handler verbs with encoded traversal and check the resolved path, not the requested one.

## Huabeitech agent-desk privilege self-assignment

- **GHSA:** [GHSA-fmpq-p2qf-xqpx](https://github.com/advisories/GHSA-fmpq-p2qf-xqpx)
- **CVE:** CVE-2026-15620
- **Severity:** high
- **Affected:** Huabeitech agent-desk through 1.6.3
- **Operator note:** Admin-role users can assign permissions they do not hold via `POST /api/dashboard/role/assign_permission` and then `user/assign_role` to obtain full Super Admin. Role-management endpoints that let the caller grant arbitrary permission sets are self-escalation primitives; test grant-and-assign as a two-request sequence.

## one-mcp credential disclosure to non-admin users

- **GHSA:** [GHSA-v45f-f96r-pmq4](https://github.com/advisories/GHSA-v45f-f96r-pmq4)
- **CVE:** CVE-2026-15627
- **Severity:** high
- **Affected:** one-mcp through 1.0.13
- **Operator note:** `GET /api/mcp_market/installed` lacks `AdminAuth()` and returns administrator-configured API keys, bearer tokens, and passwords from `default_envs_json`, `headers_json`, and `args_json` fields to any self-registered account. On MCP marketplaces and agent registries, check whether install/marketplace list endpoints return stored service credentials to low-privilege readers.

## FlowiseAI agentflowv2-generator missing authorization

- **GHSA:** [GHSA-mh56-qgh2-c26p](https://github.com/advisories/GHSA-mh56-qgh2-c26p)
- **CVE:** CVE-2026-15651
- **Severity:** unknown
- **Affected:** FlowiseAI Flowise through 3.1.4
- **Operator note:** `POST /api/v1/agentflowv2-generator/generate` allows any valid API key, including zero-permission chatbot-embed keys, to execute attacker-supplied JavaScript in the server's `vm2` sandbox and exfiltrate decrypted stored provider credentials to an attacker-controlled URL. Zero-permission keys reaching code-execution endpoints is a scope-check gap; test embed keys against every API route family, not just chat.

## Pingvin Share null-creator owner bypass

- **GHSA:** [GHSA-44j6-9363-f6h8](https://github.com/advisories/GHSA-44j6-9363-f6h8)
- **CVE:** CVE-2026-15653
- **Severity:** unknown
- **Affected:** Pingvin Share through 1.13.0
- **Operator note:** `ShareOwnerGuard` returns owner-level authorization for any share whose `creatorId` is `null`, letting unauthenticated callers read owner-only metadata and the full file list, bypass the share password, un-complete a share to lock out recipients, and delete a victim's files. Null-foreign-key rows bypassing ownership guards is a recurring pattern; test ownership checks against records with unset creator fields.

**Validation note:** Version bands and sink claims above come from the published advisory text; verify against the installed build before citing. Proof boundaries stay at inert markers, disposable accounts, and owned callback hosts.
