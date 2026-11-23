---
title: "Cribl wave (5 GHSAs): read-only users reach Leader RCE via the expression compiler"
---

# Cribl wave (5 GHSAs): read-only users reach Leader RCE via the expression compiler

**Wave in one line:** Cribl Stream/Edge published five coordinated advisories (CVE-2026-115873, -115899, -115900, -115901, -115903, all fixed in 4.21.0 per the vendor CSAFs) whose recurring shape is the **machine-to-machine and low-privilege planes owning the Leader**: a Read Only RBAC rung gets expression RCE, a Worker distribution credential gets admin REST access through heartbeat prototype pollution, an upstream API's pagination response gets code execution on the Worker, attacker-controlled OIDC claims get script execution on the console origin, and Read Only access gets arbitrary Edge file disclosure.

**Published:** 2026-11-23T09:31Z GitHub batch; canonical detail in vendor CSAFs [cribl-2026-0006](https://csaf.cribl.io/2026/cribl-2026-0006.json) through [cribl-2026-0010](https://csaf.cribl.io/2026/cribl-2026-0010.json) and [trust.cribl.io](https://trust.cribl.io/notifications). GHSA package/version fields are empty across the wave, the vendor-advisory band-fingerprinting pattern; the CSAFs give the single fix band, **upgrade to 4.21.0**. None of these CVEs are in KEV as of catalog 2026.11.20 = head-start window.

**Audience:** red-teamers and pentesters hitting security-observability platforms (SIEM-adjacent pipelines aggregate credentials and sit between every producer and consumer), and bug hunters on self-hosted log-pipeline consoles. A Leader/Edge/Worker cluster is a three-identity system: human RBAC, Worker machine credentials, and upstream provider responses. Most deployments audit only the first.

!!! warning "Authorized validation only"
    Work in your own lab cluster or an explicitly approved customer window. Worker heartbeat proofs belong against your own Leader with synthetic credentials; expression proofs to inert marker computations; never run pipelines against production event data.

## 1. The Read Only rung is an RCE foothold: nested expression compiler escape

- [GHSA-wmj6-rqhf-hx9q](https://github.com/advisories/GHSA-wmj6-rqhf-hx9q) / [CVE-2026-115873](https://nvd.nist.gov/vuln/detail/CVE-2026-115873) (high): a remote attacker with **Read Only (GroupRead) access to at least one Worker Group**, reaching the Leader API, can send a crafted expression that exploits the **nested expression compiler** to bypass expression restrictions and execute code **with the Leader service account's permissions**. Read Only is the rung many auditors treat as harmless; here it is the entry price for service-account code execution on the management node.

Operator rules:

- **Test the lowest named RBAC rung on every expression-capable console, not just the anonymous tier.** On any product that embeds an expression/filter language (eval/where functions, Jinja-like templating, jq/jsonata snippets, search DSLs), the sandbox-escape question is per-privilege-rung, and the Read Only/viewer rung is the cheapest credential an insider, phished account, or leaked token already has. This is the same sandbox-escape family as the Jsonata leg (Aug 22 page) and the n8n expression escape (Feb 4 page); the new shape is Cribl's *nested* compiler, where an expression inside an expression re-enters the parser with different trust than the outer restriction layer assumed.
- **Compound nesting is the bypass battery for restricted interpreters.** For every restricted evaluator, probe: expression-in-string, encoded sub-expression, callback inside a function argument, member-access chains walking to constructors, and interpreter-specific escape primitives (function constructors, `globalThis`/process handles). One restriction layer validated on top-level expressions only is the finding.
- **Service-account context is the pricing.** Leader RCE means the node that holds every pipeline config, every connector credential, and the routing path to every log destination. Report it as credential-cache compromise, not "expression injection".

## 2. A Worker credential is an admin REST credential: heartbeat prototype pollution bypasses Leader auth

- [GHSA-q3gv-f294-5h8g](https://github.com/advisories/GHSA-q3gv-f294-5h8g) / [CVE-2026-115900](https://nvd.nist.gov/vuln/detail/CVE-2026-115900) (high): an attacker holding a **valid Worker distribution credential** who can reach the Leader distribution listener can send **crafted authenticated Worker heartbeats**; prototype pollution in the heartbeat path **bypasses Leader REST authentication and grants administrative API access**. Where mTLS client auth is enforced, an accepted client certificate plus private key is also required.

Operator rules:

- **Enumerate the machine-to-machine channels as a separate auth surface from the human REST API.** The Worker-to-Leader listener has its own credential type and its own message grammar. If a component credential (agent token, worker cert, collector key) reaches a listener that shares process state with the admin API, the machine credential is the admin credential. Inventory: distribution/drep ports, heartbeat endpoints, replication listeners, agent check-in routes. Worker distribution creds are the most commonly shared artifacts in a Cribl estate (edge deploys, CI images, docs), so their blast radius being admin-REST is the report headline.
- **Pollute shared state on protocol handlers, then read it back through the web plane.** Prototype-pollution-to-auth-bypass on a protocol handler means object-shape fields (constructor/prototype keys) in a machine-message payload change how the *human* auth layer later reads that state. Battery: `__proto__`, `constructor.prototype`, nested merge sinks in every JSON-ish field of a machine message, and prove with a decision table (no payload = 401, payload = admin endpoint answers) against your own Leader.
- **Recreate the sibling genealogy check**: this is the same "one component credential escalates into the control plane" shape as the Nginx UI node-secret ladder (Oct 9 page, where a node token upgraded to initUser) and the worker-token classes on the June 22 control-plane page. Clustered tools should get the M2M-credential battery first.

## 3. The upstream API response is the input: REST Collector pagination gives Worker RCE

[GHSA-64cr-3c3r-jwwg](https://github.com/advisories/GHSA-64cr-3c3r-jwwg) / [CVE-2026-115899](https://nvd.nist.gov/vuln/detail/CVE-2026-115899) (**critical**): an attacker who **controls pagination data returned by an upstream API or service queried by an existing REST Collector**, where the Collector uses affected response-based pagination, gets **code execution with the Worker service account's permissions** when the crafted data is processed during a job run.

Operator rules:

- **Apply the trust-inversion battery to response-driven control fields.** Pagination cursors, next-page URLs, total-count math, token fields, and retry hints returned by an external API are attacker input the moment the attacker owns or MITMs that API (compromised SaaS integration, DNS/path control, or an SSRF-adjacent redirect into your collector). Response fields that steer parsing, allocation, or path/URL construction deserve the same grammar fuzz as request parameters. This is the direction-flipped twin of the directory-server-response SQLi on the Nov 12 Synology page and the generic "external response as code" class.
- **Two-principal test on every collector**: attacker-as-upstream (mock the API you pull from, emit adversarial pagination shapes) and attacker-as-config-writer (who can create/edit Collectors). Prove only against a lab Collector with an owned mock upstream; the proof can be a marker file or DNS canary, not pipeline tampering on customer data.
- **Sweep all response-interpreted features on the same product.** One pagination-code-exec bug predicts that URL extraction, dynamic field mapping, and template interpolation from response bodies are the next three audits.

## 4. Your OIDC identity field is an HTML sink: callback XSS steals console sessions

- [GHSA-qj57-385p-pjwm](https://github.com/advisories/GHSA-qj57-385p-pjwm) / [CVE-2026-115901](https://nvd.nist.gov/vuln/detail/CVE-2026-115901) (high): exploitation requires an identity admitted to a **configured trusted IdP application**, control of the **claims selected as the OIDC user identifier**, acceptance by configured SSO filters, and a victim with an active Cribl session following a crafted authentication link. Script executes **on the Cribl origin**, disclosing the victim's session token; administrator victims yield administrator access.

Operator rules:

- **Every claim configured as an identity/username field is an output-encoding sink and an account-linkage target at once.** Test the IdP you can shape (self-registered tenant on a permissive IdP, or an owned enterprise app) with markup-bearing values in every claim the console displays: sub/email/name/preferred_username and custom claims. The two-reader table applies: claim as stored user record vs claim as rendered console HTML vs claim as account-match key.
- **Login-callback XSS is priced as session theft, not reflected XSS.** The callback page runs pre-authentication on the app origin and typically renders user-shaped data immediately; harvesting the session token escalates XSS into ATO at the victim's privilege rung. Test the full SSO round-trip with an attacker-shaped claim, one owned browser session, and a Collaborator canary.
- **SSO filter acceptance is part of the precondition chain.** If SSO filters can be satisfied while the identity claim still carries markup (filters matching on a prefix/suffix while the whole string renders), the filter layer is not the encoder. Ask per IdP config: which claims are matched, which are stored, which are rendered, and are they the same field.

## 5. Read Only reads Edge files: file search ignores the RBAC rung

- [GHSA-gwgx-vvmw-r849](https://github.com/advisories/GHSA-gwgx-vvmw-r849) / [CVE-2026-115903](https://nvd.nist.gov/vuln/detail/CVE-2026-115903) (high): in managed Edge deployments with RBAC, **Read Only access permits the Edge file API calls**, reachable through the Leader or directly on an Edge node. Disclosure is limited to files readable by the Edge process under its OS permissions and capabilities.

Operator rules:

- **Per-handler authz sweep on every "read" verb family.** Read Only granting *file API* calls (search/list/open) when the product's own docs frame Read Only as dashboard viewing is the per-handler declaration drift again (Nov 12 Synology webapi layer, Nov 21 SurrealDB per-surface PERMISSIONS, Oct 27 OpenPanel route family). For each file/diagnostic/export route, build a rung matrix: unauth, Read Only, editor, admin; compare status codes AND response bodies, because the bug is the route registered under the wrong rung's allowlist.
- **Direct-on-Edge is a second attack surface with a weaker gate.** The same API reachable via the Leader and directly on the node may enforce different checks; probe both transports per route. Edge nodes usually run closer to source data with process-readable agent/OS files, so the disclosure ceiling is set by the node's file permissions, not the console's.

## Validation checklist (lab or approved windows)

- Lab cluster 4.20.x or earlier with synthetic pipeline configs; mock upstream for the REST Collector leg, owned IdP tenant for the OIDC leg.
- Expression proofs to inert computations (sleep, marker file in a scratch dir); heartbeat proofs to a 401-to-200 decision table on one admin endpoint; file leg to marker files you placed inside the Edge-readable tree; XSS to a Collaborator canary with your own session.
- No production event data through lab Collectors; no reads of credential files beyond confirming one path is listable; no admin API mutations beyond read-only confirmation.

## Related pages

- November 12 Synology DSM page: webapi per-handler authz drift and directory-response-as-input (the same inversion applied to an appliance).
- November 21 SurrealDB page: per-surface re-implementation of one permission engine, the general clustered/layered-tool audit.
- October 9 Nginx UI page: node M2M secret upgrading to admin identity, the clustered-tool credential-ladder rule.
- August 22 JSONata and February 4 n8n pages: expression-language sandbox escapes in automation consoles.
- September 16 identity-provider page: claim-trust and account-linkage boundary battery.
