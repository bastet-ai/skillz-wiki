# Infrastructure Misconfiguration Weaponization: HTTP Header and Query-Parameter Fuzzing

PortSwigger Research, Zakhar Fedotkin, 2026-12-12 (feed head of PortSwigger Research RSS). The post "Pwned as intended: weaponizing documentation at scale" shows a repeatable workflow: take a large corpus of HTTP headers and query parameters, fuzz them against bug-bounty targets, and let an AI agent loop (worker + validator) triage the findings. The interesting bugs are not in the software; they are in the infrastructure that sits in front of it.

## The core workflow

1. Build a header/parameter wordlist from public documentation. The author used Google BigQuery to extract HTTP headers used across programming languages and frameworks, sorted by frequency, and kept the top 10,000.
2. Run Param Miner (Burp) over the wordlist against a target. Each header that changes the response becomes an Organizer item.
3. Feed each Organizer item to an AI agent loop:
   - Worker: reads the item, forms hypotheses (normal behavior vs. real vulnerability), tests variations, writes a report.
   - Validator: re-sends the requests independently, confirms or rejects the finding, creates the Burp issue if confirmed.
4. Add a URL Validation Bypass Cheat Sheet skill to the agents so they can try known bypass patterns (domain allowlist bypasses, loopback tricks) without human intervention.
5. Use Turbo Intruder MCP for automated testing. The author built a simple MCP server exposing basic HTTP request functionality to the agents.

## Case studies and operator rules

### AWS S3 GetObject response-header overrides

- AWS documents that `response-content-type`, `response-content-disposition`, `response-content-encoding`, `response-expires`, `response-cache-control`, `response-content-language`, `response-content-disposition`, `response-content-type`, and `response-expires` can override response headers on GetObject requests.
- The parameters are excluded from the cache key even though they change the response. A modified response (e.g. `response-content-disposition=inline` + `response-content-type=text/html`) can be cached and served to other users visiting the original URL.
- Wasabi takes this further: any header starting with `response-` is returned as a response header (minus the `response-` prefix). This enables open redirects via `response-refresh=0; url=https://...` and response smuggling via `response-content-length` and `response-transfer-encoding`.
- Operator rule: when a target serves files from cloud storage, test the `response-*` parameter family. A harmless JavaScript file can be turned into an HTML page that triggers an alert with a single request.

### Envoy internal headers

- Envoy honors certain `X-Envoy-*` headers for internal requests. If external clients can control them, it indicates a misconfiguration.
- `X-Envoy-Force-Trace: 1` causes the response to include a `Request-Id` header.
- `X-Envoy-Upstream-Rq-Per-Try-Timeout-Ms` and `X-Envoy-Max-Retries` control retry behavior. Setting per-try timeout to 1ms and max retries to 1000 can amplify a single request into ~1000 backend requests (DoS).
- `X-Envoy-Upstream-Alt-Stat-Name` influences the statistics displayed on the admin `/stats` page. If not escaped, this is blind XSS in the admin interface (the attacker does not need access to the admin interface, only the ability to send a malicious request and wait for an admin to view the stats).
- Operator rule: if a target sits behind Envoy, enumerate `X-Envoy-*` headers. Retry amplification is a cheap DoS; admin-interface blind XSS is a high-value finding.

### Akamai environment variables and EdgeWorkers

- Akamai honors the `Pragma: akamai-x-get-extracted-values` header, which returns internal variables in the `X-Akamai-Session-Info` response header.
- The leaked variables can include secret tokens, origin hostnames, and other internal state.
- EdgeWorkers (serverless functions at the edge) can be debugged with `Akamai-Ew-Trace` (HMAC-SHA256 signed token) and `Pragma: akamai-x-ew-debug`. Subrequest debugging reveals the internal logic.
- EdgeWorkers SSRF: if the failover logic uses a URL built from a query parameter (e.g. `https://redacted.com ${page}`), URI credentials can be used for SSRF. Akamai restricts requests to its own network, but the failover page can still render content from another host on the Akamai CDN.
- CSP bypass in EdgeWorkers: if the injected content is wrapped in a `<base href='...'>` tag, a quote-breaking trick (`<base href='https://***@psres.net# '><script src=''>`) can inject a script. If CSP blocks the script, EdgeWorkers helpfully rewrites the injected script's nonce to a valid one (the invalid nonce is moved to `oldNonce`), bypassing the CSP.
- NetStorage API keys: Akamai debug headers can expose NetStorage API keys, client IDs, and other credentials. With these, you can authenticate directly to the NetStorage API and access files across multiple Akamai accounts.
- Operator rule: test `Pragma: akamai-x-get-extracted-values` on any Akamai-fronted target. Leaked variables are often the key to a larger finding.

## Operator rules

- Build a header/parameter wordlist from public documentation, not from a fixed list. The top 10,000 headers by frequency is a good starting point.
- Use Param Miner to find which headers change the response. Each one is a potential finding.
- Let an AI agent loop triage the findings: worker forms hypotheses, validator confirms. This scales the work.
- Add a URL Validation Bypass Cheat Sheet skill to the agents so they can try known bypass patterns without human intervention.
- Test `response-*` parameters on any target that serves files from cloud storage.
- Test `X-Envoy-*` headers on any target behind Envoy.
- Test `Pragma: akamai-x-get-extracted-values` on any Akamai-fronted target.
- The interesting bugs are in the infrastructure, not the software. Do not stop at the application layer.

## References

- PortSwigger Research, "Pwned as intended: weaponizing documentation at scale" (2026-12-12): https://portswigger.net/research/pwned-as-intended
- The research tool, HTTP header wordlist, and AI agent skills are available on the author's GitHub.
- Bambda scan checks: https://github.com/PortSwigger/bambdas
