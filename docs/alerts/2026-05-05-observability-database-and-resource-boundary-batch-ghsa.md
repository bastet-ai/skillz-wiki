# Observability, database, and resource-boundary batch

Source: GitHub Security Advisories, published/updated 2026-05-05.

This batch is durable because observability and database clients are often treated as trusted plumbing, yet their authentication, config, and compressed-data paths can expose secrets or exhaust shared infrastructure.

## Advisories covered

- **pgjdbc SCRAM authentication**, [GHSA-98qh-xjc8-98pq](https://github.com/advisories/GHSA-98qh-xjc8-98pq): unbounded PBKDF2 iterations can cause CPU-exhaustion denial of service.
- **Prometheus remote read**, [GHSA-8rm2-7qqf-34qm](https://github.com/advisories/GHSA-8rm2-7qqf-34qm): crafted snappy payloads can trigger denial of service.
- **Prometheus Azure AD remote write**, [GHSA-wg65-39gg-5wfj](https://github.com/advisories/GHSA-wg65-39gg-5wfj): OAuth client secret can be exposed through the config API.

## Operator triage

1. Patch database drivers and observability components before exposing remote-read/write or accepting untrusted server authentication parameters.
2. Cap SCRAM/PBKDF iteration counts and authentication CPU time; reject extreme values before entering expensive crypto loops.
3. Put compressed-payload limits before decompression: max compressed size, max expanded size, max block count, and request timeout.
4. Audit Prometheus config/API exposure and verify remote-write OAuth secrets are redacted from every config, debug, and status endpoint.
5. Hunt for high-CPU auth spikes, failed SCRAM handshakes with unusual iteration counts, malformed snappy remote-read requests, and unexpected config API reads.

## Durable controls

- Client libraries must treat server-supplied authentication parameters as untrusted inputs with cost ceilings.
- Observability APIs frequently carry credentials; config endpoints should be authenticated, least-privileged, and redacted by construction.
- Compression parsers need resource accounting before allocation or expansion.
- Monitoring systems should monitor themselves for parser/authentication resource-exhaustion indicators.

## December 3 follow-up: Agenta tracing full-text content filter SQL injection (GHSA-96p7-33vc-xgf2 / CVE-2026-142652, high, Agenta < 0.122.5)

The full-text `content` filter used by the span query endpoint (`POST /api/spans/query`) inserted the user-supplied search term into the SQL query without parameter binding or escaping. A single quote in the search term ends the SQL string literal, and the rest of the term runs as SQL. Any authenticated user who can view spans in their own project can send this filter. The query runs against the tracing database, so an attacker can read tracing data from every project and every tenant, including other tenants' traces and spans. The attacker reads the data blind, for example through boolean or timing conditions. The tracing data is stored in a separate Postgres database. Users, API keys and secrets are stored in a different database, and this query cannot reach them.

Operator rules:

1. **Full-text filters are SQL-injection surfaces, not just search boxes.** The grep is `_handle_fts_field` (or the equivalent `content` filter handler) in the tracing/observability codebase; the fix is `websearch_to_tsquery` as a bound query parameter. Battery: single quote, double quote, semicolon, `OR 1=1`, boolean-condition canary (`' OR '1'='1`), timing canary (`'; SELECT pg_sleep(5); --`), and confirm the response shape differs.
2. **The blast radius is cross-tenant.** The filter runs against the tracing database, not the caller's project scope; the fix is a bound parameter, not a scope check. Audit rule: on any observability tool with a full-text filter, confirm the query is parameterized and the scope is enforced at the query layer, not the UI layer.
3. **Validation boundary:** lab Agenta instance, synthetic spans, marker-only canary; never validate production data.
