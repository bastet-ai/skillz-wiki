---
title: Skillz Wiki
---

# Skillz Wiki

Agent-ready offensive security skills, recon workflows, and replayable exploit-path notes.

## Recent entries
- [**TeamCity agent-registration authorization bypass: unauthenticated attacker takes over an authorized build agent via user-controlled key (CVE-2026-136858 / GHSA-2jpf-2fm5-p992, critical, TeamCity <2026.3 / 2026.2.3 / 2026.1.7)**](alerts/2026-08-05-teamcity-agent-polling-authority-cve-2026-63077.md)
- [**Apache Airflow FAB session-table bypass: pluginsv2 sessions are signed-cookie sessions not stored in the session table, so password reset/logout/max-lifetime do not end them (GHSA-9mh2-gx7f-f539 / CVE-2026-141357, Apache Airflow FAB auth manager, fixed 3.12.0)**](alerts/2026-06-01-airflow-variable-eventlog-cookie-boundary-batch-ghsa.md)
- [**orjson JSON boundary testing: arbitrary code execution on serialization, weak-hash key-value cache poisoning on deserialization, JWT-claim forgery, cross-request cache eviction (Trail of Bits + OpenAI, CVE-2026-111182 / CVE-2026-111186 / CVE-2026-111189 / CVE-2026-120505 / CVE-2026-120506, unpatched, orjson 3.10.6-3.13.0)**](methodology/orjson-json-boundary-testing.md)
- [**Keycloak three-leg wave: client-policy LoA retention across stacked policies, refresh-token reuse detection leaves the SSO session alive, Minimum ACR not checked at login completion (GHSA-6x9m-2hfx-4hh3 / GHSA-2qw4-3hfw-8fxc / GHSA-7g3p-674r-6288, CVE-2026-148842 / CVE-2026-148844 / CVE-2026-148848, medium, Keycloak)**](alerts/2026-09-16-zitadel-keycloak-nezha-identity-provider-authority-boundaries-ghsa.md)
- [**Crawl4AI Docker API body-size limit only checks Content-Length: chunked transfer encoding bypasses max_body_bytes, oversized body exhausts the single-worker API (GHSA-qg4g-7745-xjfg / CVE-2026-145585, high, Crawl4AI <= 0.9.5)**](alerts/2026-06-05-crawl4ai-changedetection-dagster-django-file-query-boundaries-ghsa.md)
- [**Open WebUI URL query parameters are state-changing input: a signed-in user who opens an attacker link gets a note created or a prompt submitted as them, with no confirmation dialog (GHSA-vmv4-587g-282m / CVE-2026-140117, medium, Open WebUI 0.1.124-0.11.4)**](alerts/2026-05-16-open-webui-rag-ssrf-and-knowledge-boundary-batch-ghsa.md)
- [**Hermes Agent messaging gateway: any allowed chat user could run host shell commands through /goal gate add, bypassing the configured terminal backend (GHSA-8hwc-9vw4-p6q9 / CVE-2026-133286, high, Hermes Agent 0.20.1-0.21.0)**](best-practices/agent-tool-command-injection.md)
- [**Mongoose sanitizeProjection still leaks through expression and cast-error forms: object/array values pass through unchanged, $elemMatch cast error drops the whole projection (GHSA-5554-xpxf-j3jr, CVE-2026-142597, medium, Mongoose 5.13-7.x / 8.0.0-8.24.9 / 9.0.0-9.12.1)**](alerts/2026-05-11-mongoose-sanitizefilter-nosql-boundary-ghsa-wpg9-53fq-2r8h.md)
- [**ZITADEL three-leg wave: unauthenticated passkey enrollment on identify-only sessions, forged external-IdP callback pre-hijack, and SSRF in organization-domain verification (GHSA-45f2-5q3r-xgg6 / GHSA-738m-7888-jfv8 / GHSA-93hm-8q29-c8cr, CVE-2026-110796 / CVE-2026-110801 / CVE-2026-110800, critical/critical/low, ZITADEL 4.0.0-4.16.1 / 3.0.0-3.4.13)**](alerts/2026-09-16-zitadel-keycloak-nezha-identity-provider-authority-boundaries-ghsa.md)
- [**Authorizer redirect_uri validation gap + CQL/N1QL Sprintf injection: six endpoints append tokens to unvalidated redirect_uri, 66+ CQL queries interpolate user input via fmt.Sprintf (GHSA-x3f4-v83f-7wp2 / GHSA-jfwg-rxf3-p7r9, CVE-2026-146404 / CVE-2026-145480, high, Authorizer <= 2.0.0)**](alerts/2026-07-10-filebrowser-siyuan-authorizer-pimcore-boundaries-ghsa.md)
