---
title: Skillz Wiki
---

# Skillz Wiki

Agent-ready offensive security skills, recon workflows, and replayable exploit-path notes.

## Recent entries
- [**tmuxinator: captured tmux pane paths are untrusted input (GHSA-p7h8-8q22-ggx2 / GHSA-8m7g-6vr4-xpwh / GHSA-w8gq-rvvv-77qh / GHSA-3rmp-8v7c-wjq8, CVE-2026-149555 / CVE-2026-149553 / CVE-2026-149554 / CVE-2026-149552, high, tmuxinator 0.10.0-3.4.2)**](best-practices/agent-tool-command-injection.md)
- [**uv ZIP data-descriptor extraction ignores central-directory sizes: pip sees an empty file while uv installs hidden Python code (GHSA-c5mc-243f-8x4q / CVE-2026-149508, high, uv 0.1.29-0.13.9)**](methodology/package-repository-integrity-testing.md)
- [**Devolutions PowerShell Universal five-leg wave: IDOR/authz drift across the variable, script-job, workflow-output, and published-folder planes (GHSA-8mx7-pvg9-3m5x / GHSA-p37v-x6x7-gh76 / GHSA-f3j6-5939-x46p / GHSA-c7rj-jx46-8xgp / GHSA-gj6x-pvvh-m4wx, CVE-2026-149526 / CVE-2026-149527 / CVE-2026-149525 / CVE-2026-149524 / CVE-2026-149523, unknown, PowerShell Universal 2026.2.0-2026.3.5)**](alerts/2026-08-02-vikunja-principal-object-boundaries-ghsa.md)
- [**Multica ConnectVCS instance_url SSRF: workspace owner/admin sends server requests to internal hosts via arbitrary instance_url (GHSA-ch96-f2c3-vg2c / CVE-2026-149510, medium, Multica 0.4.10-0.14.3)**](alerts/2026-07-30-url-policy-tenant-oauth-boundaries-ghsa.md)
- [**TeamCity agent-registration authorization bypass: unauthenticated attacker takes over an authorized build agent via user-controlled key (CVE-2026-136858 / GHSA-2jpf-2fm5-p992, critical, TeamCity <2026.3 / 2026.2.3 / 2026.1.7)**](alerts/2026-08-05-teamcity-agent-polling-authority-cve-2026-63077.md)
- [**Apache Airflow FAB session-table bypass: pluginsv2 sessions are signed-cookie sessions not stored in the session table, so password reset/logout/max-lifetime do not end them (GHSA-9mh2-gx7f-f539 / CVE-2026-141357, Apache Airflow FAB auth manager, fixed 3.12.0)**](alerts/2026-06-01-airflow-variable-eventlog-cookie-boundary-batch-ghsa.md)
- [**orjson JSON boundary testing: arbitrary code execution on serialization, weak-hash key-value cache poisoning on deserialization, JWT-claim forgery, cross-request cache eviction (Trail of Bits + OpenAI, CVE-2026-111182 / CVE-2026-111186 / CVE-2026-111189 / CVE-2026-120505 / CVE-2026-120506, unpatched, orjson 3.10.6-3.13.0)**](methodology/orjson-json-boundary-testing.md)
- [**Keycloak three-leg wave: client-policy LoA retention across stacked policies, refresh-token reuse detection leaves the SSO session alive, Minimum ACR not checked at login completion (GHSA-6x9m-2hfx-4hh3 / GHSA-2qw4-3hfw-8fxc / GHSA-7g3p-674r-6288, CVE-2026-148842 / CVE-2026-148844 / CVE-2026-148848, medium, Keycloak)**](alerts/2026-09-16-zitadel-keycloak-nezha-identity-provider-authority-boundaries-ghsa.md)
- [**Crawl4AI Docker API body-size limit only checks Content-Length: chunked transfer encoding bypasses max_body_bytes, oversized body exhausts the single-worker API (GHSA-qg4g-7745-xjfg / CVE-2026-145585, high, Crawl4AI <= 0.9.5)**](alerts/2026-06-05-crawl4ai-changedetection-dagster-django-file-query-boundaries-ghsa.md)
- [**Open WebUI URL query parameters are state-changing input: a signed-in user who opens an attacker link gets a note created or a prompt submitted as them, with no confirmation dialog (GHSA-vmv4-587g-282m / CVE-2026-140117, medium, Open WebUI 0.1.124-0.11.4)**](alerts/2026-05-16-open-webui-rag-ssrf-and-knowledge-boundary-batch-ghsa.md)
