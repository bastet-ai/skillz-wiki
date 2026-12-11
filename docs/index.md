---
title: Skillz Wiki
---

# Skillz Wiki

Agent-ready offensive security skills, recon workflows, and replayable exploit-path notes.

## Recent entries
- [**DOM Invader v3: confirm canary-to-sink findings, CSP/Trusted Types verdicts, request sinks, URL-parameter scans, JSON/XML data scans, memory tab, web-message interception, agent-driven command API (PortSwigger Research, 2026-12-11)**](methodology/dom-invader-v3-workflow.md)
- [**Postiz three-leg wave: import-time SSRF via connected third-party service, OAuth-approved tokens keep admin rights regardless of the approving member's role, imported media bypasses the content-type check (GHSA-jv65-5whv-vjg8 / GHSA-3x8h-pggx-h5w3 / GHSA-95x5-2rrg-fpwj, CVE-2026-150032 / CVE-2026-150030 / CVE-2026-150031, medium/high, Postiz)**](alerts/2026-08-07-file-tenant-network-config-authority-boundaries-ghsa.md)
- [**Holocron webhook clone-URL RCE/exfil/traversal, OpenA2A delegation expiry not enforced, Braintrust instrumentation records credential kwargs, Kubeflow Model Registry Istio presence-only authorization (GHSA-82ww-mx23-fmq6 / GHSA-fcw5-h6vw-hqqh / GHSA-wwxm-35r5-c6vw / GHSA-m735-6r63-9h7q / GHSA-xwg7-7579-vg67 / GHSA-h8xp-g5cq-35xw / GHSA-r7g8-78wq-m666, CVE-2026-81512 / CVE-2026-81514 / CVE-2026-81513 / CVE-2026-82400 / CVE-2026-85276 / CVE-2026-85273 / CVE-2026-63631, medium/high/critical, Holocron / OpenA2A / Braintrust / Kubeflow Model Registry)**](alerts/2026-08-06-agent-tool-policy-file-fetch-boundaries-ghsa.md)
- [**tmuxinator: captured tmux pane paths are untrusted input (GHSA-p7h8-8q22-ggx2 / GHSA-8m7g-6vr4-xpwh / GHSA-w8gq-rvvv-77qh / GHSA-3rmp-8v7c-wjq8, CVE-2026-149555 / CVE-2026-149553 / CVE-2026-149554 / CVE-2026-149552, high, tmuxinator 0.10.0-3.4.2)**](best-practices/agent-tool-command-injection.md)
- [**uv ZIP data-descriptor extraction ignores central-directory sizes: pip sees an empty file while uv installs hidden Python code (GHSA-c5mc-243f-8x4q / CVE-2026-149508, high, uv 0.1.29-0.13.9)**](methodology/package-repository-integrity-testing.md)
- [**Devolutions PowerShell Universal five-leg wave: IDOR/authz drift across the variable, script-job, workflow-output, and published-folder planes (GHSA-8mx7-pvg9-3m5x / GHSA-p37v-x6x7-gh76 / GHSA-f3j6-5939-x46p / GHSA-c7rj-jx46-8xgp / GHSA-gj6x-pvvh-m4wx, CVE-2026-149526 / CVE-2026-149527 / CVE-2026-149525 / CVE-2026-149524 / CVE-2026-149523, unknown, PowerShell Universal 2026.2.0-2026.3.5)**](alerts/2026-08-02-vikunja-principal-object-boundaries-ghsa.md)
- [**Multica ConnectVCS instance_url SSRF: workspace owner/admin sends server requests to internal hosts via arbitrary instance_url (GHSA-ch96-f2c3-vg2c / CVE-2026-149510, medium, Multica 0.4.10-0.14.3)**](alerts/2026-07-30-url-policy-tenant-oauth-boundaries-ghsa.md)
- [**TeamCity agent-registration authorization bypass: unauthenticated attacker takes over an authorized build agent via user-controlled key (CVE-2026-136858 / GHSA-2jpf-2fm5-p992, critical, TeamCity <2026.3 / 2026.2.3 / 2026.1.7)**](alerts/2026-08-05-teamcity-agent-polling-authority-cve-2026-63077.md)
- [**Apache Airflow FAB session-table bypass: pluginsv2 sessions are signed-cookie sessions not stored in the session table, so password reset/logout/max-lifetime do not end them (GHSA-9mh2-gx7f-f539 / CVE-2026-141357, Apache Airflow FAB auth manager, fixed 3.12.0)**](alerts/2026-06-01-airflow-variable-eventlog-cookie-boundary-batch-ghsa.md)
- [**orjson JSON boundary testing: arbitrary code execution on serialization, weak-hash key-value cache poisoning on deserialization, JWT-claim forgery, cross-request cache eviction (Trail of Bits + OpenAI, CVE-2026-111182 / CVE-2026-111186 / CVE-2026-111189 / CVE-2026-120505 / CVE-2026-120506, unpatched, orjson 3.10.6-3.13.0)**](methodology/orjson-json-boundary-testing.md)
