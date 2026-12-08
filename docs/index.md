---
title: Skillz Wiki
---

# Skillz Wiki

Agent-ready offensive security skills, recon workflows, and replayable exploit-path notes.

## Recent entries
- [**Psono coordinated wave: return_to_url is a redirect sink, custom URI schemes are not exclusive, and the Android credential provider is an unauthenticated intent handler (CVE-2026-147394/147395/147393/147391/147396/147388/147389/147390/147397, Psono CE & EE <=7.4.3, Android 1.6.1-3.3.4, extension 1.1.11-4.8.1)**](alerts/2026-09-16-zitadel-keycloak-nezha-identity-provider-authority-boundaries-ghsa.md)
- [**HTTPS-Upgrades race: Chrome's pending-entry check vs navigation-transition check mismatch lets a page force a plain-HTTP top-level navigation, reopening the downgrade attack HTTPS-First was meant to close (PortSwigger Research, Dec 8)**](methodology/https-upgrades-race-testing.md)
- [**Trail of Bits patching playbook: threat model -> reproduce -> regress -> review, 500+ merged fixes, 33,500 commits checked (Dec 8)**](methodology/agent-guided-fuzzing-campaigns.md)
- [**GitKraken Desktop core.fsmonitor command execution: repository-open reads .git/config and executes core.fsmonitor as a command with user privileges (GHSA-w35p-j6vm-whh5, CVE-2026-146836, high, GitKraken Desktop < 12.7.1)**](alerts/2026-05-11-sandbox-git-and-kubernetes-execution-boundary-batch-ghsa.md)
- [**Stormkit redirectsFile/headersFile path traversal: config field names a file the server parses and returns in the deployment manifest, ../ segments escape the intended root (GHSA-7x2q-475r-7vxc, CVE-2026-146835, medium, Stormkit < 2026.12.07.1)**](alerts/2026-05-06-file-upload-path-and-config-execution-boundary-batch-ghsa.md)
- [**LLM Council verify() transmits committed credential files to third-party LLM providers: target_paths=None bypasses all filtering, .env/.npmrc/.yarnrc on the text allowlist (GHSA-fpxw-qr53-pxfp, CVE-2026-77304, medium, llm-council-core >= 0.22.0, < 0.39.0)**](alerts/2026-08-06-agent-tool-policy-file-fetch-boundaries-ghsa.md)
- [**Payload Jobs collection missing access rules: internal payload-jobs collection defined no access rules, any logged-in user can create/read/update/delete job documents (GHSA-ffmq-6xwg-fjwr, CVE-2026-144465, high, Payload 3.0.0 before 3.89.0 and 4.0.0-canary.0 before 4.0.0-canary.29)**](alerts/2026-10-06-payload-cms-eight-leg-wave-query-validation-join-sort-and-redirect-normalization-ghsa.md)
- [**Versity Gateway pre-auth LDAP filter injection: access-key-id interpolated into LDAP search filter with no escaping, blind boolean oracle extracts S3 secret key character-by-character (GHSA-h9jm-vfr6-ppcp, CVE-2026-64854, critical, Versity Gateway LDAP IAM backend)**](alerts/2026-11-26-seppmail-secure-email-gateway-wave-pre-auth-ssti-fallback-secret-and-ldap-filter-injection-ghsa.md)
- [**Versity Gateway X-Amz-Copy-Source two-parser differential: validator URL-decodes first then splits on decoded ?versionId=, backend splits on raw ?versionId= then decodes, percent-encoding the separator makes validator see short benign key while backend folds full remainder including ../ into object key (GHSA-4j3m-92w4-89g3, CVE-2026-64853, high, Versity Gateway v1.5.0, unpatched)**](alerts/2026-08-30-seaweedfs-s3-copy-source-traversal-and-ssrf-allowlist-trust-ghsa.md)
- [**Nextcloud MCP Server unauthenticated cross-user scope tampering: PATCH /api/v1/users/{id}/scopes and GET /api/v1/users/{id}/access validate only username==path segment, password never checked, real credential validator not called (GHSA-x88r-fhx7-52h6, CVE-2026-62970, high, nextcloud_mcp_server v0.126.3)**](alerts/2026-11-27-mcp-tool-server-wave-unauthenticated-tool-ports-and-read-only-labels-with-real-sql-ghsa.md)
