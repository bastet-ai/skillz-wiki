---
title: Skillz Wiki
---

# Skillz Wiki

Agent-ready offensive security skills, recon workflows, and replayable exploit-path notes.

## Recent entries
- [**LiteLLM OIDC file-reference read and Skills archive extraction traversal: request-supplied `oidc/file/` references resolve to local files, uploaded skill ZIPs write outside the staging directory (GHSA-4g5m-c9r5-49xf, GHSA-5jmr-gcrj-2c9q, CVE-2026-59819/59820, low/medium, LiteLLM < 1.83.7/1.83.10-stable)**](alerts/2026-06-08-litellm-authlib-dash-vitest-boundary-batch.md)
- [**OpenSAML C++ ECP/SOAP forged-assertion endpoint: unauthenticated attacker submits forged SAML assertions to the default-enabled Enhanced Client/Proxy endpoint and SOAP endpoints, creating a session and bypassing access controls (GHSA-w8pm-5f44-vc43, CVE-2026-145755, critical, OpenSAML C++ < 3.3.2, Shibboleth SP < 3.6.1 on Windows)**](alerts/2026-09-16-saml-tenant-claim-mcp-metadata-jsonapi-marketplace-and-route-authorization-ghsa.md)
- [**n8n Git clone TOCTOU race: authenticated user swaps validated directory for symlink before clone runs, crafted repo planted in community node dir, RCE on next restart (GHSA-g3r5-9h93-4j2c, CVE-2026-65598, high, n8n < 1.123.64 / 2.0.0-rc.0-2.29.8 / 2.30.0-2.30.1)**](alerts/2026-02-04-n8n-git-node-command-injection-ghsa-9g95-qf3f-ggrw.md)
- [**tar-fs symlink-chain traversal escapes the extraction directory: early symlink entry, later descendant entry writes outside the root (GHSA-pch6-x565-qvw7, CVE-2026-145489, high, tar-fs < 2.1.6/3.x < 3.1.4)**](alerts/2026-07-28-zip-lib-multi-stage-symlink-boundary-ghsa.md)
- [**Polaris metadata-file location re-read: commit persists attacker-rewritten `write.data.path`/`write.metadata.path`, vended credentials cover the other table (GHSA-p5wj-h8cc-5p5v, CVE-2026-130019, high, Polaris 0.9.0-1.8.x)**](alerts/2026-08-06-polaris-wso2-storage-token-authority-boundaries-ghsa.md)
- [**Istio ambient/gateway wave: workload identity impersonation via mis-encoded SAN, ztunnel trust-domain gap, istiod panic/OOM paths, strict gateway merging bypass, BackendTLSPolicy fail-open, HTTP/2 method-case bypass (GHSA-jjv7-h974-mjch, GHSA-2crx-44xc-8wq7, GHSA-g435-phf9-7g5m, GHSA-r567-vfff-9c27, GHSA-vwc3-94w5-r373, GHSA-7vw6-2xxx-fch6, GHSA-94hp-7c48-x2x3, GHSA-qm8v-g4f9-qhjx, GHSA-w44g-8m76-8gc5, CVE-2026-145366..145372, CVE-2026-144418/144419)**](alerts/2026-12-04-istio-ambient-gateway-wave-workload-identity-trust-domain-gateway-merging-ghsa.md)
- [**DOMPurify SAFE_FOR_TEMPLATES bypass: nested `<form>` reassembles the expression on reparse (GHSA-hrxw-jjj6-2g2j, CVE-2026-144292, high, DOMPurify < 3.5.0)**](alerts/2026-07-23-dompurify-state-context-boundaries-ghsa.md)
- [**Mongoose sanitizeFilter and sanitizeProjection bypasses: internal `$_internalSchemaXor`/`$_internalSchemaCond` sub-filters slip past, `select: false` fields leak through projection forms (GHSA-25v4-hrwm-qj9f, GHSA-xfcm-rmv3-crmq, medium/high, Mongoose < 6.13.13/7.8.14/8.24.10/9.12.2)**](alerts/2026-05-11-mongoose-sanitizefilter-nosql-boundary-ghsa-wpg9-53fq-2r8h.md)
- [**Rack::Directory lists directories outside the root when `..` follows a symbolic link: lexical check vs filesystem access disagree (GHSA-mhj6-xc86-54m8, CVE-2026-142593, medium, Rack < 2.2.26/3.1.24/3.2.9)**](alerts/2026-05-13-parser-resource-http-and-rack-boundary-batch-ghsa.md)
- [**Rack multipart parser searches the load path for every unknown part `charset`: 4000 unknown charsets = 1.7s parse (GHSA-58mf-c3jj-277p, CVE-2026-142592, high, Rack 3.0-3.2)**](alerts/2026-05-13-parser-resource-http-and-rack-boundary-batch-ghsa.md)
