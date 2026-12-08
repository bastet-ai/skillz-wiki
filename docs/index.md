---
title: Skillz Wiki
---

# Skillz Wiki

Agent-ready offensive security skills, recon workflows, and replayable exploit-path notes.

## Recent entries
- [**Versity Gateway pre-auth LDAP filter injection: access-key-id interpolated into LDAP search filter with no escaping, blind boolean oracle extracts S3 secret key character-by-character (GHSA-h9jm-vfr6-ppcp, CVE-2026-64854, critical, Versity Gateway LDAP IAM backend)**](alerts/2026-11-26-seppmail-secure-email-gateway-wave-pre-auth-ssti-fallback-secret-and-ldap-filter-injection-ghsa.md)
- [**Versity Gateway X-Amz-Copy-Source two-parser differential: validator URL-decodes first then splits on decoded ?versionId=, backend splits on raw ?versionId= then decodes, percent-encoding the separator makes validator see short benign key while backend folds full remainder including ../ into object key (GHSA-4j3m-92w4-89g3, CVE-2026-64853, high, Versity Gateway v1.5.0, unpatched)**](alerts/2026-08-30-seaweedfs-s3-copy-source-traversal-and-ssrf-allowlist-trust-ghsa.md)
- [**Nextcloud MCP Server unauthenticated cross-user scope tampering: PATCH /api/v1/users/{id}/scopes and GET /api/v1/users/{id}/access validate only username==path segment, password never checked, real credential validator not called (GHSA-x88r-fhx7-52h6, CVE-2026-62970, high, nextcloud_mcp_server v0.126.3)**](alerts/2026-11-27-mcp-tool-server-wave-unauthenticated-tool-ports-and-read-only-labels-with-real-sql-ghsa.md)
- [**Kimai DQL injection via unsanitized search term meta-field name: FIELDNAME portion of FIELDNAME:VALUE search term interpolated into DQL subquery aliases via sprintf(), no validation (GHSA-9cxw-hp3c-637x, CVE-2026-63008, medium, Kimai)**](alerts/2026-07-14-kimai-facturascripts-auth-boundaries-ghsa.md)
- [**Morgan mirror, the package-index filename and URL are the traversal carrier: filename used as-is in os.path.join, file:// URL causes local file copy into index (GHSA-c57w-9q2x-54pc, CVE-2026-77284, high, Morgan <= 0.14.4, fixed 0.15.0)**](alerts/2026-06-10-pdm-wheel-and-project-local-file-write-boundaries-ghsa.md)
- [**express-restify-mongoose NoSQL injection via unfiltered $where/$function/$accumulator: query parameter parsed from URL query string, Zod schema accepts ANY key, $regex is the only operator checked (GHSA-5r4m-2pw8-7gvw, CVE-2026-85281, high, express-restify-mongoose all versions through latest)**](alerts/2026-09-18-mongoid-orm-query-grammar-blazar-authz-fallback-and-cotonti-predictable-tokens-ghsa.md)
- [**unzipper sibling-prefix Zip Slip: raw `indexOf` prefix check lets `../dest-evil/` entries write outside the extraction root (GHSA-2756-j7rr-9464, CVE-2026-59972, high, unzipper <= 0.12.3, no patched version)**](alerts/2026-07-28-zip-lib-multi-stage-symlink-boundary-ghsa.md)
- [**EverOS knowledge document upload filename traversal: client-supplied filename builds storage path without validation, `..` or absolute paths place uploaded bytes outside the document directory (GHSA-grm3-hcqf-hm28, CVE-2026-115875, high, EverOS <= 1.1.3 / 1.2.0, fixed 1.1.4 and 1.2.1)**](alerts/2026-05-06-file-upload-path-and-config-execution-boundary-batch-ghsa.md)
- [**FrontMCP OpenAPI spec-change poller SSRF: recurring poll fetches the configured spec URL with raw global fetch(), bypassing the SSRF guard that protects the initial load (GHSA-8q49-2h5h-434x, CVE-2026-67533, medium, @frontmcp/adapters through 1.5.5, fixed 1.5.6)**](alerts/2026-07-24-agent-filesystem-prompt-http-boundaries-ghsa.md)
- [**AVideo partial prepared-statement SQLi: videos_id concatenated into query string while users_id uses ? placeholder, crafted videos_id injects SQL (GHSA-fj74-qxj7-r3vc, CVE-2026-33767, high, AVideo through 29.7.1, fixed 29.7.2)**](alerts/2026-06-04-avideo-openmeter-spree-boundary-batch-ghsa.md)
