---
title: Skillz Wiki
---

# Skillz Wiki

Agent-ready offensive security skills, recon workflows, and replayable exploit-path notes.

## Recent entries
- [**Authorizer redirect_uri validation gap + CQL/N1QL Sprintf injection: six endpoints append tokens to unvalidated redirect_uri, 66+ CQL queries interpolate user input via fmt.Sprintf (GHSA-x3f4-v83f-7wp2 / GHSA-jfwg-rxf3-p7r9, CVE-2026-146404 / CVE-2026-145480, high, Authorizer <= 2.0.0)**](alerts/2026-07-10-filebrowser-siyuan-authorizer-pimcore-boundaries-ghsa.md)
- [**django CMS delegated-admin superuser takeover, non-PageContent view check, global-permission flag escalation, page-add GET/POST parent mismatch, unscoped move-plugin parent (GHSA-vwcw-r26r-22cc / GHSA-8rrx-5c4m-whxc / GHSA-cx9c-3cc5-gg94 / GHSA-g52p-phr3-hvx9 / GHSA-79vf-xh44-8cpm, no CVE, django CMS 5.1.2 and 5.0.x)**](alerts/2026-08-24-django-cms-cache-vary-poisoning-and-cyclic-reparenting-ghsa.md)
- [**django CMS page-tree permission wave: cross-site parent, view-restriction loss on copy/duplicate/move, unvalidated page-type source, site-less permission cache (GHSA-ppqv-h89f-6q9p / GHSA-976q-w6ch-6w82 / GHSA-7fqg-chmv-c89g / GHSA-m7hp-ffpv-6jhv, medium/medium/low/medium, django CMS 5.1.2 and 5.2.0dev1)**](alerts/2026-08-24-django-cms-cache-vary-poisoning-and-cyclic-reparenting-ghsa.md)
- [**MongoDB Node.js driver SRV target validation and timeoutMS connection-pool reply leak: same-domain prefix check passes attacker-controlled target, timeoutMS returns connection to pool with unread reply exposing one user's data to another (GHSA-qmhq-mh7j-xr7c / GHSA-77w5-j825-v4qm, critical/high, mongodb Node.js driver >= 6.11.0 < 6.22.0 and >= 7.0.0 < 7.8.0)**](alerts/2026-09-18-mongoid-orm-query-grammar-blazar-authz-fallback-and-cotonti-predictable-tokens-ghsa.md)
- [**d9 Directus 9 port four-leg wave: webhook error-response leak, query-string token logging, GraphQL introspection bypass, revision-record field leak (GHSA-783c-g97w-mq7q / GHSA-f35j-rhxv-rf2j / GHSA-qgpj-xrc4-vf62 / GHSA-3j9g-mpfq-47pc, high/medium/medium/medium, @wbce-d9/api 12.5.11 / 12.7.0 / 12.0.22 / 12.6.1 / 12.0.21)**](alerts/2026-09-21-auth-method-precedence-http-verb-allowlists-and-acl-tiebreak-drift-ghsa.md)
- [**Psono coordinated wave: return_to_url is a redirect sink, custom URI schemes are not exclusive, and the Android credential provider is an unauthenticated intent handler (CVE-2026-147394/147395/147393/147391/147396/147388/147389/147390/147397, Psono CE & EE <=7.4.3, Android 1.6.1-3.3.4, extension 1.1.11-4.8.1)**](alerts/2026-09-16-zitadel-keycloak-nezha-identity-provider-authority-boundaries-ghsa.md)
- [**HTTPS-Upgrades race: Chrome's pending-entry check vs navigation-transition check mismatch lets a page force a plain-HTTP top-level navigation, reopening the downgrade attack HTTPS-First was meant to close (PortSwigger Research, Dec 8)**](methodology/https-upgrades-race-testing.md)
- [**Trail of Bits patching playbook: threat model -> reproduce -> regress -> review, 500+ merged fixes, 33,500 commits checked (Dec 8)**](methodology/agent-guided-fuzzing-campaigns.md)
- [**GitKraken Desktop core.fsmonitor command execution: repository-open reads .git/config and executes core.fsmonitor as a command with user privileges (GHSA-w35p-j6vm-whh5, CVE-2026-146836, high, GitKraken Desktop < 12.7.1)**](alerts/2026-05-11-sandbox-git-and-kubernetes-execution-boundary-batch-ghsa.md)
- [**Stormkit redirectsFile/headersFile path traversal: config field names a file the server parses and returns in the deployment manifest, ../ segments escape the intended root (GHSA-7x2q-475r-7vxc, CVE-2026-146835, medium, Stormkit < 2026.12.07.1)**](alerts/2026-05-06-file-upload-path-and-config-execution-boundary-batch-ghsa.md)
