---
title: Skillz Wiki
---

# Skillz Wiki

Agent-ready offensive security skills, recon workflows, and replayable exploit-path notes.

## Recent entries

- [**The font loader leaks the privileged operator: Ghostscript's .putgstringcopy faults on untyped operands and hands your PostScript error handler the .forceput it used, so a minimal PDF walks past -dSAFER to code execution in every gs-delegating converter (high, gs < 10.08.0, second SAFER escape this quarter)**](alerts/2026-09-20-media-pipeline-edge-surfaces-filename-shellout-metadata-xxe-author-template-rce-ghsa.md)
- [**Your admin keyword has an accent: Nexter Blocks Pro blocks wp_capabilities by bytes but MySQL's collation reads the accented look-alike back as the real thing, so one anonymous registration POST makes you Administrator (critical, <= 5.0.10)**](alerts/2026-09-19-wordpress-alternate-surface-authz-drift-rest-ajax-import-wave-ghsa.md)
- [**No gate, one gate, wrong gate: SurrealDB's twelve execution surfaces each re-implemented PERMISSIONS, so JS bridges, /export, LIVE-query subqueries, FOR-shadowed $auth, and swallowed THROW errors each walked around the check their sibling had (17 GHSAs, fixed 4.0.0)**](alerts/2026-11-21-surrealdb-wave-permission-engine-boundary-bypasses-ghsa.md)
- [**The wire length is the memcpy bound: SOES EtherCAT slaves trusted every master-declared frame length, dispatched segment downloads on a bare command byte, and let SDO-written PDO mappings overrun fixed process-data buffers, so anyone on the plant segment corrupts slave memory (21 GHSAs, fixed 3.2.1)**](alerts/2026-11-21-soes-ethercat-slave-wave-master-declared-lengths-and-unguarded-command-dispatch-ghsa.md)
- [**Your form permission activates their plugins: Everest Forms hands any form-builder capability the plugin-activation API, so a delegated low-priv user boots any dormant installed plugin and inherits its admin-context activation hooks (high, <= 3.6.4)**](alerts/2026-09-19-wordpress-alternate-surface-authz-drift-rest-ajax-import-wave-ghsa.md)
- [**The URL path runs your code: Restrictions for BuddyPress splices the request URI into an eval'd double-quoted string, so a `{${...}}` path segment is unauthenticated one-GET RCE where WordPress slashing never applies (9.8, <= 1.5.4)**](alerts/2026-09-19-wordpress-shortcode-execution-hidden-field-upload-and-encrypted-blob-dispatch-ghsa.md)
- [**Your namespace name is a SQL LIKE pattern: Quay's robot-account list escaped nothing, so a self-created namespace with an underscore pulled other tenants' robot accounts and their decrypted tokens into your response (9.9, Red Hat Quay)**](alerts/2026-08-06-quay-mirror-vufind-handler-authority-boundaries-ghsa.md)
- [**Two routes, one RCE: AIT-GUI's query route left your bytes in a static temp file when its error path skipped cleanup, and the run route executes that file as Python because only its sibling got the containment check, unauthenticated (high, fixed 2.5.1)**](alerts/2026-09-21-auth-method-precedence-http-verb-allowlists-and-acl-tiebreak-drift-ghsa.md)
- [**The setup endpoint never closed: Budibase's one-time admin init reads "does a user exist" from a tenant namespace you choose in the request body, so any unused tenantId mints a fresh global admin on self-hosted single-tenant installs (high, <= 3.38.1)**](alerts/2026-06-22-budibase-gogs-skillctl-nuxt-automation-boundaries-ghsa.md)
- [**The image ID is a file path: MONAI Label's default-off auth plus an unvalidated `image` query parameter let anyone on the network write files anywhere the process can reach, agents weaponized it in September, and CISA still has not listed it (9.8, <= 0.8.5, ITW watch)**](alerts/2026-10-02-ai-serving-rag-stack-authz-and-path-wave-ghsa.md)





