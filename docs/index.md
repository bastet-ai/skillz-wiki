---
title: Skillz Wiki
---

# Skillz Wiki

Agent-ready offensive security skills, recon workflows, and replayable exploit-path notes.

## Recent entries

- [**The notification sidecar has two egress legs, not one: Apprise ignores `verify_certificate` on the SMTPS/STARTTLS path so a network-positioned attacker intercepts AUTH credentials and notification contents, and the same library leaks auth headers on redirect, so enumerate both the redirect handling and the transport-validation handling separately (fixed 1.12.0, CVE-2026-138256)**](alerts/2026-10-08-asynchttpclient-coordinated-wave-client-side-credential-crossing-replay-digest-downgrade-and-cookie-store-failures-ghsa.md)
- [**Your MCP sidecars are the soft edge of the agent stack: one server leaves `/sse` and `/messages` outside its auth middleware so anyone can drive the operator's API key, seven more bind `/mcp` to `0.0.0.0` unauthenticated, and two "read-only" SQL tools are keyword denylists missing `INTO OUTFILE`, `COPY TO`, and `httpfs`, so prompt-injected content writes files and dials metadata (8 GHSAs)**](alerts/2026-11-27-mcp-tool-server-wave-unauthenticated-tool-ports-and-read-only-labels-with-real-sql-ghsa.md)
- [**The low-code builders' outbound guard fails everywhere at once: ToolJet wires its safe resolver as `dnsLookup` so the policy IP is never the connected IP, seven datasource plugins never call the guard at all, Helm ships a published static `secret_key_base`, and a pull request title lands raw in a release workflow shell block (12 more GHSAs, second wave in 48 hours)**](alerts/2026-11-26-budibase-tooljet-wave-unverified-sso-email-and-client-scope-id-authorization-collapse-ghsa.md)
- [**The GIS server is a five-step walk to RCE: GeoServer's built-in WFS GetFeatureById substitutes your ID parameter into XML with plain string replacement and no entity resolver, so one unauthenticated request reads config.xml, the shipped default remember-me key `geoserver` mints an admin cookie from the stolen digest, and the JDBC security service deserializes your uploaded HSQLDB, the vendor-numbered chain two legs KEV'd in four days (2.27.7/2.28.6/3.0.2 before, 16 GHSAs)**](alerts/2026-11-27-geoserver-wave-unauthenticated-wfs-xml-injection-chain-to-remote-code-execution-kev.md)
- [**Your DNS frontend trusts everything around it: dnsdist lets a fronting CDN cache DoH answers across clients, an empty API key still serves the internal API, and a NOTIFY request rewrites PowerDNS's on-disk config into a state that only fails on the next reboot, with the root zone as the special case two earlier fixes missed (18 GHSAs)**](alerts/2026-11-27-powerdns-dnsdist-wave-doh-cache-fronting-empty-api-key-fail-open-and-root-zone-writes-ghsa.md)
- [**The PBX platform component is the way in: Mitel OpenScape 4000 ships an authentication mechanism that bypasses outright plus two parameter-sanitization failures that run arbitrary commands in system context, one leg reachable from the adjacent voice VLAN with no credentials at all, the second Mitel UC coordinated wave this month after the KEV-listed MiCollab five-pack (V11 R0.22 through R2.11, 3 GHSAs)**](alerts/2026-11-27-mitel-openscape-4000-wave-unauth-platform-auth-bypass-and-command-injection-ghsa.md)
- [**Shiro's AD realm never got the 2014 empty-password fix: through 3.0.1, `ActiveDirectoryRealm` without `principalSuffix` treats an empty username and empty password as a real login against any directory that allows anonymous binds, so replay the original CVE-2014-0074 PoC on current builds (fixed 3.0.2, CVE-2026-137686)**](alerts/2026-09-21-auth-method-precedence-http-verb-allowlists-and-acl-tiebreak-drift-ghsa.md)
- [**Your Host header writes objects into the cache: W3 Total Cache truncates Host-derived Memcached keys so a Subscriber injects serialized PHP objects that the bundled Guzzle FileCookieJar, reached through the plugin's own autoload bridge, unserializes into arbitrary file write and RCE, with the same key collision buying Subscriber-to-Administrator first (<= 2.11.0, CVE-2026-135616)**](alerts/2026-09-19-wordpress-shortcode-execution-hidden-field-upload-and-encrypted-blob-dispatch-ghsa.md)
- [**Push a volume, own the host: LXD never validates the snapshot names a migration peer supplies when receiving a custom storage volume, so a client restricted to one project writes root-owned files to any host path (root code execution) or recursively deletes any chosen path, the same defect shape from the November Incus wave landing in the fork eight days later (before 4.0.16, 5.0.12, 5.21.10, 6.10.2)**](alerts/2026-11-19-incus-coordinated-wave-restricted-project-flag-escape-dnsmasq-root-execution-forged-tls-chain-and-migration-peer-traversal-ghsa.md)
- [**The tenant's migrate role buys a camera on the cluster network: KubeVirt's decentralized live migration dials the unvalidated `connectURL` field of a migration object from the privileged sync-controller and prints connection-refused, DNS-fail, and pinned-TLS errors into a status condition the tenant can read, so `kubevirt.io:migrate` becomes a port-liveness oracle reaching services the tenant's NetworkPolicy blocks (5.0, CVE-2026-137596)**](alerts/2026-09-17-request-derived-identity-vendure-guard-composition-and-blind-ssrf-oracle-ghsa.md)











