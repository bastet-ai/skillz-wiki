---
title: "Novu/ntfy/Apollo/allauth wave: scoped-key tenant reads, NUL-byte ACL bypass, and session-hash drift"
---

# Novu/ntfy/Apollo/allauth wave (10 GHSAs): scoped-key tenant reads and NUL-byte ACL bypass

**Wave in one line:** environment-scoped API keys reading sibling-tenant workflows, a NUL-byte ACL bypass on a push gateway, scope-ignoring config tokens, and device-code session-hash drift.

A single 2026-12-23 GHSA publication batch covering API-key scoping, parser-level ACL evasion, and session-binding gaps across notification, push, and identity stacks.

| Leg | GHSA / CVE | Class | Fixed |
|---|---|---|---|
| Novu workflow read | [GHSA-f37j-mqhm-fvh9](https://github.com/advisories/GHSA-f37j-mqhm-fvh9) | cross-environment read | published 2026-12-23 |
| ntfy Matrix push | [GHSA-5g4r-4q32-jjhf](https://github.com/advisories/GHSA-5g4r-4q32-jjhf) / CVE-2026-158984 (5.3) | ACL bypass via NUL | 2.35.0 |
| PriceBuddy meta-extraction | [GHSA-ch6c-rcjc-h453](https://github.com/advisories/GHSA-ch6c-rcjc-h453) / CVE-2026-158991 (7.7) | SSRF via redirect/rebind | 1.1.2 |
| Apollo portal | [GHSA-f2w3-98xw-q665](https://github.com/advisories/GHSA-f2w3-98xw-q665) / CVE-2026-158981 (6.7) | token scope ignored | 3.1.1 |
| django-allauth device flow | [GHSA-3835-phvh-m8gc](https://github.com/advisories/GHSA-3835-phvh-m8gc) / CVE-2026-158982 (5.9) | session-hash not bound | 65.23.3 |
| apiDoc config load | [GHSA-rv67-4xm9-g9g9](https://github.com/advisories/GHSA-rv67-4xm9-g9g9) / CVE-2026-153826 | config-path code exec | published 2026-12-23 |
| HolyArrs torrent SSRF | [GHSA-gx25-fx4p-9m2g](https://github.com/advisories/GHSA-gx25-fx4p-9m2g) / CVE-2026-158956 (5.4) | internal fetch via AllowLocal | 1.3.20 |
| HolyArrs API-key 2FA | [GHSA-f52w-hvhc-4rw8](https://github.com/advisories/GHSA-f52w-hvhc-4rw8) / CVE-2026-158955 (4.7) | API key sets password/2FA | 1.3.20 |
| Pinry stored XSS | [GHSA-8cf6-xwm7-2p8h](https://github.com/advisories/GHSA-8cf6-xwm7-2p8h) / CVE-2026-158960 (7.3) | v-html attr escape | 2.1.17 |
| insights-core FUSE | [GHSA-2xw5-g425-f624](https://github.com/advisories/GHSA-2xw5-g425-f624) / CVE-2026-158641 (7.8) | FUSE exec-path ownership | published 2026-12-23 |

## Novu: environment-scoped keys read sibling environments

The workflow read path checks only that the target environment belongs to the caller's organization, not that it matches the key's own environment scope. A Development-scoped key can read a Production workflow by passing the production environment id. The integrations endpoints enforce the scope guard; the workflow read path does not.

**Operator check:** on any multi-environment platform, enumerate read endpoints with a low-scope key and vary the environment/tenant id parameter. Scope guards that exist on one route family but not a sibling are the defect.

## ntfy: NUL/invalid UTF-8 pushkeys strip past the ACL check

`/_matrix/push/v1/notify` ACL-checks the pushkey, then SQLite cache sanitization strips NUL bytes and invalid UTF-8 after the check, so the stored key differs from the checked key. Unauthenticated pushes land in ACL-protected topics.

**Operator check:** when an ACL runs before string normalization (trim, NUL-strip, UTF-8 sanitize, case-fold), send the denylist-shaped byte sequence and compare the checked value against the persisted value.

## Apollo apollo-portal: user access tokens ignore namespace scope

`UserTokenPermissionValidator` does not enforce the environment/namespace restrictions attached to user access tokens. A token limited to one namespace can delete other app namespaces via the appnamespaces endpoint or self-assign the app-wide Master role.

**Operator check:** for token-scoped config platforms, test the highest-value mutation reachable with the lowest-scope token, including role assignment endpoints.

## django-allauth: device authorization codes outlive password changes

The OpenID Connect device authorization grant does not bind confirmed device codes to the user's session auth hash. A device code confirmed before a password change or reset can still be exchanged for access and ID tokens after the change.

**Operator check:** verify that every code-to-token exchange path revalidates the session state that existed at confirmation time, not just at code issuance.

## PriceBuddy: meta-extraction SSRF with response-shape read-back

POST /api/meta-extraction fetches a caller-supplied URL without blocking redirect or DNS-rebind to loopback, internal services, or cloud metadata. Responses are readable via caller-supplied regex, xpath, or JSON scrape strategies, giving a read-back oracle.

**Operator check:** on URL-fetch features, test both the initial URL and the redirect/rebinding target; a response-transform parameter (regex/xpath/jsonpath) turns an SSRF into a data oracle.

## HolyArrs: downloader AllowLocal reuse and API-key 2FA takeover

Two legs: torrent links are fetched through the downloader's AllowLocal setting, so a manage_library user can reach internal services via POST /api/v1/downloaders/{id}/torrents; and admin-scoped API keys can hit the password and two-factor setup routes, setting a first password on a passwordless account or enrolling their own 2FA secret to lock out the owner.

**Operator check:** check whether non-browser credential routes (password set, 2FA enroll) accept API-key auth on platforms that also offer API access.

## apiDoc: config path runs arbitrary JavaScript

The configuration file is loaded with an unguarded require(), so a config path an attacker controls executes arbitrary JavaScript in the apidoc process.

**Operator check:** on any tool that loads user-influenced config through require/import, the config path itself is a code-execution surface.

## Pinry: v-html attribute escape gap

`niceLinks()` fails to escape double quotes in pin description URLs rendered with v-html. A stored URL breaks out of the href attribute to inject event handlers and steal viewer API tokens.

**Operator check:** template helpers that render URLs into HTML attributes need quote escaping independent of the surrounding sanitizer.

## insights-core: FUSE-controlled executable paths survive the ownership check

An incomplete fix for CVE-2026-85041: executable-path validation relies on file ownership and permissions that a user-controlled FUSE filesystem can manipulate, allowing root code execution during data collection.

**Operator check:** when a validator reads ownership/permissions from the filesystem, test whether the checked path can live on a mount the attacker controls.

## Reproduction notes

All items above are confirmed from the published GHSA records. No live targets were touched during this scan. CVSS scores are as published.
