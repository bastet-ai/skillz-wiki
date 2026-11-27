---
title: "Mitel OpenScape 4000 wave (3 GHSAs): unauth access bypass plus system-context command injection"
---

# Mitel OpenScape 4000 wave (3 GHSAs): unauth access bypass plus system-context command injection

A November 27 06:31Z GitHub advisory wave landed three critical Mitel OpenScape 4000 legs, all in the **Platform component**, all with scope-changing CVSS vectors (`S:C`, `C:H/I:H/A:H`), two of them unauthenticated over the network. This is the second Mitel UC product to get a coordinated multi-leg wave this month after the **MiCollab five-pack that is already in CISA KEV** (CVE-2026-133324/133275/133311/133303/133323, KEV watch open on this repo since Nov 25). OpenScape 4000 is the same vendor's legacy-premises PBX line: the management plane speaks HTTP(S), the call plane speaks SIP/H.323, and both are routinely reachable past the LAN boundary because remote workers, branch sites, and vendor support contracts keep these boxes exposed.

**Wave in one line:** the PBX platform component ships an authentication mechanism that can be bypassed outright, and the same component has two parameter-sanitization failures that give arbitrary command execution in the system context, one of them reachable with no authentication and no user interaction at all.

## The legs

| Advisory | ID | Behavior |
| --- | --- | --- |
| [GHSA-hvf3-26xf-hfh8](https://github.com/advisories/GHSA-hvf3-26xf-hfh8) / CVE-2026-137724 | MTLVULN-1785 | **Improper authentication mechanisms** in the Platform component: unauthenticated attacker conducts an unauthorized access attack, obtains sensitive information, and gains unauthorized access to the system. `AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H`. |
| [GHSA-4g83-h7wv-jrf9](https://github.com/advisories/GHSA-4g83-h7wv-jrf9) / CVE-2026-137721 | MTLVULN-1786 | **Command injection** in the Platform component: insufficient parameter sanitization, arbitrary commands executed within the context of the system. `AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H`. |
| [GHSA-4mrf-9g4c-fgw6](https://github.com/advisories/GHSA-4mrf-9g4c-fgw6) / CVE-2026-137723 | MTLVULN-1793 | **Command injection**, same component and sink shape, attack vector **adjacent network** (`AV:A`): management/VLAN-adjacent reach suffices instead of routable reach. |

Bands (from the advisories, GHSA version fields are the vendor-advisory-empty fingerprint, so pin from Mitel release naming): OpenScape 4000 V11 R0.22 through V11 R2.11, and V10 R1.68 and earlier; OpenScape 4000 Manager V11 R0.22 through V11 R2.11 and V10 R1.34 through V10 R1.68. The Manager console shares the Platform component, so Manager exposure counts as PBX exposure.

## Why this is durable operator guidance, not an alert

1. **Voice/UC management planes are KEV-proven target class for this vendor.** The MiCollab five-pack went ITW and KEV'd within the November window (see the KEV page and the Nov 25/26 source-index watches). The operator rule from that wave holds: when a UC vendor ships a coordinated Platform-component wave (auth bypass + command injection pair), fingerprint exposure *now*, validate in lab or customer-approved scope, and treat KEV arrival as a schedule accelerator, not new information. Watch these three CVEs for KEV admission per the NetScaler 88779 <24h precedent for UC/perimeter products.
2. **The auth-bypass-then-cmdi pair is an exploit-chain shape worth pre-staging.** MTLVULN-1785 is the *unauthorized access* leg; the two command-injection legs are parameter sanitization failures. Before assuming the cmdi legs need credentials, build the (endpoint x auth-state x parameter) matrix on the Platform component's HTTP(S) management surface: which parameters are reachable in each authentication state, and does the bypass leg grant access to the parameter that feeds the injection sink. The `PR:N` on both cmdi vectors says the vendor itself rates them pre-auth.
3. **AV:N vs AV:A is a segmentation test, not noise.** The 1793 leg sits behind adjacent-network reach. On engagements with a voice VLAN, this leg says: pivot to the voice/management VLAN (the usual flat-trunk or reauth-vulnerability pivot) and the command-injection surface is reachable even where the routable interface is filtered. Inventory which OpenScape/Manager IPs answer on voice-VLAN vs corporate-VLAN vs WAN before deciding which legs apply.

## Validation workflow (lab or customer-approved scope only)

1. **Fingerprint and band.** Version strings on OpenScape 4000/Manager management pages, plus the V11 R2.x release naming, decide if you are in band. GHSA package fields are empty, so do not read "no version listed" as "unknown product"; the vendor advisory tokens (MTLVULN-1785/1786/1793) are the canonical join key for cross-referencing Mitel's own security advisories and any KEV follow-up.
2. **Route-family auth matrix on the Platform surface.** For every management endpoint family, record (unauthenticated, low-priv, admin) x (status, response-shape) for both the PBX and the Manager console. The 1785 leg means the *no-auth* column can yield real data where the vendor's model assumed a login gate; hunt the failure branch and the alternate entry points (Manager-console-proxied calls, appliance service endpoints) before theorizing around the login page.
3. **Parameter-sanitization battery only in lab.** Command-injection validation belongs on a lab OpenScape 4000 instance or a customer-approved test box: inert out-of-band markers (DNS/HTTP callbacks you own) against candidate parameters, never shell payloads against production PBXs. On production scope, stop at reachability plus auth-state evidence; the cmdi proof class here does not require touching the call plane.
4. **Exposure recon is the safe first move anywhere:** shodan/censys-style hunts for OpenScape Manager HTTP surfaces, internal-inventory checks for Manager consoles reachable from user VLANs, and an explicit check whether "vendor support access" keeps any of these boxes WAN-facing.

## Boundaries

- Do not run injection payloads against carrier or enterprise production PBXs; a downed PBX is a 911/outage incident.
- Keep call-plane fuzzing (SIP/H.323 parsers) in a lab; the durable legs here are on the Platform management surface.
- KEV-watch posture: monitor these CVEs plus the still-open MiCollab five-pack; a KEV entry converts this page's fingerprinting steps into priority recon, not payload development.

Same-wave tracked without publication: Webmin `save_log.cgi` unescaped log path (shared-hosting Webalizer module context) and mail-queue SVG XSS, Samba VLV NULL-deref worker disconnect, DB-GPT three-leg openapi authz thin cluster, BladeSymphony BS2500/BS500 missing-auth+DoS pack, and WP thin singles (see source-index narrative).
