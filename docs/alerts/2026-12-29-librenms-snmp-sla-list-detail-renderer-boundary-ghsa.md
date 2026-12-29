# LibreNMS wave (1 GHSA): device telemetry crosses into trusted dashboard HTML

A device-controlled label is not trusted dashboard markup. This finding gives bug hunters a reusable incomplete-fix workflow: follow one collected value into both a collection view and its detail view, then repeat across renderer branches.

## Confirmed boundary

[GHSA-c6fm-453r-fqww / CVE-2026-161964](https://github.com/librenms/librenms/security/advisories/GHSA-c6fm-453r-fqww) covers SNMP-derived SLA `tag` and `owner` fields rendered without escaping in a device's SLA list. The single-SLA view already escaped those fields, but linked list entries did not. The [upstream patch](https://github.com/librenms/librenms/commit/a9727a0c389bc25d98c31d6ac6924774dc393066) escapes the list components before link construction and removes the branch-specific fallback encoding.

The advisory identifies versions below 26.11.0 as affected and 26.11.0 as fixed. The reporter tested 26.10.2. Device configuration control, enabled SLA collection modules, and a viewer opening the affected tab are prerequisites; this is not an anonymous dashboard endpoint takeover. The reported impact is stored XSS. An inert HTML marker proves markup interpretation, not JavaScript execution or privileged action.

**Dates:** patch November 15, 2026; [26.11.0 release](https://github.com/librenms/librenms/releases/tag/26.11.0) November 16; upstream advisory December 9; global advisory ingestion December 29. The advisory's phrase "latest" describes its original test context, not the current release.

## Prerequisites and inputs

Use a disposable LibreNMS instance, an owned SNMP fixture, and a dedicated viewer. Do not alter a customer's monitored device or enable modules in a shared deployment for this check.

Record:

- Exact build, collector settings, device fixture, SLA type, and renderer route.
- Which actor controls the label and which actor views it.
- An ordinary text control and separate tag/owner markers.
- Both affected and fixed builds with equivalent fixture data.

A suitable marker is `<b data-skillz-marker="sla-label">SLA_CANARY</b>`. It has no event handler, script, external URL, or credential sink.

## Proposed lab replay

This is a validation plan, not an application exploit executed during this review.

1. **Establish collection separately.** Have the fixture supply an ordinary tag and owner. Verify the collector stores them and the intended list/detail pages display them. A missing marker is inconclusive if the collection path never ran.
2. **Change one source field.** Put the inert marker in the tag while leaving the owner ordinary, then reverse the pair. Use the fixture's normal data interface rather than editing database rows: a direct database edit does not prove the SNMP ingestion boundary.
3. **Compare consumers.** Open the SLA list and the selected SLA detail as the dedicated viewer. Save only the relevant response fragment and DOM subtree. Record whether the marker is a real `b` element or literal text.
4. **Compare renderer branches.** The reviewed source builds links for `jitter`, `icmpjitter`, `IcmpEcho`, `IcmpTimeStamp`, and `icmpAppl`; other types previously used an encoding fallback. Exercise a valid fixture from each reachable branch, with ordinary-data controls. Do not invent unsupported device types just to reach a branch.
5. **Repeat after the fix.** Preserve the same input bytes. Both views should retain the literal marker text without creating its element. Also verify ordinary labels are not double-escaped.
6. **Restore the fixture.** Replace markers with ordinary labels and confirm recollection. Delete only the disposable lab instance when finished.

### Evidence table

| Build | Source field | SLA type | Collection confirmed | View | Element or literal text |
|---|---|---|---|---|---|
| Affected | tag | valid linked type | yes/no | list | observed result |
| Affected | same tag | same type | yes/no | detail | observed result |
| Affected | owner | valid fallback type | yes/no | list | observed result |
| Fixed | same input | same type | yes/no | both | observed result |

Do not fill expected outcomes in as measured results. Preserve raw-input bytes alongside the fragment: screenshots alone cannot distinguish initial escaping, later reparsing, and double encoding.

## Operator generalization

- A corrected detail page does not establish a corrected list, chart label, tooltip, export, or search preview. Inventory consumers of the same stored field.
- Collector access and dashboard access are different trust domains. Ask who can write device metadata even when they cannot log in to the monitoring UI.
- Branch-specific encoding deserves a differential test. A link-producing branch can bypass escaping used by plain-text entries in the same loop.
- Stop at the harmless rendering boundary. Do not collect cookies, create administrators, alter alert transports, or execute commands to inflate impact.

## Review provenance

This update reviewed the primary advisory, exact patch, tagged 26.10.2/26.11.0 templates, Cisco collector source, and release metadata. Source assertions were exercised locally; no LibreNMS server, SNMP device, browser exploitation, or privileged action was run. Other device families mentioned by the reporter were not independently validated.
