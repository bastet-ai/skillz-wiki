# FastSchema wave (2 GHSAs): wildcard permissions escape schema boundaries

**Wave in one line:** test both the resource-name grammar and the precedence of overlapping permissions; a correct match is not necessarily the permission that wins.

This is a source-reviewed, proposed lab workflow, not a claim of locally reproduced exploitation. The upstream advisories were published December 24, 2026; the CVE-linked global entries appeared December 26 UTC, December 25 Pacific time.

## Confirmed boundaries and sources

- **CVE-2026-160097 / [GHSA-w464-9cqp-c333](https://github.com/advisories/GHSA-w464-9cqp-c333):** [upstream GHSA-r7p4-xhvr-w5rw](https://github.com/fastschema/fastschema/security/advisories/GHSA-r7p4-xhvr-w5rw) identifies versions 0.3.0 through 0.15.1. A grant for `api.content.exam.*` also reaches the similarly named `exam_answer` schema. The [boundary fix a1d776f](https://github.com/fastschema/fastschema/commit/a1d776f0dcf387264dab1586105735f9f0c6ef1b) changes the matcher.
- **CVE-2026-160098 / [GHSA-8fxx-5j5g-gppv](https://github.com/advisories/GHSA-8fxx-5j5g-gppv):** [upstream GHSA-x363-22x4-99h8](https://github.com/fastschema/fastschema/security/advisories/GHSA-x363-22x4-99h8) identifies versions through 0.15.1. A broad allow can override a narrower deny when encountered first in database order. The [precedence fix d98a885](https://github.com/fastschema/fastschema/commit/d98a885145546ba879c6446ff8d0d0b2415f055a) selects exact matches or the longest matching permission within a role and adds a regression test.

Both upstream advisories identify 0.15.2 as patched. Their severity ratings differ from the later global entries; preserve source attribution rather than treating a score as proof of impact.

## Prerequisites and inputs

Use an isolated 0.15.1 instance and a separate 0.15.2 negative control, disposable role fixtures, synthetic schemas, and marker-only records. Record the actual resource identifiers registered by the build; do not invent HTTP paths from dotted permission names.

Use one role per test identity initially. The source's multi-role authorization loop has separate semantics; do not describe these findings as a universal deny-overrides policy across roles.

## Proposed replay 1: a prefix is not a resource segment

1. Seed `exam`, `exam_answer`, and `unrelated` schemas with distinct, non-sensitive marker records.
2. Grant only `api.content.exam.*` to the test role.
3. Through the deployment's registered content routes, request the harmless list operation for each schema using the same identity.
4. Compare an allowed descendant, the sibling-prefix schema, and the unrelated negative control. Repeat with explicit action grants instead of the wildcard.
5. Repeat on the patched build. Capture authorization decisions and marker visibility, not production content.

**Reporting heuristic:** isolate the separator boundary. A permission should not silently expand merely because another schema's name shares its prefix.

## Proposed replay 2: permute storage order, preserve policy meaning

Use a second fixture containing a broad allow and a narrower deny in the same role. Query only a synthetic denied resource.

| Fixture | Expected policy result | Evidence to capture |
| --- | --- | --- |
| Broad allow inserted before narrow deny | Denied | Stored order, selected permission, HTTP result |
| Same permissions inserted in reverse order | Denied | Whether the decision changes |
| Explicit resource permission plus overlapping wildcard | Explicit resource governs | Exact-match selection |
| Patched build, both insertion orders | Stable result | Fixed-version negative control |

Inspect persisted order and reload behavior rather than assuming insertion order equals evaluation order. Avoid production role edits or cache resets. Keep all writes inside disposable fixtures.

## Evidence and stop conditions

Record build, role ID, resource, permission list, evaluated order, selected rule, response status, and canary presence. Separate matcher acceptance, authorization, and returned data in the report. These workflows deliberately stop at read-only marker access; no account takeover, privileged mutation, database extraction, or live policy changes are needed.
