# Jpom wave (1 GHSA): file-existence checks disclose cross-workspace download authority

A content digest identifies bytes, not the workspace allowed to retrieve them. In Jpom, a logged-in caller could supply a known file MD5 to an existence helper and receive another workspace's file metadata, including a trigger token. The reported chain then uses that bearer capability on an anonymous download route. This makes upload preflight and deduplication helpers useful authorization-review targets, not merely informational APIs.

## Scope and source confidence

- **Finding:** [GHSA-q7p9-p2m5-fg8f / CVE-2026-163579](https://github.com/advisories/GHSA-q7p9-p2m5-fg8f), reported for Jpom before 2.11.17.
- **Prerequisites:** an authorized lab, an authenticated account in workspace A, a separate workspace B, and the digest of a synthetic file deliberately placed in B. No digest guessing or collision generation is needed.
- **Timing:** the [upstream fix](https://github.com/dromara/Jpom/commit/9484c958e836899b3d1b0d83cc60c6aac821babd) is dated December 9, 2026. December 31 is global advisory ingestion, not the patch date.
- **Evidence level:** patch and regression-source review. The workflow below is proposed; no vulnerable Jpom instance, anonymous file download, or application exploit was executed for this page.

## Boundary to trace

The affected helper is `GET /file-storage/has-file`, with `fileSumMd5` as its selector. The old implementation used the request-independent `getByKey(fileSumMd5)` and returned the resulting file model. The advisory describes the `LIST` permission path skipping workspace checks, so authentication did not imply ownership of the selected record.

The [fixed controller](https://github.com/dromara/Jpom/blob/9484c958e836899b3d1b0d83cc60c6aac821babd/modules/server/src/main/java/org/dromara/jpom/func/files/controller/FileStorageController.java) passes the request into the lookup and strips `triggerToken` from visible metadata. An out-of-workspace duplicate falls back to a reduced marker. Token-bearing download links are instead issued through the separate `trigger-url` route, classified as `EDIT` and using a scoped lookup.

The advisory identifies `/api/file-storage/download/{id}/{token}` as the anonymous consumption route. A leaked token therefore changes this from a metadata-only issue into a potential cross-workspace file read. Prove those stages separately; do not infer retrieval from a JSON response alone.

## Canary-only replay plan

1. **Create fixtures.** Use disposable A and B accounts. Seed four states: A-owned file, B-owned file, deliberately GLOBAL file, and an absent digest. Put a unique non-sensitive marker in each file and retain its exact digest and ownership assignment.
2. **Establish baseline permissions.** Confirm A cannot list or normally download B's fixture. Record effective workspace and role, not just the selected workspace shown by the UI.
3. **Compare existence responses.** As A, query each exact fixture digest. Record only field presence for `id`, `duplicated`, `workspaceId`, `name`, `path`, `description`, and `triggerToken`. Keep any capability value out of screenshots and reports.
4. **Prove consumption only when approved.** If the vulnerable lab discloses B's capability, use it solely for that synthetic B file on the documented download route. Confirm returned bytes match the marker. Never substitute another file ID, enumerate digests, or retrieve deployment artifacts.
5. **Exercise the intended issuing route.** Compare A-owned versus B-owned objects at `trigger-url` under an appropriate disposable role. Stop before token rotation or other state-changing options. This tests whether capability issuance remains independently scoped.
6. **Repeat on the fixed build.** Preserve GLOBAL visibility and distinguish a duplicate marker from full foreign metadata. A successful HTTP status is not, by itself, a failed authorization control.

## Expected fixed-state distinctions

The [upstream regression suite](https://github.com/dromara/Jpom/blob/9484c958e836899b3d1b0d83cc60c6aac821babd/modules/server/src/test/java/org/dromara/jpom/func/files/controller/FileStorageControllerHasFileScopeTest.java) specifies:

| Fixture | Expected helper response |
| --- | --- |
| Other workspace | ID plus `duplicated: true`, without foreign metadata or token |
| Current workspace | Metadata retained, token removed |
| GLOBAL | Shared metadata retained, token removed |
| Absent content | Null data |

These are mocked controller tests, not proof of deployed middleware or database isolation. The fixed behavior intentionally retains cross-workspace duplicate existence information. Do not call that a recurrence of the token disclosure without a separate security requirement and demonstrated impact.

## Reporting heuristic

Separate **identifier knowledge**, **metadata visibility**, **capability issuance**, and **capability redemption**. Record route, role, workspace, build, fixture ownership, response field names, and synthetic-byte equality at each step. Review sibling preflight, alias, upload and download helpers for the same scope tuple; do not assume a list-page permission check covers them.

The durable finding is not that MD5 is secret or cryptographically broken. It is that a globally addressed content record was returned with authority that should have required workspace-scoped access.
