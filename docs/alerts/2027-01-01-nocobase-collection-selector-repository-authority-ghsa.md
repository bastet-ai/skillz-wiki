# NocoBase wave (1 GHSA): collection selectors escape the authorized repository

**Wave in one line:** An authenticated request can name an allowed NocoBase resource while `targetCollection` or `values.__collection` redirects database work to another collection. Test the binding between the authorized route and the repository actually used, including inherited collections, association scope and batch side effects.

## Source and version boundaries

[GHSA-w4fp-8fph-xqfr / CVE-2026-163905](https://github.com/advisories/GHSA-w4fp-8fph-xqfr) reports unauthorized reads and admin-role assignment before **2.2.59**, including a self-sign-up path through `uiSchemaTemplates:get`. Those are advisory impact claims, not outcomes reproduced here.

The [upstream patch b5f353b](https://github.com/nocobase/nocobase/commit/b5f353b063741417f868fa45463c423d93c338b3) is dated **December 13, 2026**. The [2.2.59 release](https://github.com/nocobase/nocobase/releases/tag/v2.2.59) was published **December 14, 2026** and describes the inherited-record selection fix. The global advisory was published **January 1, 2027**. Global ingestion is not the fix date.

Reviewed tagged artifacts:

- [2.2.58 repository](https://github.com/nocobase/nocobase/blob/v2.2.58/packages/core/database/src/repository.ts): `find()` switches repositories using a caller-supplied target without a hierarchy check at that branch.
- [2.2.58 selector decorator](https://github.com/nocobase/nocobase/blob/v2.2.58/packages/core/database/src/decorators/target-collection-decorator.ts): a truthy body selector replaces the option selector.
- [2.2.59 selector resolver](https://github.com/nocobase/nocobase/blob/v2.2.59/packages/core/database/src/decorators/target-collection-decorator.ts): selection is restricted to the current collection or a registered descendant; conflicting selectors are rejected.
- [2.2.59 regression suite](https://github.com/nocobase/nocobase/blob/v2.2.59/packages/plugins/@nocobase/plugin-data-source-main/src/server/__tests__/http-api/target-collection.test.ts): covers invalid types, empty values, hierarchy direction, association ownership and validation before batch hooks.

The fixed tagged resolver, repository and regression file match the cited patch's corresponding files. A locally executed, isolated copy of the exact fixed resolver passed **18 synthetic hierarchy cases**; **11 static source assertions** also passed. This is not a full NocoBase installation, HTTP reproduction, database test or demonstration of privilege escalation.

## Prerequisites and inputs

Use an owned disposable NocoBase instance with a recorded build, plugin inventory and a patched comparison instance. Create:

- One low-privilege lab principal and an independent fixture administrator.
- An allowed resource with marker rows and an unrelated collection containing only synthetic markers.
- If supported, a parent, child, grandchild and sibling collection hierarchy. The upstream inheritance tests are PostgreSQL-gated.
- Two synthetic association owners, each with a distinct marker row.
- A denied database/write adapter or a rollback-only fixture for mutation checks, plus hook counters. External integrations must be disabled.

Record the principal's effective resource permissions before testing. Discover the actual action and parameter encoding from a legitimate lab request; do not assume a route is accessible merely because its plugin is installed.

## Authorized validation workflow

1. **Establish independent controls.** Capture a successful allowed-resource marker read and a denied direct read of the unrelated collection as the same principal. Without that denial, a retargeted success is not evidence of an authorization boundary crossing.
2. **Vary only the selector.** Replay the allowed request with the unrelated collection name in `targetCollection`. For a lab update action, separately test `values.__collection`, then both fields together. Capture the authorized resource and final repository name at a denied query sink. Never use system users, roles or credential collections as proof targets.
3. **Exercise the selector matrix.** Compare omitted, current, registered descendant, grandchild, ancestor, sibling, unrelated and unknown names. Test equal and conflicting selector pairs. Keep arrays, objects, empty strings and explicit null distinct from omitted values. A test client's query serialization may collapse null into an empty string; preserve raw transport evidence and test repository arguments separately.
4. **Preserve association ownership.** Through one synthetic owner's association resource, request that owner's child and the other owner's child using the same valid descendant selector. A permitted collection target must not discard the owner predicate. Observe both query constraints and returned marker presence, not status alone.
5. **Check batch preflight.** In a denied-write harness, place a valid row first and an invalid selector second. Require rejection before any update hook, notification or first-row mutation. Inspect retained canary state after the request; transaction rollback alone does not undo an external hook.
6. **Repeat against the fixed artifact.** Unknown, unrelated, ancestor, sibling and conflicting selections should fail with the resolver's `400` / `INVALID_TARGET_COLLECTION` contract where that path is reached. Ordinary requests and legitimate descendant selections must still work. Authentication denial at an earlier layer is a different control result.

For the upstream association fixture, the out-of-owner lookup returns HTTP 200 with null data. Do not require every protected miss to be 403, and do not treat a 200 response without the foreign marker as disclosure.

## Evidence and reporting

Keep one row per case:

```text
build | principal-role | route-resource | action | owner-marker
option-selector | body-selector | raw-encoding | final-repository
owner-predicate-present | status/error | marker-returned
hook-count | before/after-canary | fixed-control
```

Retain redacted raw requests, synthetic response markers, denied-sink traces and exact source identifiers. Do not retain bearer tokens or real user records. Report reads, writes and role escalation separately; a repository switch establishes neither successful mutation nor admin authority without evidence at the relevant sink.

**Reusable heuristic:** Recheck authorization whenever polymorphic type hints change the selected model after the route's permission decision. Audit all representations of that hint, legitimate hierarchy edges, association predicates and validation timing before batch side effects.
