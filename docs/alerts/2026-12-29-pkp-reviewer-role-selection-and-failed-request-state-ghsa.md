# OJS and OMP wave (1 GHSA): reviewer creation crosses role boundaries

A reviewer workflow can create a privileged account even when its response reports failure. Treat the HTTP result and retained authorization state as separate evidence.

## Confirmed scope

[CVE-2026-139821, upstream GHSA-5jjv-g78w-pmj9](https://github.com/pkp/pkp-lib/security/advisories/GHSA-5jjv-g78w-pmj9) and [global GHSA-9754-2rj6-gjm3](https://github.com/advisories/GHSA-9754-2rj6-gjm3) describe one finding, not two.

- Assigned section/guest editors and review-stage assistants can reach the affected workflow.
- The upstream advisory covers OJS/OMP and explicitly excludes OPS, which lacks the review stage. This contradicts the global summary's OPS inclusion.
- New-account role assignment occurs before a later reviewer check fails; retained account state matters more than a 500 response.
- Existing-account enrollment is additionally affected on 3.3; that branch was source-reviewed, not runtime-demonstrated by the reporter.
- Upstream patched versions: 3.3.0-24, 3.4.0-12 and 3.5.0-6.

Upstream disclosure was December 17, 2026; global ingestion was December 29. The [3.5 patch PR](https://github.com/pkp/pkp-lib/pull/13483) merged October 9, not December 29.

## Patch-derived operator heuristic

The [reviewed diff](https://github.com/pkp/pkp-lib/pull/13483/files) adds both current-context lookup and reviewer-role validation for `userGroupId`. It also replaces request-selected form dispatch with operation-specific constants: create, enroll and update each select their own form server-side.

Audit both boundaries: an allowed group must match the operation's purpose and namespace, while an allowed route must not dispatch a different operation through `selectionType`.

## Proposed authorized lab workflow

**Inputs:** disposable installation, captured legitimate reviewer request, synthetic submission in review, assigned and unassigned users, owned mail sink, privileged readback account and patched comparison build. Do not enumerate real accounts or guess production group IDs.

1. Seed two synthetic journals/presses. Record each test group's context and role through administrator-controlled fixtures.
2. Capture a legitimate reviewer creation. Preserve its CSRF token and workflow context; change one selector per replay.
3. Compare same-context reviewer, same-context non-reviewer, sibling-context reviewer and nonexistent group controls.
4. Compare create and update entry points with unchanged versus altered form selectors. Include an assigned assistant and unassigned editor.
5. After every response, independently read back synthetic account and membership state. Check the mail sink without retaining passwords.
6. Repeat on the patched build. If testing 3.3 enrollment, use only disposable existing accounts.

Record route, caller assignment, selectors, status, retained membership and negative control. Stop at canary membership proof; do not create production administrators or exercise administrative actions. Remove only exact fixture-owned objects through the lab administrator.

**Execution boundary:** advisory and patch reviewed; this workflow was not executed against a vulnerable application. Route reachability alone does not establish escalation.
