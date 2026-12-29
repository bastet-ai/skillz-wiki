# Shuffle wave (1 GHSA): registration manufactures password-reset authority

**Wave in one line:** An organization administrator can add an existing foreign user to their organization through registration, then use that newly shared membership to satisfy the password-change handler's authorization check.

The durable bug-hunting pattern is **write the relationship, then consume it as proof of authority**. A tenant check can return the expected answer and still be unsafe when an earlier endpoint lets the caller manufacture the relationship being checked. Treat registration, invitations, organization switching, account recovery, and administrative password changes as one identity lifecycle, not independent endpoints.

## Sources and version boundaries

- [GHSA-r8wh-cqfw-m8mw / CVE-2026-66726](https://github.com/advisories/GHSA-r8wh-cqfw-m8mw) and the [VulnCheck reporter advisory](https://www.vulncheck.com/advisories/shuffle-through-2.3.0-cross-organization-account-takeover-via-user-registration-and-password-change) describe Shuffle through 2.3.0 and cross-organization account takeover by an authenticated organization administrator.
- The [registration fix, 1808e36](https://github.com/Shuffle/Shuffle/commit/1808e36a87bfbc7d7e20a84a1f9b4a618769eab2), changes `backend/go-app/main.go`; the [password-change fix, 887955d](https://github.com/Shuffle/shuffle-shared/commit/887955d7ec3421a78a77c1689231bc521eb4a2e6), changes `shared.go` in the separate shared library. Both commit records are dated **November 3, 2026**.
- The reporter references [v2.3.1-nightly-1796846153](https://github.com/Shuffle/Shuffle/releases/tag/v2.3.1-nightly-1796846153), whose release API reports **December 9, 2026** publication. The reporter advisory and global GHSA ingestion are dated **December 29, 2026**. These are different events, not a patch released on December 29.
- The [pre-fix registration source](https://github.com/Shuffle/Shuffle/blob/ad1e5c6e9e4eba756e0971dd56364cddbd09fc97/backend/go-app/main.go) and [pre-fix password-change source](https://github.com/Shuffle/shuffle-shared/blob/19a36d0034c2fee251450a48db4c5137f2cc8d34/shared.go) expose the relevant branches directly.

**Deployment qualification:** The inspected password-change implementation explicitly rejects changing another user's password when `project.Environment == "cloud"`. The source-supported chain is therefore the non-cloud/on-premises path. Do not generalize the reporter's installation-wide wording to the managed cloud deployment without independent route and environment evidence. Do not infer a stable fixed release beyond the referenced nightly or assume the main repository update also proves which shared-library revision a deployed binary contains.

## Preconditions and inputs

Use only an authorized, disposable Shuffle deployment with:

- Two synthetic organizations, `tenant-a` and `tenant-b`, and an administrator belonging only to `tenant-a`.
- A synthetic target account belonging only to `tenant-b`, with a known username and a test-only password. No real user accounts, workflows, integration credentials, or external actions.
- Readback access through the fixture owner or a database snapshot to inspect user membership independently of HTTP responses.
- Exact application and shared-library revisions, environment mode, authentication method, and organization role records.
- A resettable snapshot or denied persistence/authentication sinks for source-level testing. Password writes and session invalidation must never affect retained users.

This is not an unauthenticated registration takeover claim: once users exist, the inspected registration handler requires the caller's `admin` role. The cross-tenant defect follows that gate.

## Boundary 1: duplicate registration becomes an identity-link write

In the vulnerable `handleRegister()` implementation:

1. The caller passes authentication and the existing-installation administrator check.
2. `createNewUser()` reports that the supplied username already exists.
3. The duplicate-user branch retrieves that existing account and appends the caller's current organization to `newUser.Orgs`.
4. `SetUser()` persists the membership without establishing that the caller may manage the target's existing organizations.

The operation named registration is therefore also an account-linking operation. A failed create can enter a successful relationship-mutation branch. Capture retained membership, not just the registration response, and distinguish a newly created account from an existing identity being attached.

The fix requires exactly one matching user and introduces `canAdd`: an account with no organizations is treated separately; otherwise, the caller must be an administrator in at least one of the target's existing organizations before adding it. This is a source-observed policy, not proof that every orphan-account enrollment policy is appropriate for every installation.

## Boundary 2: mutable membership becomes password-reset authority

In the vulnerable `HandlePasswordChange()` implementation, the other-user branch accepts either:

- Equality between the caller's active organization and the target's active organization; or
- The caller's active organization appearing anywhere in the target's organization list.

The current-password comparison occurs in the self-change branch, not the other-user branch. Registration has just made the second membership condition true, so the chain can authorize a foreign password replacement without knowing that target's current password. The subsequent write clears the target's session as well as replacing its password.

The password-change fix adds an explicit non-cloud administrator gate for other-user changes. It then requires a non-empty target organization list and verifies the caller's administrator membership against **every** listed organization. Registration's repaired condition is **any existing organization**, while password replacement's repaired condition is **all listed organizations**. Preserve that quantifier distinction in testing instead of summarizing both fixes as a generic tenant check.

## Proposed canary validation workflow

These are lab replay steps, not a claim that an exploit was executed for this page.

| Fixture/action | Evidence to collect | Boundary being tested |
|---|---|---|
| `tenant-a` administrator, untouched `tenant-b` target | Target membership and a denied foreign password-change decision before linking | Negative baseline |
| Duplicate registration naming only the synthetic target | HTTP outcome plus independent membership before/after | Whether registration can create authority-bearing links |
| Re-evaluate the password-change decision after that link | Denied-write recorder showing the selected target and authorization result | Whether one endpoint consumes another endpoint's unsafe state |
| Caller administers only one of two target organizations | Per-organization role decisions | Any-versus-all scope aggregation |
| Caller administers every target organization | Authorized decision against a disposable target or mocked write | Positive control for the repaired policy |
| Same user, different username case or surrounding whitespace | Which branch is selected and whether current-password verification is reached | Self-versus-other identity normalization |
| Cloud versus non-cloud mode | Route destination and gate result, no credential changes | Deployment qualification |

Recommended execution sequence:

1. Snapshot fixture membership, role records, and target session state using synthetic identifiers.
2. Run the baseline password-change authorization path with persistence denied. Do not treat password-strength rejection as an authorization denial.
3. Exercise `POST /api/v1/users/register` only in the disposable fixture, or record the attempted `SetUser()` mutation without committing it.
4. Read back the target's membership independently. Reconstruct that exact state in the denied-write harness if persistence was intercepted.
5. Re-evaluate `POST /api/v1/users/passwordchange` with the same caller and target. Stop at the authorization/persistence boundary; a production password reset is unnecessary proof.
6. Repeat on the repaired application and shared-library revisions, including partially repaired combinations. A denial at registration does not establish that the password-change sink has the repaired policy.
7. Restore the snapshot and confirm membership and session state match the original fixture. Never run workflows or inspect target integration secrets to demonstrate account impact.

## Evidence and reporting

Record application/shared-library revisions separately, deployment mode, caller role, synthetic target organization set, registration mutation, and password-change authorization decision. Redact authorization headers, passwords, session identifiers, and complete user objects.

A useful finding explains the **relationship provenance**: the downstream membership predicate was satisfied by state that the same caller could write through another route. Report the chain and both independent checks; do not call an isolated registration response account takeover without showing retained membership and downstream authority.

**Verification performed for this page:** Primary reporter material, both exact patches, their parent sources, and release metadata were retrieved and inspected. Local source assertions and an isolated synthetic policy model were checked. No vulnerable Shuffle service, HTTP takeover, real password mutation, session capture, or workflow execution was performed. The model verifies only the described decision logic, not deployment exploitability.
