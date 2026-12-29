# Keycloak wave (4 GHSAs): client flow changes bypass user authentication

**Wave in one line:** Delegated client administration can cross into user authentication, resource-type names can collide with usernames, and already-granted scopes or substring comparisons can widen authorization.

## Evidence and limits

Reviewed December 29, 2026 against the four Red Hat public bug records and their initial comments, plus the corresponding GitHub global advisories. Red Hat's comments provide the prerequisites below. The retrieved records have unspecified versions and empty fixed-in fields; do not infer an affected release range or a patched version from this page. GitHub ingestion at 09:31 UTC is separate from the earlier vendor record creation times.

These are proposed authorized lab workflows, not locally executed exploit results. No authentication tokens, customer identities, or production configuration are needed in published evidence.

## Prerequisites and inputs

- An isolated Keycloak realm and a disposable client, with an operator who can restore configuration.
- Separate lab administrator, delegated client manager, resource owner, and recipient identities.
- Synthetic users, groups, scopes, and an application endpoint that returns only fixed permission markers.
- Record the exact build, enabled features, delegated roles, original flow bindings, resource IDs, and baseline policy decisions. Keep credentials and raw tokens out of the report.

## 1. Flow validation must survive an in-progress login

**CVE-2026-161444 / GHSA-fwg4-wq2x-x376.** Red Hat describes an attacker with `manage-clients` and `query-clients` starting a reset-credentials login that selects a username before verification. The browser flow override can then change to the built-in `clients` flow. Keycloak resolves the flow again on subsequent requests; client authentication can complete a session for the previously selected user without verifying that user's credentials. Enabled users are in scope; service accounts are excluded by the vendor description.

**Validation pattern:** treat the selected identity, authentication-flow type, and flow revision as separate state that must remain consistently bound.

1. Establish a normal reset flow for a disposable non-admin canary user and show that it requires verification.
2. In the lab only, compare unchanged bindings with a permitted browser-flow change between identity selection and completion. Use the Admin REST API as well as the UI when assessing whether the type check exists.
3. Record whether the override is rejected, whether the pending login is invalidated, and whether the resulting session identifies the canary without completing its verification step.
4. Stop at a harmless identity endpoint. Restore the original binding and invalidate the disposable sessions.

Do not use a real administrator as the target. A non-admin identity marker is sufficient to establish the authentication boundary; higher privilege is vendor-reported impact, not something to demonstrate against production.

## 2. Resource types and object names need different namespaces

**CVE-2026-161447 / GHSA-36c9-gmgp-jm6p.** This requires explicitly enabled experimental FGAP v2. A user named `users`, case-insensitively, can be resolved where the evaluator intended the `Users` resource type. Permissions associated with a group containing that account can contaminate type-wide evaluation. Red Hat identifies delegated group-member management as the escalation prerequisite.

**Lab decision table:** compare an ordinary username, `users`, and a case variant, each with the same synthetic group membership and delegated permissions. Check both a permitted action on the intended group and a harmless authorization decision for an unrelated canary user. Repeat with allow and deny policies only in a disposable realm; do not block live administrator operations.

Record the requested resource type, resolved object identifier, and effective permission. A surprising UI button alone is not proof of realm-wide authority.

## 3. Scope merging must re-evaluate the newly requested scope

**CVE-2026-161452 / GHSA-gpg7-jc68-2hq5.** A recipient already sharing one scope of a UMA resource can request an unauthorized scope that is merged into the granted entry without fresh policy evaluation. The vendor reports that an explicit deny can also be ignored and that the resulting Requesting Party Token can authorize the downstream application.

Use one synthetic resource with `canary-read` shared and `canary-write` denied. Compare requests for the granted scope, the denied scope alone, and their combination, with and without prior grants. Preserve only a redacted claim summary and the application's fixed allow/deny marker. A token being issued is not enough: distinguish token contents from the resource server's actual enforcement. Never exercise business mutations to prove a scope leak.

## 4. Policy membership requires exact identity matching

**CVE-2026-161472 / GHSA-jcrj-9p57-m455.** Red Hat attributes the defect to `String.contains` in `UserPolicyProvider` rather than exact matching. An authenticated client manager can construct a policy matching a portion of a target username or ID and inherit unintended rights.

Use synthetic users with deliberately overlapping names and separately record immutable IDs. Compare an exact match, a proper substring, and an unrelated string through the same policy path. Keep the evaluator input and resolved principal distinct in evidence; do not assume the human-readable name and immutable ID share matching semantics. Stop at a canary authorization decision.

## Reporting output

For each case retain: build and feature evidence, minimum caller permissions, synthetic fixture mapping, baseline and variant decisions, sanitized session or scope outcome, restoration confirmation, and a fixed-version negative control when a vendor-confirmed fix becomes available. Label untested downstream effects as vendor-reported or inferred, not reproduced.

The reusable hunting rule is to test changes across time and namespaces, not only isolated requests: a correct initial check does not prove that later flow selection, scope merging, or object resolution preserves it.

## Primary sources

- Flow override: [Red Hat bug 2607691](https://bugzilla.redhat.com/show_bug.cgi?id=2607691), [GHSA-fwg4-wq2x-x376](https://github.com/advisories/GHSA-fwg4-wq2x-x376).
- FGAP resource-type collision: [Red Hat bug 2607692](https://bugzilla.redhat.com/show_bug.cgi?id=2607692), [GHSA-36c9-gmgp-jm6p](https://github.com/advisories/GHSA-36c9-gmgp-jm6p).
- UMA scope merging: [Red Hat bug 2607695](https://bugzilla.redhat.com/show_bug.cgi?id=2607695), [GHSA-gpg7-jc68-2hq5](https://github.com/advisories/GHSA-gpg7-jc68-2hq5).
- Substring policy matching: [Red Hat bug 2607703](https://bugzilla.redhat.com/show_bug.cgi?id=2607703), [GHSA-jcrj-9p57-m455](https://github.com/advisories/GHSA-jcrj-9p57-m455).
