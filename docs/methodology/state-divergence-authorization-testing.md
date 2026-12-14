---
title: State-divergence authorization testing
---

# State-divergence authorization testing

Use this workflow when an authorized review includes an authorization predicate that compares two quantities that can drift apart, a stored counter against a live balance, a cached copy against the source of truth, or a struct field against module state. The recurring bug is an **authorization check that is satisfiable from the attacker's default (empty, zero, or stale) state** because it reads a state field that the system never updates, or that is zero when the object is freshly created.

[Trail of Bits' Provenance Blockchain write-up](https://blog.trailofbits.com/2026/08/25/state-divergence-enables-unauthorized-access/) is the primary source for this method. In it, the Provenance marker module's `accountControlsAllSupply` read the *stored* `supply` field on the marker struct instead of the live circulating supply in the bank module. For non-fixed-supply markers the stored field was never written back after minting and stayed `0`, so the "caller controls 100% of supply" check reduced to `0 == 0` for any caller holding nothing, letting any user grant themselves `ACCESS_ADMIN` on 82 live mainnet markers and then mint or drain. The durable lesson is general: **an authorization predicate must never be true from the attacker's default state**, and a check of the form `balance == supply` hands access to everyone whenever `supply` can be zero (stale, or simply not-yet-funded).

!!! warning "Authorized, in-scope targets only"
    Run these checks against a lab fork, a pinned local deployment, or an explicitly authorized test chain with synthetic accounts and marker-only balances. Do not mint real tokens, drain real escrow, grant yourself admin on a live marker/account, or send value-moving transactions to a production chain. Use canary denominations and denied value sinks.

## What the bug looks like

The Provenance authorization was a three-branch OR:

```go
if !(caller.Equals(m.GetManager()) && m.GetStatus() == types.StatusFinalized) &&
    !m.AddressHasAccess(caller, types.Access_Admin) &&
    !k.accountControlsAllSupply(ctx, caller, m) {
    return fmt.Errorf("...not authorized...")
}
```

```go
func (k Keeper) accountControlsAllSupply(ctx sdk.Context, caller sdk.AccAddress, m types.MarkerAccountI) bool {
    balance := k.bankKeeper.GetBalance(ctx, caller, m.GetDenom())
    supply  := m.GetSupply()                 // ← stored field, always 0 for non-fixed markers
    return supply.Equal(sdk.NewCoin(m.GetDenom(), balance.Amount))
}
```

For a non-fixed marker activated at zero supply, `m.GetSupply()` is `0` and an attacker's balance is `0`, so `0 == 0 → true`. The check that should mean "you hold all the supply" instead means "you and the supply are both zero." The fix reads live supply from the bank module and adds an explicit **zero-guard** (if live supply is zero, return `false`), closing both the stale-state path and the not-yet-funded path.

## Required inputs

Collect before testing:

- the exact authorization predicate(s) and every source each operand is read from (which field, which module, which cache);
- which operands are *canonical live state* and which are *derived/copied fields* that may go stale;
- the object lifecycle states (created, funded, finalized, active, paused) and which state values each operand can take in each;
- whether the object's supply/balance/total can be zero, stale, or negative in any reachable state;
- the permission model (who may call the gated operation, what the OR-branches are);
- the live-vs-stored divergence: where each value is written and how often;
- affected and fixed builds/commits for negative controls.

Create a trust-boundary map:

| Input or actor | Boundary to verify | Recorder evidence |
| --- | --- | --- |
| authorization predicate | not satisfiable from the caller's default/empty state | predicate-evaluation table across states |
| stored counter vs live source | the two agree whenever the check is evaluated | before/after divergence trace |
| object lifecycle state | every reachable state is covered by the guard | state × operand matrix |
| zero / not-yet-funded object | check fails closed when the total is zero | zero-state negative control |
| OR-branch composition | no single branch is bypassable in isolation | per-branch reach table |

## Campaign 1: enumerate every authorization predicate

List every handler that gates a privileged operation (grant access, mint, withdraw, administer, delete, export, configure). For each, record:

- the exact comparison(s) and every operand;
- the data source of each operand (struct field, module query, cache, request input);
- which branches are OR-composed and whether any one is sufficient.

The target is a predicate whose operands can disagree or whose equality holds for the attacker's default state. A predicate that compares two caller-influenced or two caller-default values is the strongest signal.

## Campaign 2: divergence between stored and live state

For each predicate operand that is a *copied* value (a field on a struct, a cached total, a materialized count), determine whether the system writes it back when the source changes.

Replay, in a lab fork:

1. create the object in its fresh/empty state;
2. perform the operation that changes the source of truth (mint, transfer, add, fund);
3. read back both the copied field and the live source; record whether they match.

A positive is a measurable divergence: the source has advanced (e.g. circulating supply > 0) while the stored operand used by the authorization check remains at its old/default value. Prove it with synthetic canary balances only. **Do not mint real value.**

## Campaign 3: default-state and zero-state bypass

The most exploitable case is the predicate being true when the caller holds nothing.

For each predicate, evaluate it for a caller with the default/empty balance and record the result across object states:

| Object state | Stored operand | Live source | Caller balance | Predicate |
| --- | --- | --- | --- | --- |
| fresh, unfunded | 0 | 0 | 0 | must be **false** |
| funded (live > stored) | 0 | N > 0 | 0 | must be **false** |
| fully held by caller | N | N | N | expected true only here |
| caller holds all but source stale | 0 | N | N | must be **false** |

A positive is the predicate returning true in any row where the caller does **not** actually control the object's live state. The "fresh, unfunded" row is the critical one: even after reading live supply, a check of `balance == live_supply` still passes when both are zero, so the fix needs an explicit zero-guard (`live_supply == 0 → deny`). Verify the guard exists; its absence is a second, distinct finding.

## Campaign 4: OR-branch composition

When authorization is an OR of several conditions, test each branch in isolation from an attacker's default state:

- is any single branch satisfiable without holding the object or the expected role?
- does a stale/zero operand make the "100% control" branch trivially true?
- can the attacker arrange the inputs so that exactly one benign-looking branch (the balance check) does the authorizing?

Record the branch that authorizes and the state that makes it true. This is usually the cleanest reportable primitive: *branch K passes for a zero-balance caller in state S.*

## Campaign 5: property-based / fuzz the invariant

The Provenance team notes the invariant is easy to state: *the predicate returns true only when live supply is positive **and** the caller holds all of it.* Encode it as a property test or fuzz over random sequences of operations:

- create marker / account, mint, transfer, fund, drain, pause;
- after each step, assert the predicate is true **iff** (live_total > 0 AND caller_balance == live_total);
- assert the zero-guard denies when live_total == 0 regardless of balance.

```bash
# Foundry invariant pattern for a Cosmos-marker-style contract
forge test --match-test 'invariant_supplyControl' --fuzz-runs 10000
```

The fuzzer finds both the stale-state mode (funded object, stored operand still zero) and the unfunded mode (both zero) automatically, which is exactly why a property test would have caught this before launch.

## Evidence package

Retain:

- the authorization predicate source with line references and each operand's data source;
- the state × operand matrix showing where the operands diverge;
- the default-state / zero-state evaluation table with the bypass rows marked;
- the per-branch reach table showing which OR-branch authorizes from default state;
- a minimal reproducer (the two-transaction shape: one to gain the permission, one to act on it) and the fixed-build negative control;
- an explicit statement that no live token, escrow, or account was minted, drained, or granted admin.

## Reporting boundaries

Separate these claims:

1. a stored and live operand diverge after the source changes;
2. the authorization predicate is true from the caller's default/empty state;
3. the zero-state / not-yet-funded case is also bypassable (missing zero-guard);
4. a specific OR-branch authorizes a zero-balance caller in a named state;
5. actual value impact (mint or drain), which requires a separately proven reachable value path.

Do not infer live-chain compromise from a lab predicate result, and do not report a "100% control" check as broken merely because it is equality-based, the break is specifically that the compared quantity is stale or zero-by-default. State the object type, the exact operand sources, the reachable state, and the permission the bypass grants.

## Where this pattern recurs

The heuristic is not chain-specific. Look for the same shape anywhere an authorization check compares:

- a cached/materialized count to the live source (row counts, token totals, quota counters);
- a struct field that is set at creation and never updated to an evolving balance;
- a "you own the last item" / "you control 100%" check where the total can be zero or stale;
- a default-deny assumption that actually becomes default-allow because the measured quantity defaults to the attacker's value.

Any predicate that can be satisfied by an empty account, a freshly created object, or a value the system forgot to refresh is a state-divergence authorization bug.

## December 12 follow-up: Convex-helpers RLS default-deny bypass (GHSA-wpxp-gqx6-4p5w)

`convex-helpers/server/rowLevelSecurity` with `{ defaultPolicy: "deny" }` does not apply the default-deny policy to `db.get(id)` calls that omit the table name when the document belongs to a table with no entry in the rules object. The wrapped reader returned the document instead of `null`; the wrapped writer let `db.patch(id, ...)`, `db.replace(id, ...)` and `db.delete(id)` proceed on that document.

The defect is a **state-divergence authorization bug**: the RLS wrapper needs to know which table a document is in to check the policy. When `db.get` is called with only an ID, the wrapper infers the table by testing the ID against each table that has a rule. If the ID belongs to a table with no rule, that lookup returns nothing, and the wrapper skips the policy check entirely. The default-deny assumption becomes default-allow because the measured quantity (the table lookup) defaults to "no match" for rule-less tables.

Operator rules:

1. **Default-deny is only as strong as the lookup that enforces it.** Grep the RLS/policy wrapper for how it resolves the table/scope of a document from an ID alone. If the resolution can return "no match" and the wrapper treats "no match" as "no check needed," the default-deny is decorative.
2. **Test the rule-less table case explicitly.** Insert a document into a table with no RLS rules, then call `db.get(id)` / `db.patch(id, ...)` / `db.delete(id)` with only the ID. A positive is the document being returned/modified/deleted despite `defaultPolicy: "deny"`.
3. **The fix shape is explicit table-name passing.** `db.get("table", id)`, `db.patch("table", id, value)`, etc. The `@convex-dev/explicit-table-ids` ESLint rule flags calls that leave the table name off. Grep for `v.string()` or `v.any()` ID arguments that accept any table's ID.
4. **The same shape recurs in any policy wrapper that infers scope from an ID.** If the wrapper can't resolve the scope, it must fail closed (return null / deny), not fail open.

## December 12 follow-up: Convex-dev/auth verification-code brute force (GHSA-hmvv-g278-4x95)

`@convex-dev/auth` from 0.0.25 up to 0.0.96 contains an authentication weakness in email and phone verification codes. In affected configurations, an unauthenticated attacker can sign in as another user of the application by performing a brute-force attack. Full details and a proof of concept will be published 30 days after this advisory.

The defect is a **state-divergence authorization bug**: the verification code is a short, low-entropy credential that is not rate-limited or not bound to the session, so the attacker can brute-force it. The fix (0.0.98) adds rate limiting and session binding.

Operator rules:

1. **Verification codes are low-entropy credentials.** Grep the auth provider for the verification-code length, the rate-limiting policy, and whether the code is bound to the session. A 6-digit code with no rate limit is a brute-force target.
2. **The fix shape is rate limiting + session binding.** Grep for the rate-limit policy and the session binding. A code that is not bound to the session can be replayed across sessions.
3. **The impact is full account takeover.** The attacker can read and change everything the user can. The attacker can only reach accounts of the application they are attacking, not other Convex deployments.

## December 14 follow-up: Convex-dev/auth cross-table document modification via caller-controlled IDs (GHSA-579h-4cfp-fh53)

`@convex-dev/auth` before 0.0.96 lets an unauthenticated caller delete or modify a document in any table by ID. Convex IDs cannot be guessed, but they are often available within apps that query data (row lists, error strings, shared links), so an attacker who reads one document's ID can replay it against any table that accepts the same ID shape.

Operator rules:

1. **ID-only calls are cross-table probes.** Grep the auth/data layer for handlers that accept an ID without a table qualifier (`v.string()` or `v.any()` ID arguments). For each, replay the ID against every table the caller can reach; a positive is the document being modified/deleted despite the caller's role.
2. **The fix shape is explicit table-name passing or an ID-scoped wrapper.** The workaround replaces the `store` export with a wrapper that checks `normalizeId` against the expected table before delegating. Grep for `normalizeId`, `db.get(id)`, `db.patch(id, ...)`, `db.delete(id)` without a table name.
3. **The same shape recurs in any policy wrapper that infers scope from an ID.** If the wrapper cannot resolve the scope, it must fail closed (return null / deny), not fail open.

## December 14 follow-up: Convex-dev/auth phone sign-in account takeover + password brute force (GHSA-v5f6-vr9p-5pr6 + GHSA-8294-qrgq-r2pw)

`@convex-dev/auth` before 0.0.99 has two same-day account-takeover legs in the sign-in path:

- **Phone sign-in ATO (GHSA-v5f6-vr9p-5pr6, critical):** an unauthenticated attacker can sign in as another user of an app that configures a phone (SMS) sign-in provider. A variant lets the attacker add any phone number to their own account as verified without having access to that number. Convex rolled out a temporary server-side fix to cloud deployments (Free/Starter/Professional 2026-12-01, Business/Enterprise 2026-12-02), but self-hosted and local deployments are not protected until the package is updated to 0.0.99.
- **Password brute force (GHSA-8294-qrgq-r2pw, critical):** `@convex-dev/auth` up to 0.0.98 does not apply its failed sign-in rate limit to every path that checks a password. An unauthenticated attacker who knows the email of an account can guess its password without a limit, even when the account is locked after failed sign-ins. A correct guess signs the attacker in as that user.

Operator rules:

1. **Rate limits are per-path, not per-account.** Grep the auth provider for every code path that checks a password or a verification code (`signIn`, `verify`, `complete`, `check`). A rate limit applied only to the primary sign-in route leaves sibling paths unlimited.
2. **Phone sign-in is an identity-match boundary.** Grep for `type: "phone"` providers and the verification-code check. A phone provider that does not bind the code to the session or does not verify the code against the claimed number lets an attacker sign in as any user with a known phone number, or add any number to their own account as verified.
3. **The fix shape is 0.0.99.** Grep for the version pin and the rate-limit policy. The server-side cloud mitigation is best-effort and does not cover self-hosted or local deployments, so the package version is the only reliable check.
4. **The impact is full account takeover.** The attacker can read and change everything the user can. The attacker can only reach accounts of the application they are attacking, not other Convex deployments.
