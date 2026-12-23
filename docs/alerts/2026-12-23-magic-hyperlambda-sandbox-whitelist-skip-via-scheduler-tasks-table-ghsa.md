# Magic Hyperlambda sandbox whitelist skipped via scheduler tasks table (GHSA-pg4r-prxr-4vxr)

**Wave in one line:** Magic before 24.5.15 lets an authenticated user write a row into the scheduler's `tasks` table, which `Scheduler.ExecuteTaskAsync()` later evaluates with the Hyperlambda sandbox whitelist skipped, executing unrestricted Hyperlambda with server authority.

## The boundary

Magic's Hyperlambda sandbox enforces a whitelist of permitted functions. The whitelist is checked at call time. The scheduler path rewrites a stored task row and evaluates it later, on a code path that does not re-run the whitelist check. The write-time sink (database connect slot) and the eval-time sink (scheduler execution) are in different privilege contexts, and the policy check lives only in the second context's entry point, not in the execution itself.

## Operator rules

1. **Deferred execution is a separate trust boundary.** Any feature that stores code/config now and runs it later (scheduler, cron, webhook handlers, queued jobs, template rendering) must re-apply the policy check at eval time, not only at write time. Grep for "skip whitelist", "bypass policy", "trusted context" markers near execution loops.
2. **Write/eval privilege split:** when the write path and the eval path have different authorities, a low-privilege writer can plant payloads the high-privilege evaluator executes unchecked. Map every (writer role, evaluator role) pair on scheduled/queued features.
3. **Database-mediated code:** if a feature stores executable content in a table the evaluator trusts, test whether the writer role can reach that table through any secondary API (connect slots, import, sync) rather than only the primary editor.

## Validation boundary

Authorized lab Magic instance only; synthetic scheduler tasks; prove with a harmless canary function (e.g. a no-op or marker write) rather than arbitrary server-side effects; never execute destructive Hyperlambda against a production instance.

## Source

- [GitHub Advisory Database: Magic GHSA-pg4r-prxr-4vxr / CVE-2026-158714](https://github.com/advisories/GHSA-pg4r-prxr-4vxr), Hyperlambda sandbox whitelist skipped via scheduler tasks table.
