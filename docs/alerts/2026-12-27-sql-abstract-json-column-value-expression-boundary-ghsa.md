# SQL::Abstract wave (1 GHSA): JSON column values become SQL expressions

A parameterized query builder can still interpret a JSON object as query syntax before binding happens. For authorized Perl application testing, trace decoded column values into SQL::Abstract and compare generated SQL plus bind values, not just whether the application uses placeholders.

## Source-confirmed boundary

[GHSA-wmjv-ghx2-7ch5 / CVE-2026-159183](https://github.com/advisories/GHSA-wmjv-ghx2-7ch5) describes hashref column values expanding into expressions in `insert()` and `update()`. The advisory identifies affected `update()` behavior from 1.69, additional paths from 1.90_01, and a fix in 2.000004. Its structured package/version fields are empty; use the description and upstream changes, not an invented package range.

The [upstream fix](https://github.com/dbsrgits/sql-abstract/commit/538f23c6ea8d60e9799b9526c59257f344fa12f2), committed December 22, 2026, makes column hashrefs bind values by default. `hashref_expressions` restores expression handling. The [regression suite](https://github.com/dbsrgits/sql-abstract/blob/538f23c6ea8d60e9799b9526c59257f344fa12f2/t/29hash_values_bound.t) covers ordinary writes, statement forms, value helpers and plugin paths. Global advisory ingestion on December 28 UTC is not the patch date.

The [upstream security policy](https://github.com/dbsrgits/sql-abstract/blob/538f23c6ea8d60e9799b9526c59257f344fa12f2/SECURITY.md) distinguishes column data from intentional query syntax. Do not generalize this change to arbitrary `WHERE` structures or to DBIx::Class, whose dependency lineage differs.

## Prerequisites and inputs

- Written scope for the application or a disposable local clone.
- Exact dependency version and constructor options, including wrappers that enable expression compatibility.
- One synthetic row and a string-like field controlled through a JSON request.
- A recorder immediately before database execution that captures SQL and binds separately and denies execution.
- Separate fixtures for ordinary writes, statement-form writes, bulk rows, and installed plugins actually reached by the application.

## Proposed canary workflow

These steps are a source-derived test plan, not a claim that a vulnerable application was executed during publication.

1. Trace the JSON decoder to the builder. Determine whether the same property can remain a scalar, object, array or null. A rejected object is a useful negative control.
2. Record a scalar marker baseline. Keep authentication, route, row selector and all unrelated fields constant.
3. In the execution-denied harness, replace only that column value with an inert expression-shaped object:

   ```json
   {"name":{"-literal":["'SKILLZ_COLUMN_CANARY'"]}}
   ```

4. Inspect the recorder. Is the canary retained inside one bind value, rejected, or moved into SQL text? Do not treat a generic error or changed HTTP status as SQL injection evidence.
5. Repeat against each reachable write variant and a fixed-version default instance. Compare compatibility mode separately; a version check alone does not describe its configuration.
6. Stop at compilation evidence. If database validation is separately authorized, use a scratch database with marker-only rows and rollback. Never select credentials, modify privileges or touch another tenant's records.

## Evidence and reporting

Keep the minimal request-shape difference, decoder output type, constructor options, dependency version, generated SQL, bind list and fixed-version control. Redact real values from query logs.

Report expression interpretation independently from impact: generated SQL demonstrates the builder boundary; application exploitability still depends on accepted input shapes, reachable operations and database permissions. A driver rejecting a hashref on the fixed path is not proof that expression expansion remains.

**Reusable heuristic:** audit the boundary between untrusted data structures and a query builder's expression language. Binding performed after expression expansion cannot recover the original data-only contract.
