# Mongoose `sanitizeFilter` NoSQL-boundary bypass

**Signal:** The **2026-05-11 10:15 UTC** advisory scan found [GHSA-wpg9-53fq-2r8h](https://github.com/advisories/GHSA-wpg9-53fq-2r8h) / CVE-2026-42334: Mongoose did not recursively sanitize `$nor` clauses when `sanitizeFilter` was enabled.

## Advisory summary

Mongoose `sanitizeFilter` is meant to wrap query operators in `$eq` so user-controlled filters cannot smuggle selectors such as `$ne`, `$gt`, or `$regex` into application queries. The fixed advisory notes that affected releases skipped recursive sanitization for `$nor`. Because `$nor` accepts an array like `$and` and `$or`, malicious operators could survive inside `$nor` filters when an application passed raw request-controlled objects into query methods.

Affected npm `mongoose` ranges:

- `< 6.13.9`
- `>= 7.0.0, <= 7.8.8`
- `>= 8.0.0, <= 8.22.0`
- `>= 9.0.0, <= 9.1.5`

Fixed releases are `6.13.9`, `7.8.9`, `8.22.1`, and `9.1.6`.

## Why this matters

`sanitizeFilter` is a guardrail, not a schema. It reduces accidental operator injection, but it should not be the only boundary between HTTP JSON and database query grammar. The risky pattern is direct filter handoff, for example `Model.findOne(req.body)`, especially in login, lookup, search, tenant-scoped list, or admin-filter endpoints.

The safer pattern builds the query from explicit fields, for example `Model.findOne({ user: req.body.user, pwd: req.body.pwd })`, then validates types and allowed operators before the query reaches Mongoose.

## Triage

1. Patch `mongoose` to the fixed release for the deployed major line: `6.13.9`, `7.8.9`, `8.22.1`, or `9.1.6`.
2. Search code for `sanitizeFilter`, `mongoose.set('sanitizeFilter'`, and request-body filter handoff patterns such as `find(req.body)`, `findOne(req.body)`, `findOneAndUpdate(req.body`, `countDocuments(req.body)`, and helper wrappers around those calls.
3. Prioritize endpoints where a NoSQL selector bypass changes security decisions: authentication, password reset, API-token lookup, account lookup, tenant selection, role/admin filtering, and object ownership checks.
4. Review access logs and application telemetry for `$nor`, `$ne`, `$gt`, `$regex`, `$where`, or nested dollar-prefixed keys in JSON request bodies or query-string filter parameters.
5. If authentication or authorization filters accepted raw request objects, invalidate active sessions or tokens for affected tenants/users after patching and log review.

## Durable controls

- Treat MongoDB operators as query-language syntax. Only allow them through explicit server-owned filter builders.
- Validate request bodies with a schema library before constructing database filters; reject unknown keys and dollar-prefixed keys by default.
- Use field allowlists for user-search and admin-filter APIs. Map public filter names to internal database fields instead of accepting arbitrary object trees.
- Keep `sanitizeFilter` enabled as defense-in-depth, but do not rely on it as the primary NoSQL-injection control.
- Add regression tests with nested `$nor` payloads containing `$ne`, `$gt`, and `$regex` under each endpoint that accepts structured filters.

## References

- [GitHub Advisory GHSA-wpg9-53fq-2r8h](https://github.com/advisories/GHSA-wpg9-53fq-2r8h)
- [Mongoose `sanitizeFilter` documentation](https://mongoosejs.com/docs/api/mongoose.html#Mongoose.prototype.sanitizeFilter())
- [Original Mongoose sanitizeFilter background](https://thecodebarbarian.com/whats-new-in-mongoose-6-sanitizefilter.html)

## December 3 follow-up: Mongoose plain objects with a forged `_bsontype` bypass ObjectId and String casting (GHSA-rxm2-55pg-68q6 / CVE-2026-142608, low)

From 6.3.5-6.13.12, Mongoose 6 decides whether a value is a BSON type by checking only its `_bsontype` property. A plain object such as `{"_bsontype":"ObjectID","id":""}` therefore passes the ObjectId cast. bson 4.x then writes no id bytes but still advances 12 bytes in its serialization buffer, so the value sent to MongoDB is whatever the previous command left at that offset. Request bodies, cookies and Express 4 query strings can all produce such an object. `sanitizeFilter` doesn't catch it because it has no `$` keys.

Three problems result:

1. **Queries by id replay another request's id.** `findById(forged)` sends the `_id` from the last command with the same layout, such as another request's `findById` on the same collection. Likewise, `findByIdAndDelete(forged)` and `findByIdAndUpdate(forged)` act on the document another request just modified with `findOneAndUpdate`. This works with `sanitizeFilter` on.
2. **Stored ObjectIds leak command bytes.** `create()`, `$set` and other writes store 12 bytes of earlier commands, such as filter values and updated fields. Anyone who can read the stored document can recover the bytes of the previous command.
3. **String casting is bypassed the same way.** A plain object with `{"_bsontype":"String","value":"..."}` passes the String cast and the value is written as-is.

Durable axis for this page's NoSQL-boundary family: **the `_bsontype` property is a trust boundary that is not validated against the actual BSON structure.** The fix (6.13.13) checks the actual BSON structure, not just the `_bsontype` property. Audit rule: on any Mongoose app that accepts `_bsontype`-shaped objects from request bodies, cookies, or query strings, test the forged-`_bsontype` shape and confirm the query/write does not replay or leak bytes from a previous command. The decision table is: `_bsontype` present + actual BSON structure absent = plain object passes (vulnerable); `_bsontype` present + actual BSON structure present = correct cast (correct).

Validation boundary: lab Mongoose app, synthetic ObjectId; never read production data.

## December 4 follow-up: Mongoose `sanitizeFilter` refuses only four top-level operators, internal `$_internalSchemaXor`/`$_internalSchemaCond` sub-filters slip past (GHSA-25v4-hrwm-qj9f / CVE-2026-142595, medium, Mongoose < 6.13.13 / 7.8.14 / 8.24.10 / 9.12.2)

Mongoose's `sanitizeFilter` option is meant to block query selector injection. Before this fix, it only refused four top-level operators by name: `$jsonSchema`, `$where`, `$expr` and `$text`. Any other top-level `$` operator was passed to MongoDB unchanged. That includes undocumented internal operators like `$_internalSchemaXor` and `$_internalSchemaCond`, which take sub-filters, and `sanitizeFilter` never inspected those sub-filters. An attacker who controls the keys of a query filter could use them to slip arbitrary query selectors like `$ne` or `$regex` past `sanitizeFilter`.

With `sanitizeFilter` enabled, Mongoose: wraps any object value containing `$` keys in `$eq`, so `{ password: { $ne: null } }` becomes `{ password: { $eq: { $ne: null } } }`; recurses into `$and`, `$or` and `$nor`; throws on `$jsonSchema`, `$where`, `$expr` and `$text` unless the value is wrapped in `mongoose.trusted()`. Every other top-level key starting with `$` was left alone. MongoDB accepts several internal match expressions at the top level that contain nested filters, for example `$_internalSchemaXor: [filter1, filter2]` and `$_internalSchemaCond: [ifFilter, thenFilter, elseFilter]`. Because `sanitizeFilter` doesn't recurse into these, the nested filters can contain any query selector.

The fix makes `sanitizeFilter` refuse every top-level key that starts with `$`, except `$and`, `$or` and `$nor`, which it recurses into, and values wrapped in `mongoose.trusted()`. Nested `$and`/`$or`/`$nor` filters are checked the same way. This also means `sanitizeFilter` now refuses `$comment` (a user-supplied comment ends up in MongoDB's profiler and logs; use `Query.prototype.comment()` instead), `$sampleRate`, `$alwaysTrue`, `$alwaysFalse`, and top-level `$ref`/`$id`/`$db`.

Operator rules:

1. **The four-operator allowlist is a denylist of the wrong shape.** `sanitizeFilter` is a guardrail, not a schema; the four named operators are the only ones it refuses, so any other top-level `$` key is passed through. Audit rule: on any Mongoose app with `sanitizeFilter` enabled, submit `$_internalSchemaXor: [{ password: { $ne: null } }, {}]` and `$_internalSchemaCond: [{ password: { $regex: '^a' } }, {}, {}]` and confirm the nested selector is wrapped in `$eq`.
2. **`$comment` is a new log-injection surface.** A user-supplied `$comment` ends up in MongoDB's profiler and logs. Use `Query.prototype.comment()` instead, which sets the comment outside the filter. Probe: submit `$comment: '<log-marker>'` and confirm the marker does not appear in the filter.
3. **The fix is in 6.13.13 / 7.8.14 / 8.24.10 / 9.12.2; the current stable default is unaffected.** Test the exact Mongoose version; do not assume the guard is effective.

Validation boundary: lab Mongoose app, synthetic filter; never read production data.

## December 4 follow-up: Mongoose `sanitizeProjection` bypass, `select: false` fields leak through projection forms (GHSA-xfcm-rmv3-crmq / CVE-2026-142596, high, Mongoose 8.5.0-8.24.9 / 9.0.0-9.12.1)

Since Mongoose 8.5.0, the `sanitizeProjection` option prevents untrusted projections from including fields that the schema deselects with `select: false`, like password hashes and reset tokens. Several projection forms got around that check, so a user-controlled projection could still return `select: false` fields even with `sanitizeProjection` enabled.

Each of the following returned `select: false` data with `sanitizeProjection` enabled: `select('-name +password')` (`+path` was only blocked in inclusive projections), `select('-+password')` (collapsing `-` paths turned it into `+password`), `select('+secrets')` (`+path` was not blocked for map paths), `select({ name: { $concat: ['$password'] } })` and `select({ name: ['$password'] })` (object and array values are aggregation expressions; only string values were sanitized), `select({ tags: { $slice: ['$recoveryCodes', 1] } })` (a two-element `$slice` with an expression is an aggregation expression), `select({ name: { $meta: 'sortKey' } }).sort({ password: 1 })` and `{ $meta: 'indexKey' }` (`$meta` returned sort and index key values), `select({ name: '$password' })` called before `sanitizeProjection(true)` (string values were only sanitized if the option was set first), `select({ profile: { ssn: 1 } })` and `select({ profile: { bio: '$password' } })` (nested sub-projections were not checked), `select('profile')` (selecting a parent path included its `select: false` children), `select({ 'comments.$': 1 })` (the positional projection returned the whole array element), `select(JSON.parse('{"__proto__":{"password":0}}'))` (an own `__proto__` key re-pointed the projection object's prototype, hiding `select: false` exclusions), `select({ profile: { bio: 0 } })` (nested exclusion objects were treated as inclusive, so `select: false` exclusions were not added), `select({ tags: { $elemMatch: { $eq: 'a' } }, name: 0 })` (treated as inclusive, but MongoDB treats it as exclusive), `select({ name: { x: 1, $elemMatch: { $eq: 'a' } } })` (the `$elemMatch` cast error was swallowed and the whole projection was dropped), `schemaLevelProjections(false)` with any expression above (disabling schema-level projections also disabled `sanitizeProjection`), and `User.findOne({ __t: 'Admin' })` (`select: false` fields defined only on a discriminator were not checked).

Operator rules:

1. **`sanitizeProjection` is a guardrail, not a schema.** It is opt-in per query verb and per option-set order; the same projection can be sanitized or not depending on when the option is set. Audit rule: on any Mongoose app with `sanitizeProjection` enabled, submit the projection forms above and confirm the `select: false` field is not returned.
2. **`select: false` is a schema-level contract, not a projection-level one.** The guard checks the projection, not the schema; selecting a parent path (`select('profile')`) includes the `select: false` children. Probe: `select('profile')` and `select('comments.$')` and confirm the `select: false` children are not returned.
3. **The fix is in 8.24.10 / 9.12.2; the current stable default is unaffected.** Test the exact Mongoose version; do not assume the guard is effective.

Validation boundary: lab Mongoose app, synthetic `select: false` field; never read production data.

## December 9 follow-up: Mongoose `sanitizeProjection` still leaks through expression and cast-error forms (GHSA-5554-xpxf-j3jr / CVE-2026-142597, medium, Mongoose 5.13-7.x / 8.0.0-8.24.9 / 9.0.0-9.12.1)

The December 4 follow-up above covered `select: false` leakage through projection forms. This advisory is the sibling leg: `sanitizeProjection` is meant to make untrusted projections safe by converting projection values to numbers, but in Mongoose 5.13 through 7.x it only converted values that were **strings**. Projection values that are objects or arrays are aggregation expressions in MongoDB 4.4+ and were passed to MongoDB unchanged, so an attacker who controls projection values can still read any field under a different key: `{ name: { $concat: ['$password'] } }` copies the password into `name`, `{ name: ['$$ROOT'] }` returns the entire document, `{ name: { $meta: 'indexKey' } }` reads index/sort key values, and `{ name: { $function: { body: 'function(p) { return p; }', args: ['$password'], lang: 'js' } } }` runs server-side JavaScript in the MongoDB query engine (default-enabled). Separately, if casting an `$elemMatch` projection failed, Mongoose silently dropped the **entire** projection (`Query#_castFields()` returned the cast error instead of throwing; `_optionsForExec()` stored it as the projection; `_fieldsForExec()` ignored it), so the query returned every field including `select: false` fields, with or without `sanitizeProjection`.

Operator rules:

1. **`sanitizeProjection` is a string-only guard.** Any projection value that is an object or array is an aggregation expression and passes through unchanged. Battery: on any Mongoose app with `sanitizeProjection` enabled, submit `{ name: { $concat: ['$password'] } }`, `{ name: ['$$ROOT'] }`, `{ name: { $meta: 'sortKey' } }`, and `{ name: { $function: { body: 'function(p) { return p; }', args: ['$password'], lang: 'js' } } }` and confirm the `select: false` field is not returned.
2. **`$elemMatch` cast errors drop the whole projection.** `select({ name: { x: 1, $elemMatch: { $eq: 'test' } } })` returns every field. Probe: submit a malformed `$elemMatch` projection and confirm the response includes `select: false` fields.
3. **The fix is in 6.13.13 / 7.8.14 / 8.24.10 / 9.12.2; the current stable default is unaffected.** Test the exact Mongoose version; do not assume the guard is effective.

Validation boundary: lab Mongoose app, synthetic `select: false` field; never read production data.

## December 23 follow-up: own `__proto__` keys in query and aggregate options inject inherited options past app-level filtering (GHSA-cqwv-xc73-gjpv / CVE-2026-159080, medium, Mongoose < 9.13.5; fixed 6.13.15, 7.8.17, 8.24.14, 9.13.5)

Own `__proto__` keys in query and aggregate options inject inherited options. Because an options object produced by `JSON.parse` can carry an own `__proto__` key, this bypasses application-level option filtering such as an intended `$match` for tenant isolation or a `select: false` field (for example a password hash). This is distinct from the `sanitizeFilter`/`sanitizeProjection` operator-shape bypasses above: the sink is option-object construction from JSON input, and the bypass vector is an inherited-option injection rather than an operator the sanitizer does not recognize. Operator rule: whenever application code filters or allow-lists request-supplied options objects before passing them to a data layer, test the `__proto__` own-key form, not only operator-name variants. Prove with synthetic tenant markers and a lab database; never test against production data.
