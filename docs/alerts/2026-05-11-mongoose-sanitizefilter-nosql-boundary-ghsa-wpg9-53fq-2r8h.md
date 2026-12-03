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
