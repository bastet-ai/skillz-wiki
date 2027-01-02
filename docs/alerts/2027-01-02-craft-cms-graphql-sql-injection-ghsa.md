# Craft CMS wave (1 GHSA): unvalidated fields reach query methods through GraphQL criteria

**Wave in one line:** `RelationArgumentHandler::getIds()` forwards criteria of five `relatedTo*` GraphQL arguments to element resolvers, and with Dev Mode off, undefined fields skip argument validation but still reach eager-loading handlers and queries.

## Confirmed boundary and prerequisites

[GHSA-hmvg-qcc3-3m2r / CVE-2026-163604](https://github.com/advisories/GHSA-hmvg-qcc3-3m2r) covers Craft CMS 5.12.8 and 6.0.0-beta.6, classified critical (CWE-89).

Per the upstream advisory, the affected arguments are `relatedToEntries`, `relatedToAssets`, `relatedToCategories`, `relatedToTags`, and `relatedToUsers`. With Dev Mode off, Craft does not reject fields the selected type does not define, so their arguments are not validated, yet eager loading still passes them to these handlers and to eager-loading queries. The request entry point is `/actions/graphql/api`.

## Operator workflow

1. **Confirm version.** Check the Craft CMS release against 5.12.8 and 6.0.0-beta.6.
2. **Confirm Dev Mode.** Record whether Dev Mode is off, since the validation gap depends on it.
3. **Inventory GraphQL exposure.** Determine whether `/actions/graphql/api` is reachable and whether the five `relatedTo*` arguments are used in the schema.
4. **Probe with a harmless criteria key.** Send a GraphQL query selecting an undefined field on an entry type and observe whether eager loading invokes the relation handler.
5. **Bound impact.** Only claim SQL injection after demonstrating that a criteria key or value reaches a query method unvalidated. Field-presence evidence alone is not the injection.
6. **Remediation check.** Verify the fixed release and that validation now applies to undefined-field arguments.

## Evidence to retain

- Craft CMS version and Dev Mode setting.
- GraphQL query used and the eager-loading path observed.
- Query or method-level evidence that unvalidated criteria reached a query.

**Reusable reporting heuristic:** validation that depends on a dev-mode flag is a deployment-mode bug, not a code bug; the report must state the mode in which the check passes and in which it fails.
