# Overblog GraphQL wave (1 GHSA): literal false leaves hidden fields queryable

A visibility flag can fail because of its representation, not its intended value. In this case a literal boolean deny is ignored while a callable deny is evaluated. Use the workflow below to distinguish schema exposure, actual field disclosure, and independent resolver authorization.

## Confirmed scope and sources

- **CVE-2026-160588 / GHSA-23jp-42wm-9r4p:** the advisory describes OverblogGraphQLBundle versions 1.0.0 through versions before 1.11.0. Its package-version fields are empty; the range comes from the description, not machine-readable package metadata.
- The v1.10.0 field filter starts with visibility enabled and consults `public` only when it is callable. Literal `false` therefore leaves the field present. The upstream fix adds a boolean branch, and a regression test explicitly checks that a literal-false field is removed.
- Upstream documentation promises that false removes a field from ordinary queries and introspection. An endpoint-level login gate or a separate resolver check can still limit impact; do not call every affected deployment anonymously exploitable.
- The fix was committed December 20, 2026; release v1.11.0 was published December 21. December 27 is GitHub advisory ingestion, not the release date.

Primary references: [advisory](https://github.com/advisories/GHSA-23jp-42wm-9r4p), [v1.10.0 filter](https://github.com/overblog/GraphQLBundle/blob/v1.10.0/src/Definition/ConfigProcessor/PublicFieldsFilterConfigProcessor.php), [documented public-field contract](https://github.com/overblog/GraphQLBundle/blob/v1.10.0/docs/security/fields-public-control.md), [upstream fix and tests](https://github.com/overblog/GraphQLBundle/commit/233664ee573e4b3fe2f7e107078241faddc8bf02), [v1.11.0 release](https://github.com/overblog/GraphQLBundle/releases/tag/v1.11.0).

## Prerequisites and inputs

Use an owned Symfony/Overblog lab, a disposable schema, a restricted fixture user and, if needed, a fixture administrator. Record the installed Composer version, schema endpoint, generated configuration and cache state. Use only synthetic return values. Never query customer secrets or enumerate production schema fields to establish impact.

Prefer source/configuration review over product guessing from a generic GraphQL endpoint. Check whether the application uses per-field `public`, `fieldsDefaultPublic`, an expression-generated callable, or a resolver-level access check. These are distinct paths.

## Proposed replay

1. Add a lab-only object with three harmless string fields: `visibleMarker`, `literalHiddenMarker`, and `callableHiddenMarker`. Return a different synthetic marker for each. Leave the first public setting omitted, set the second to literal YAML `false`, and configure the third through the application's supported expression path to produce a callable returning false.
2. Confirm the generated/runtime configuration preserves those types. A quoted string `"false"`, a boolean `false`, and an expression are not interchangeable controls. Clear only the lab's generated schema cache when changing the fixture.
3. With the restricted identity, request `visibleMarker` alone. If it fails, fix the fixture before evaluating the hidden fields.
4. If introspection is permitted, compare the field names returned for this one fixture type. Then request each candidate field individually. Disabled introspection does not establish that direct field selection is blocked.
5. Compare literal-false and callable-false decisions. Record validation errors separately from resolver errors and returned marker bytes. A field listed in the schema is not, by itself, proof that its data can be read.
6. Repeat on v1.11.0 with identical fixtures and privileges. The literal-false field should be absent. Keep the public marker as a positive control and repeat any application-specific resolver-denial control.

Minimal lab query shape, after replacing the fixture root with the lab's actual schema field:

```graphql
query VisibilityCanary {
  fixture {
    literalHiddenMarker
  }
}
```

## Adjacent hypothesis: worker state

The same upstream commit adds resettable-schema support and an admin-then-restricted-user regression test. Treat this as a separate validation question, not an additional GHSA or evidence that every long-running worker leaks fields.

For a request-dependent visibility expression in an owned worker lab, compare a restricted request on a fresh worker with one after an administrator request, then repeat across the actual container-reset boundary. Record worker reuse and schema reset settings. A cached authorization decision needs its own evidence; do not conflate it with the literal-boolean branch.

## Evidence and reporting

Capture version, identity, exact setting representation, generated value type, schema field presence, direct-query decision, marker-only result and fixed-version control. State whether the finding is schema discovery, field-data disclosure, or only a configuration discrepancy.

The reusable heuristic is **representation parity**: exercise documented boolean denies and expression/callable denies independently. Separately test schema visibility, query acceptance and resolver authorization. This page is based on primary source and patch review; no vulnerable application or PHP reproduction was executed for publication.
