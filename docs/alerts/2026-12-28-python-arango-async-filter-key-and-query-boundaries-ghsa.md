# python-arango-async wave (1 GHSA): filter keys become AQL syntax

**Wave in one line:** Caller-controlled dictionary keys can change a database filter even when the application treats its values as ordinary data; inspect shared helpers and every operation that consumes them before assigning application impact.

## Signal and prerequisites

[GHSA-x376-cmxx-85c7 / CVE-2026-161175](https://github.com/arangodb/python-arango-async/security/advisories/GHSA-x376-cmxx-85c7) covers python-arango-async 0.0.1 through 1.2.3, fixed in 1.2.4. The vendor describes filter-key injection affecting `find`, `update_match`, `replace_match`, and `delete_match`. Application exposure requires an untrusted caller to influence filter **names**, not merely values; database permissions and the reachable operation bound the impact.

Use an authorized source checkout, dependency lockfile, disposable collection and synthetic records. Start with query construction captured before the database request. Do not run update, replacement or deletion tests against retained data.

**Dates:** Upstream disclosed the advisory December 18, 2026; GitHub's global advisory record was published December 28. The linked fix and 1.2.4 release are dated August 25. New feed ingestion is not a new patch date.

## Recon: follow keys rather than values

From the application's source root:

```sh
rg -n 'python-arango-async|arangoasync' pyproject.toml requirements*.txt '*lock*'
rg -n 'update_match|replace_match|delete_match|\.find\(' .
rg -n 'filters|sort_by|_build_filter_conditions|_build_attribute_expression' .
```

Treat these as source-search patterns, not proof of reachability. Resolve any unmatched lockfile glob using the repository's actual filenames.

For each hit, record:

- Which request property supplies dictionary keys, and which supplies values?
- Does an application allowlist map external selectors to fixed internal names?
- Is the collection fixed, caller-selected, or derived from tenant context?
- Which database identity performs the request, and which operation can it reach?
- Do read and bulk-write routes call the same helper under different authorization?

The [upstream patch](https://github.com/arangodb/python-arango-async/commit/7fd33cfd7f48df064de4e85cbe441c7ecab12c70) changes both filter and sort construction. That makes sorting an adjacent source-review target, not an independently established exploit claim.

## Execution-denied validation

1. Replace the outgoing database transport with a request recorder that refuses to send. Preserve the generated query and bind-variable map separately.
2. Submit an ordinary field name, an inert name containing one backtick, a dotted name, and a dotted name containing a backtick. Keep values fixed to a non-sensitive marker. No query-changing payload is needed to locate the syntax boundary.
3. Compare construction across all four match methods. For mutating methods, stop at the denied transport; never infer successful database writes from generated query text alone.
4. Compare the fixed helper: field names and values should appear in bind variables, while query structure refers to generated placeholders. Check sort selectors separately.
5. Inspect literal dotted-key versus nested-object behavior. The fixed helper first checks whether the complete dotted attribute exists and otherwise builds nested access. Include both shapes in a scratch fixture so a security fix is not mistaken for an application data-selection regression.
6. If database-level confirmation is explicitly authorized, begin with read-only queries over two synthetic records and a narrowly scoped database account. A parser error demonstrates parser reach, not unauthorized record access. Prove any claimed broader selection with marker records only.

## Evidence and reporting

Capture dependency version, caller role, route, key provenance, reachable match method, sanitized query text, sanitized bind map, transport-denial evidence and fixed-build comparison. Keep the collection and backend identity explicit.

Report three separate conclusions: attacker control reaches a query identifier; the database parser accepts changed structure; a specific application permission boundary is crossed. Establish each independently. Do not label the library defect as unauthenticated access, cross-tenant disclosure or server execution without the application's additional evidence.

**Verified here:** The exact fixed helper functions were extracted from the linked source and exercised in an isolated Python AST harness. Four inert key shapes passed filter/sort bind-isolation assertions, dotted-key branch checks and empty-input controls. This did not import the package, execute AQL, connect to ArangoDB or reproduce an application exploit. The upstream patch also includes database-backed regression tests across the four match operations; those tests were reviewed, not executed here.

## Primary sources

- [Vendor advisory and affected versions](https://github.com/arangodb/python-arango-async/security/advisories/GHSA-x376-cmxx-85c7)
- [Exact fix and regression tests](https://github.com/arangodb/python-arango-async/commit/7fd33cfd7f48df064de4e85cbe441c7ecab12c70)
- [Release 1.2.4](https://github.com/arangodb/python-arango-async/releases/tag/1.2.4)
- [Global ingestion record](https://github.com/advisories/GHSA-x376-cmxx-85c7)
