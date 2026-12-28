# Apache Avatica wave (1 GHSA): statement handles escape connection and user scope

**Wave in one line:** a database gateway can authenticate every HTTP request yet resolve a statement using another user's backend JDBC identity. Test the binding between caller, connection and statement independently, including subsequent result fetches.

## Signal and prerequisites

[GHSA-hwr7-45p9-jpq3](https://github.com/advisories/GHSA-hwr7-45p9-jpq3), also CVE-2026-141098, describes server-side `JdbcMeta` statement lookup by a globally sequential statement ID without checking its connection or authenticated owner. Reported effects include reading remaining result rows, executing SQL through a foreign statement, and closing foreign handles. This concerns deployments serving multiple identities, not an established unauthenticated Internet attack.

The [Avatica release history](https://github.com/apache/calcite-avatica/blob/main/site/_docs/history.md#L31-L38) identifies 1.30.0, dated December 13, 2026, as the fixed release. The [upstream fix](https://github.com/apache/calcite-avatica/commit/67f25e80cef8d3fde0658db58334e236626fec6a) was authored December 1 and committed December 7. GitHub global ingestion on December 28 is not the fix date. The advisory provides no precise earliest affected release; do not invent one.

Required inputs for an authorized replay:

- A disposable Avatica deployment, its embedding application's version, and the actual `Meta` implementation.
- Two controlled HTTP identities, A and B, with separate client sessions.
- Two scratch JDBC identities with distinguishable permissions or identity-query results, if backend-principal impact is being evaluated.
- Client-side RPC capture or an instrumented client that preserves the authenticated session while substituting only lab-owned handles.
- A synthetic table with two short marker rows, an initial frame limited to one row, and an unexpired result cursor.

Never enumerate unknown statement IDs or use customer queries. Obtain both handles from your own controlled clients.

## Replay: distinguish three bindings

This is a proposed canary workflow, not a claim that a vulnerable server was executed for this page.

### 1. Establish owner controls

As A, open connection `C_A`, create statement `S_A`, and select the two marker rows in deterministic order. Capture the first frame and leave one row pending. As B, open `C_B` and create its own statement. Confirm each client can fetch its own marker with the intended credentials.

Record handle values privately. Use symbolic aliases in shared evidence. If all rows arrived in the first response or the cursor expired, recreate the fixture before interpreting a denial.

### 2. Change one binding at a time

Keep B's authenticated HTTP session throughout the cross-user cases:

| Case | Caller | Connection in request | Statement ID | Question |
|---|---|---|---|---|
| Owner control | A | `C_A` | `S_A` | Does the marker cursor still work? |
| Connection mismatch | B | `C_B` | `S_A` | Is the statement looked up globally? |
| Foreign pair | B | `C_A` | `S_A` | Is a correct handle pair bound to its owner? |
| Unknown-handle control | B | Known nonexistent lab handle | Known nonexistent lab ID | What is the normal missing-object response? |

Start with a single bounded `fetch` of the pending marker row. Recreate the cursor for each case because fetching changes its position. A successful login or HTTP 200 is not proof: compare the decoded RPC result, missing-object flags and marker presence.

Use the instrumented client to replace handle fields, not credentials. Accidentally retaining A's authentication produces a false positive.

### 3. Prove backend identity only if necessary

In a lab, issue a dialect-appropriate read-only identity query or select a marker view readable only by A through the foreign statement. Compare the backend audit identity against a normal B query. This distinguishes cross-user result access from execution on A's existing JDBC connection.

Do not infer OS execution or database-administrator privileges from SQL execution. Stop after the smallest synthetic read that proves the claimed boundary. Do not use writes, DDL, commit/rollback probes, real data or foreign-handle close requests against shared systems.

## Patch-informed coverage

The [fix and regression tests](https://github.com/apache/calcite-avatica/commit/67f25e80cef8d3fde0658db58334e236626fec6a) bind statements to connection and remote user, track connection ownership, and propagate request identity through JSON and Protobuf handlers. Tests also cover metadata-created statements and unknown-owner cases. Foreign close operations become no-ops, so a successful close response alone cannot establish authorization failure.

Use those changes as a review checklist, not evidence that your embedding application automatically inherits every guarantee:

1. Repeat the marker matrix over each enabled serialization transport.
2. Compare ordinary statements, prepared statements and metadata cursors using only synthetic objects.
3. Verify the identity actually delivered to `JdbcMeta`, especially with custom handlers, impersonation or asynchronous dispatch. A proxy login name is not necessarily the principal seen by the cache.
4. Treat a null identity separately from a named identity. A gateway collapsing both clients into the same backend context needs its own isolation analysis; that alone does not prove this CVE on a fixed build.
5. For lifecycle review, recreate a scratch connection under a reused ID and check for stale ownership. Label this an additional hypothesis unless a canary replay demonstrates it.

## Evidence and reusable heuristic

Capture application and library versions, authentication topology, serialization transport, the symbolic caller/connection/statement tuple, frame offset, row limit, decoded outcome, and owner control before and after each case. Attach a fixed-build negative control. Redact passwords, authorization headers, JDBC URLs containing credentials and non-canary query text.

**Operator rule:** every server-side cursor, statement, job or session handle needs both object-parent binding and caller binding. Testing only the initial authenticated request misses the later fetch channel. Report separately what you proved: marker disclosure, foreign backend execution, or lifecycle interference. The first two do not require demonstrating destructive close behavior.
