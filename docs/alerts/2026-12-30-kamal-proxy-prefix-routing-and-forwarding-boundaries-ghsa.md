# Kamal Proxy wave (1 GHSA): path normalization changes backend ownership

A path prefix is a service-selection boundary, not just a URL convenience. Test whether equivalent request targets reach the same intended backend, then independently check the path delivered upstream. A successful HTTP response alone proves neither property.

## Scope and source status

- **Finding:** [GHSA-g5gj-723m-2f9x](https://github.com/basecamp/kamal-proxy/security/advisories/GHSA-g5gj-723m-2f9x), CVE-2026-162296.
- **Upstream range:** 0.9.0 through 0.10.0; advisory names 0.10.1 as fixed.
- **Prerequisites:** path-prefix routing and, for cross-service bypass, a broader same-host backend that still exposes the carved-out namespace. Host-only deployments are not the reported affected configuration.
- **Chronology:** upstream advisory and merge commit October 2, 2026; annotated v0.10.1 tag October 6; global GitHub ingestion December 30. This is not a newly discovered December vulnerability.

The advisory describes unnormalized prefix selection and a separate decoded-path prefix-stripping issue. Its current fixed-behavior description is broader than the inspected tagged implementation. Preserve that distinction rather than treating advisory prose as a substitute for deployed-source evidence.

## Confirmed source behavior versus current advisory wording

Reviewed [merge commit 079da6f](https://github.com/basecamp/kamal-proxy/commit/079da6fcd5d3737a2fa98aaf05fb25c83d7e6cde), [original commit ef44f4f](https://github.com/basecamp/kamal-proxy/commit/ef44f4f5557d1f5b9fd0e67c7dc5ee6dc147a1d2), and exact v0.10.1 files:

| Boundary | Tagged evidence | Reporting consequence |
| --- | --- | --- |
| Backend selection | [`ServiceForRequest`](https://github.com/basecamp/kamal-proxy/blob/v0.10.1/internal/server/service_map.go) passes decoded `URL.Path` through `CleanRequestPath` | Record raw target and selected backend separately. |
| Prefix stripping | [`RoutedTargetPath`](https://github.com/basecamp/kamal-proxy/blob/v0.10.1/internal/server/router.go) cleans the decoded path before removing the matched prefix | Do not assume encoded separators remain segment-internal. |
| Forwarding | [`Target.rewrite`](https://github.com/basecamp/kamal-proxy/blob/v0.10.1/internal/server/target.go) rewrites only with a routing context and clears `RawPath` there | Non-stripped forwarding is not uniformly canonicalized. |
| Regression expectations | [Router tests](https://github.com/basecamp/kamal-proxy/blob/v0.10.1/internal/server/router_test.go) retain unusual raw paths without stripping and expect encoded slash conversion with stripping | Current advisory claims about universal cleaned forwarding and preserved suffix encoding are not established by this tag. |

These differences are a verification boundary, not proof that the original routing bypass survives 0.10.1. No newer fix or affected-version extension is inferred. A GitHub release-object lookup returned 404; the annotated tag was retrieved successfully, so absence of a release object is not absence of a tag.

## Authorized canary workflow

### Inputs and prerequisites

Use an isolated proxy, two owned echo backends, their request logs, and a pinned vulnerable/fixed artifact pair. Configure a harmless `/lab-zone` prefix and a broader root service on the same synthetic host. The broader backend must expose the same synthetic canary route to model the advisory precondition. No real admin, export, account, or file routes belong in the fixture.

Each backend should return its own constant marker and log the received request target. Record the explicit prefix-stripping setting rather than relying on defaults. Keep access confined to loopback or a dedicated test network.

### Replay procedure

1. Establish distinct root and prefix marker baselines. Confirm the canonical prefix request reaches the dedicated backend before mutating representation.
2. Compare repeated separators, dot segments, encoded dot segments, mixed-case encodings, and an encoded separator inside a benign suffix. Use one request per case, no concurrency or shared connection pools.
3. Preserve the request target at the client. For example, after creating the owned canary fixture:

   ```bash
   curl --http1.1 --path-as-is --max-time 5 --noproxy '*' \
     -H 'Host: lab.example' \
     'http://127.0.0.1:8080/lab-zone/marker'
   ```

   Retain client trace evidence if a library or intervening proxy might normalize before transmission.
4. Repeat with stripping enabled and disabled. Compare selected backend, upstream target, and final canary handler independently. A different upstream path is not automatically an authorization bypass.
5. Repeat on the fixed artifact and include a host-only routing control. Rejection or consistent intended-backend delivery can be a negative control; an HTTP 200 alone cannot.
6. If an edge proxy is in scope, compare direct and edge-mediated delivery with the identical canary. A client/edge rewrite must not be attributed to Kamal Proxy.

### Evidence and stopping boundary

Keep a decision table with artifact digest/version, deployment flags, exact client target, backend marker, upstream request target, handler marker, status, and fixed-control result. Redact credentials and cookies; the fixture needs neither.

Report cross-service impact only when the wrong backend actually receives the synthetic route. Report traversal or authorization impact only after a separate approved canary demonstrates the next boundary. Stop at the owned marker; do not retrieve files, invoke management functions, or probe production route variants.

## Verification performed for this entry

Primary advisory, both cited patches, annotated tag, and tagged router, service-map, forwarding and regression sources were retrieved. Static source assertions were executed. The Go toolchain was unavailable, so no upstream Go suite, vulnerable proxy, container deployment, or end-to-end exploit was run. The procedure above is a proposed lab validation workflow, not an executed reproduction.

**Reusable heuristic:** maintain two invariants: the representation used to choose a service and the representation delivered to that service. Validate both against the exact artifact, including strip/no-strip branches, rather than assuming one canonicalization helper fixes every downstream interpretation.
