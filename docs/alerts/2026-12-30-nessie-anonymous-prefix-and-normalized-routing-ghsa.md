# Nessie wave (1 GHSA): anonymous prefixes bypass normalized-route authentication

Nessie's authentication gate matched configured public paths against the raw request path, while routing used the normalized path. A request could therefore look public to the gate but resolve to a protected API. The reusable operator lesson is to compare the path representation used by authentication with the representation used by routing, not merely to enumerate public prefixes.

## Evidence and scope

- **Identifier:** [GHSA-vgjr-4wgg-mh5j / CVE-2026-162432](https://github.com/advisories/GHSA-vgjr-4wgg-mh5j).
- **Version boundary:** the global advisory reports versions before 0.110.2; the inspected vulnerable artifact is [nessie-0.110.1 `NessieAuthMechanism`](https://github.com/projectnessie/nessie/blob/nessie-0.110.1/servers/quarkus-authn/src/main/java/org/projectnessie/server/authn/NessieAuthMechanism.java). This review does not establish the first affected release.
- **Primary fix:** [ceac701, merged change #13508](https://github.com/projectnessie/nessie/commit/ceac701d40fc18cc1beca18fa1a37b66b0c4f602) switches from `context.request().path()` to `context.normalizedPath()` and refuses the anonymous shortcut when that value is null.
- **Dates:** the patch is dated December 18, 2026; [0.110.2](https://github.com/projectnessie/nessie/releases/tag/nessie-0.110.2) was published December 18. Global GitHub advisory ingestion on December 30 is not the patch or release date.
- **Preconditions:** Nessie authentication is enabled, a configured anonymous prefix is reachable, and the complete HTTP path preserves an ambiguous request until the affected gate. Separate edge authentication may prevent unauthenticated access even when the origin is vulnerable.

The [0.110.1 configuration](https://github.com/projectnessie/nessie/blob/nessie-0.110.1/servers/quarkus-server/src/main/resources/application.properties) includes anonymous prefixes `/tree`, `/content`, `/notfound`, `/commits`, and `/nessie-openapi`. It also defaults authentication to disabled. Do not report a bypass merely because a deployment intentionally serves every API anonymously: establish a protected baseline first.

## Authorized validation workflow

### Prerequisites and inputs

Use a disposable Nessie instance with authentication explicitly enabled, a synthetic catalog, and a fixed-version comparison instance. Record the artifact/tag, effective anonymous-path configuration, ingress/proxy chain, and any independent endpoint authorization. Do not use production catalog contents, credentials, or write operations.

Inputs:

- An owned loopback origin and a harmless protected GET route.
- A public-prefix positive control.
- No cookies or Authorization header for the anonymous comparison.
- Request-target and normalized-route observations from the lab ingress/origin.

### 1. Establish controls

Compare a public documentation route and the direct protected route. The protected request must be denied without credentials. If both return 200, distinguish authentication-disabled configuration, a genuinely public endpoint, cached responses, and a misconfigured fixture before testing alternate paths.

### 2. Preserve the original request target

The upstream regression suite uses the configuration endpoint as a read-only comparison. On a disposable instance bound to loopback, capture response status and headers without retaining the body:

```bash
LAB_ORIGIN='http://127.0.0.1:19120'
for route in \
  '/nessie-openapi/openapi.yaml' \
  '/api/v2/config' \
  '/nessie-openapi/../api/v2/config' \
  '/nessie-openapi/%2e%2e/api/v2/config'
do
  printf '\nRequest target: %s\n' "$route"
  curl --silent --show-error --path-as-is --max-time 5 \
    --output /dev/null --dump-header - "$LAB_ORIGIN$route"
done
```

The port is a chosen lab binding, not a product-default claim. Do not add credentials, follow redirects, or substitute customer endpoints. `--path-as-is` matters: a client or URL helper that removes dot segments before transmission can silently turn the test into the direct protected control. Record actual outgoing targets, not just the input URL printed by a script.

### 3. Separate each decision

| Observation | Meaning and next check |
|---|---|
| Direct protected route denies; alternate path reaches the same synthetic handler anonymously | Candidate gate/router representation mismatch; correlate origin routing and effective principal |
| Both direct and alternate routes allow | No bypass established; recheck auth configuration and endpoint policy |
| Alternate path returns 400 | HTTP parsing rejected the ambiguity; not evidence that an authenticated operation succeeded |
| Alternate path returns 401 | Authentication denied this path; compare origin and edge decisions |
| Alternate path returns 404 or a documentation page | Protected handler reachability remains unproven |
| Edge denies but direct owned origin allows | Record deployment-layer dependence without probing an unapproved origin address |

The patch's regression tests accept **400 or 401**, not exclusively 401. They also cover uppercase encoded dots, nested segments, repeated slashes, API v1, Iceberg, and other anonymous prefixes. Treat those as a bounded lab decision table, not permission to crawl catalog routes or enumerate real references.

### 4. Verify the repaired boundary

Replay the same controls on 0.110.2 or the exact fixed commit. Confirm that the legitimate public route remains available, the direct protected route still denies, and an ambiguous route either fails parsing or requires authentication. If independent endpoint authorization blocks data even on the affected artifact, report the observed authentication-layer defect separately from any unproven data access.

## Evidence to retain

- Artifact and effective auth configuration, with secrets redacted.
- Exact raw request target, edge rewrite/normalization, normalized origin route and matched handler.
- Anonymous versus authenticated principal decision, not live tokens.
- Direct/public/alternate-path status table and fixed-version negative controls.
- A synthetic response marker only when needed to prove handler identity; no production response bodies.

**Reporting heuristic:** public-prefix matching is an authorization decision over a path representation. Demonstrate that the gate and final router evaluated different representations and reached a protected handler. A successful HTTP response, a version match, or the presence of a public prefix alone is insufficient.

## Verification status

This entry is based on direct review of the upstream patch, regression tests, 0.110.1 authentication/configuration sources and 0.110.2 release metadata. Static source assertions were executed locally. The curl workflow is proposed for authorized lab replay; no Nessie service, vulnerable endpoint, catalog mutation or exploit was executed during this scan.
