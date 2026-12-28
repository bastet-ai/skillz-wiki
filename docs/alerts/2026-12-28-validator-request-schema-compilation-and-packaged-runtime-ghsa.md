# Validator wave (1 GHSAs): request schemas become executable server policy

**Wave in one line:** A document checker's schema selector is a compiler input, not harmless validation metadata; packaged runtime capabilities determine whether the result is file disclosure or server execution.

## Confirmed scope

[GHSA-h42g-x9f9-rgvr](https://github.com/validator/validator/security/advisories/GHSA-h42g-x9f9-rgvr) covers the Validator web service and wrappers forwarding untrusted schema URLs. Upstream published December 22, 2026; global GitHub ingestion occurred December 28. Upstream identifies 26.12.22 as fixed. The retrieved global Maven record lists `<= 26.12.12` without a patched artifact and describes publication delay, while the upstream advisory lists 26.12.22 as patched. Preserve this metadata discrepancy and verify registry availability separately; neither record alone is a registry check.

The advisory distinguishes bundled Saxon 9.1 or PE/EE, which support reflexive Java calls, from the Maven dependency's Saxon-HE, which rejects those calls but still permits the reported local-text read. A normal CLI invocation where the operator chooses their own schema is not itself the remote trust boundary. Neither document submission alone nor the presence of an XML parser establishes this finding.

## What the patches establish

The [schema admission patch](https://github.com/validator/validator/commit/cf8fa88594121556003c3cd852aab6e014b925c1) removes the unknown-URL fallback from `VerifierServletTransaction.resolveSchema()`. Previously, a cache miss reached entity resolution and a schema reader. The replacement uses startup-preloaded schemas and rejects unsupported requests. Its commit message also traces `preset` into the schema list: blocking only a parameter named `schema` misses the equivalent ingress.

The [jing change](https://github.com/validator/validator/commit/d604c23c94a5430b094d41c2497657cb58ce3671) removes the Schematron module/provider registration. It explains that the preset's `assertions.sch` names an internal checker, not arbitrary Schematron execution. The [packaging change](https://github.com/validator/validator/commit/f180e4c48fecf49e4d19f5d87a5f93d16fc4abba) removes Saxon from jar, WAR and dependency declarations. These are separate admission, provider-discovery and runtime controls, not interchangeable version fingerprints.

The three commits are dated December 20. The project's [rolling release](https://github.com/validator/validator/releases/tag/latest) has December 22 assets; a numbered GitHub release tag is not required for the advertised fix. Record the exact deployed artifact and its dependency inventory rather than relying on the mutable `latest` name.

## Prerequisites and inputs

- Written scope for a disposable checker service or the application's own validation wrapper.
- A synthetic document and an operator-owned HTTPS schema endpoint serving a small, inert schema accepted by the lab's parser.
- A fixed comparison deployment and an ordinary built-in preset copied from that deployment's form/configuration.
- Artifact version, deployment mode, Java classpath and Saxon edition evidence from the owner, not from probing unrelated files.
- Request capture plus canary-server access logs; keep tokens, real documents and host paths out of reports.

## Proposed replay workflow

This is a source-reviewed test design, not an exploit reproduced during the scan. No vulnerable checker, Java method invocation or local-file read was executed here.

1. **Establish the normal path.** Submit the synthetic document with a configured built-in preset. Save response status, validation messages and request encoding. An unavailable service is not a negative security control.
2. **Separate selectors and transports.** Repeat with the owned inert schema URL, changing only one input at a time. Cover `schema` and `preset`, query parameters and the form's `multipart/form-data` fields. Use a unique canary path per case, including fixed-version controls.
3. **Observe fetch, not imagined execution.** A callback proves a network request. A parser error may establish attempted compilation; neither proves command execution or file disclosure. Record which component fetched the schema and whether the wrapper transformed the request.
4. **Check the admission boundary.** On the fixed comparison, an unrecognized schema should be rejected rather than fetched/compiled. Pair the rejection with a successful built-in control. Compare callback logs as well as UI errors so a fetch-before-reject defect is not mistaken for effective admission control.
5. **Inventory compiler providers.** Inspect the owned artifact/classpath for Schematron support and the actual Saxon edition. Distinguish jar/WAR/container/npm packaging from Maven-resolved deployments. An HE refusal of Java extensions does not settle independent resource-loader behavior.
6. **Bound any deeper proof.** If the engagement requires file-read confirmation, obtain separate approval for an isolated synthetic marker and a denied-by-default resource resolver. For execution capability, prefer source/classpath evidence or an instrumented recorder that denies process creation. Do not introduce shell commands, credential paths or gadget payloads.
7. **Test wrappers separately.** Trace user URL input into a CLI `--schema` argument or `SimpleDocumentValidator`. Caller-selected configuration becomes remote input only when the application delegates that authority to an untrusted caller.

## Evidence and reporting

Use one row per case:

```text
artifact/version | mode | Saxon edition | selector | request encoding
built-in control | owned callback observed | compilation evidence
fixed comparison | denied sink record | conclusion | limitations
```

Report the narrowest demonstrated boundary. Keep schema download, compilation, resource reads and process authority as separate milestones. Do not label this generic XXE, claim all Maven installations have Java-extension RCE, or infer a remote issue from an operator intentionally supplying their own CLI schema.

**Reusable heuristic:** For any validation, transformation or linting API, inventory parameters that select schemas, stylesheets, plugins or presets. Then map every compiler/provider and independent resource resolver reached after selection. A safe document parser does not establish that caller-selected validation policy is safe.
