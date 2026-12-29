# Pulumi MCP Server wave (2 GHSAs): registry lookups cross into provider execution

**Wave in one line:** an unauthenticated HTTP session can reach provider loading, while a separate provider-argument flaw crosses into CLI option parsing. A tool described as a registry lookup can therefore exercise the IaC operator's process authority.

## Confirmed scope and source limits

- [GHSA-3g65-p4gg-326m / CVE-2026-82515](https://github.com/advisories/GHSA-3g65-p4gg-326m): the reporter identifies `@pulumi/mcp-server` versions `>=0.1.6, <0.3.0`. The HTTP transport binds to all interfaces and creates sessions without credentials; registry tools feed a caller-selected provider to `pulumi package get-schema`, which can fetch and run that provider. This is HTTP exposure plus an executable provider source, not merely a missing login page.
- [GHSA-fxcf-mmj9-m9rg / CVE-2026-82516](https://github.com/advisories/GHSA-fxcf-mmj9-m9rg): versions before `0.3.0` pass the provider operand without an option terminator. A leading hyphen can select a single CLI flag, including an output-writing flag. Do not inflate this separate finding into arbitrary shell syntax execution.
- The reporter published both advisories on **December 29, 2026**. The [npm registry metadata](https://registry.npmjs.org/@pulumi/mcp-server) records fixed version `0.3.0` published on **December 22, 2026**. Release availability precedes this disclosure; the dates are not interchangeable.
- The [published 0.3.0 artifact](https://registry.npmjs.org/@pulumi/mcp-server/-/mcp-server-0.3.0.tgz), inspected as text without package installation or execution, contains loopback-default HTTP binding, bearer middleware on `/mcp`, a provider-source validator and an explicit `--` before the provider operand. These observations support a fixed-build comparison, not a reproduction of exploitation.

Primary reporter records: [HTTP transport/provider execution](https://www.vulncheck.com/advisories/pulumi-mcp-server-0.3.0-unauthenticated-remote-code-execution-via-http-transport) and [provider argument injection](https://www.vulncheck.com/advisories/pulumi-mcp-server-0.3.0-argument-injection-via-provider-parameter). Product context: [Pulumi MCP Server documentation](https://www.pulumi.com/docs/iac/using-pulumi/mcp-server/).

## Prerequisites and inputs

Use an owner-approved lab copy, not a shared cloud operator workstation.

- Record the installed package version, HTTP versus stdio launch mode, effective bind address and any reverse-proxy authentication.
- Use an empty scratch cache and fake environment markers. Remove real Pulumi and cloud credentials from the test process.
- Replace the child-process launch sink with an argument recorder that refuses execution. Deny outbound network access and retain no real provider packages.
- Prepare a benign registry-name control, an owned inert source selector and a non-operational leading-hyphen canary. Do not pass these to a real Pulumi CLI.

## Replayable validation workflow

1. **Separate reachability from identity.** In the lab, compare MCP initialization without credentials, with an invalid synthetic bearer value and with the configured lab bearer. Capture status, whether a session was created and whether any tool handler ran. A reverse-proxy login does not prove the direct listener is protected.
2. **Trace the supposedly read-only lookup.** Enumerate registry tools and follow each provider field to the shared schema helper. Record tool annotations separately from actual side effects. In 0.3.0 the bundled `get-type` definition has `readOnlyHint: true`, yet its shared helper can spawn the CLI on a cache miss. This is a review signal, not a standalone new vulnerability claim.
3. **Record, do not launch.** Submit the benign and inert source controls through the execution-denied harness. Retain the exact executable and argument array, the validation decision and whether the process sink was reached. No provider fetch or code execution is required to demonstrate that caller-controlled source selection reaches a process boundary.
4. **Test operand versus option grammar independently.** Compare the inert leading-hyphen canary with the ordinary name control. Record whether it is rejected before the sink and whether `--` separates options from operands. Shell-free `spawn` is not proof against option injection.
5. **Include version and configuration state.** Compare provider and version fields independently. The inspected fixed validator admits registry-style names by default; `MCP_ALLOW_REMOTE_PROVIDERS=true` explicitly broadens sources while still rejecting a leading hyphen. Report opt-in source capability separately from missing HTTP authentication.
6. **Repeat cold and warm cache paths.** The fixed helper validates before consulting its cache. Use only synthetic schema fixtures, and verify that cache hits do not obscure whether source validation runs. Do not infer a cache bypass merely because no child process starts.
7. **Use the fixed build as a negative control.** Compare admission, session issuance, source validation and argument boundaries separately. A 401 establishes an ingress gate, not that every authenticated tool argument is safe.

## Evidence and stopping conditions

Retain a compact table:

| Case | Credential state | Source/version class | Cache state | Validation | Session/handler reached | Recorded argv |
| --- | --- | --- | --- | --- | --- | --- |
| Control | synthetic valid | registry name | cold | observed | observed | redacted inert values |
| Negative | absent/invalid | no tool dispatch | not applicable | observed | observed | none expected |
| Source boundary | synthetic valid | inert alternate source | cold/warm | observed | observed | recorder only |
| Option boundary | synthetic valid | inert leading hyphen | cold | observed | observed | recorder only |

Distinguish reporter-confirmed impact, packaged fixed-code observations and proposed lab checks. This page does not claim a live vulnerable server, provider execution or cloud access was tested. Stop before downloading/running an untrusted provider, creating real resources, writing outside the scratch root or inspecting actual access tokens.

**Reusable heuristic:** review metadata and schema tools as package loaders whenever they invoke a developer CLI. Transport identity, source trust and CLI argument grammar are three different gates; test each rather than treating a read-only tool label or shell-free process API as the whole boundary.
