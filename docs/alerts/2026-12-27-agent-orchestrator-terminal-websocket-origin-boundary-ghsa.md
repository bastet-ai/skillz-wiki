# agent-orchestrator wave (1 GHSAs): browser origins reach existing terminals

A loopback listener is not a browser trust boundary. When reviewing desktop agent tools, distinguish the trusted renderer, untrusted previews, native clients and credential-injecting proxies before claiming terminal access.

## Source-backed scope

[GHSA-5c8v-cjm9-p77m / CVE-2026-160196](https://github.com/advisories/GHSA-5c8v-cjm9-p77m) describes agent-orchestrator through 0.14.5 and names 0.14.6 as the fix. The global advisory was published December 27, 2026; the [upstream patch](https://github.com/OrchestratorInc/agent-orchestrator/commit/b087ce794d2eb21d4868cb07a9e57feb24887454), authored October 23, is earlier evidence, not a newly authored December fix.

The patch adds an explicit origin decision before `/mux` upgrades, distinguishes authenticated mobile requests from supplied bearer headers, rejects preview-host terminal attachment, and tightens the desktop proxy's upgrade path. Its regression fixtures model attachment to existing terminal handles with an in-memory echo stream and include a real Electron transport test.

**Evidence limit:** these are advisory and patch observations, not a reproduced exploit. A loopback browser-to-terminal path does not establish unauthenticated Internet exposure. The fixed native-client path intentionally permits requests without both `Origin` and `Sec-Fetch-Site`; that alone is not a demonstrated bypass.

## Prerequisites and inputs

Use a disposable desktop profile and a backend with no real repositories, credentials, cloud connections or agent sessions. Obtain authorization for both the browser host and any remote backend.

Prepare:

- exact application build, listener address and configured allowed origins;
- an owned renderer origin, an owned untrusted test-page origin and a disposable preview;
- a synthetic terminal handle connected to an echo-only stream, never a shell;
- fake proxy credentials and separate direct-daemon and proxy endpoints;
- a fixed-version negative control with equivalent configuration.

## Proposed replay workflow

1. **Map each trust handoff.** Record browser page origin, destination host, local proxy, backend listener and terminal manager. Keep REST CORS behavior separate from WebSocket upgrade decisions.
2. **Establish a positive control.** Attach from the intended renderer to the synthetic handle. Send a fixed marker and require its exact echo. A failed positive control makes later rejection results inconclusive.
3. **Change the page, not just a header.** Open an owned untrusted page in an isolated browser and attempt the same lab attachment. Capture browser-generated origin and fetch metadata. A raw client with invented headers cannot establish browser exploitability.
4. **Repeat through the local proxy.** Use fake credentials only. Compare whether rejection occurs before an upstream socket opens, after backend authentication, or only after terminal dispatch. A proxy that supplies credentials is a separate authority boundary.
5. **Exercise preview isolation.** Compare ordinary preview, artifact preview and trusted renderer contexts using disposable pages. Do not borrow live preview URLs or session handles.
6. **Separate native compatibility.** With a non-browser client, compare absent metadata, explicit untrusted origin, and invalid versus valid fake credentials. Label these as server decision tests, not cross-origin browser proofs.
7. **Replay on the fixed build.** Preserve the successful trusted-renderer control and require rejection of the previously demonstrated untrusted-browser path. Stop at echo-only attachment; do not escalate to command execution.

## Evidence and reporting

Use one row per attempt:

| Build | Page context | Direct or proxy | Credential class | Upgrade result | Upstream dial | Echo attachment |
| --- | --- | --- | --- | --- | --- | --- |
| Lab build | Trusted renderer / owned untrusted page / preview / native | Endpoint label | None / invalid fake / valid fake | Status or browser error | Yes / no / unobserved | Marker only |

Retain sanitized request metadata, origin configuration, route registration, attachment counters and paired fixed-build results. Report **upgrade accepted**, **existing canary terminal attached**, and **input echoed** as separate observations. A handshake alone does not prove command execution, session discovery or access to other users' terminals.

## Transferable hunting heuristic

For other desktop agent products, inventory every WebSocket listener and credential-injecting bridge independently. Ask whether untrusted rendered content can reach the control channel, whether the proxy validates the original caller before lending authority, and whether a real browser reproduces the path. Treat trusted-renderer compatibility as a positive-control requirement, not permission to trust all localhost pages.
