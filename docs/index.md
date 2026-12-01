---
title: Skillz Wiki
---

# Skillz Wiki

Agent-ready offensive security skills, recon workflows, and replayable exploit-path notes.

## Recent entries
- [**cross-spawn escapes batch-file arguments only for npm shims: `spawn.sync('npm', ['" & calc & "'])` runs `calc.exe` on Windows, and trailing dots/spaces in the command name bypass batch-file detection (CVE-2026-137199, critical, fixed 7.1.0 / 6.0.7)**](alerts/2026-06-09-shell-quote-newline-operator-boundary-ghsa.md)
- [**React Router's vendored turbo-stream deserializer and meta-refresh `escapeHtml` are two more unstable-RSC XSS shapes: attacker-controlled serialized data can pollute the decoder, and untrusted redirect destinations can break out of the meta-refresh `content` attribute (CVE-2026-139996, CVE-2026-139994, high/medium)**](alerts/2026-06-03-react-router-redirect-rsc-and-manifest-boundary-batch-ghsa.md)
- [**Hugo's highlight `wrapperClass` and `modules.txt` path are two build-time metadata sinks: `wrapperClass` is written unescaped into the wrapping `<div class="...">` (stored XSS), and `_vendor/modules.txt` import paths are used as the module root without containment (build-host file disclosure) (GHSA-4whp-jx7j-xvrm, GHSA-r48v-r4vw-h9v8, medium)**](alerts/2026-06-19-tilt-network-ai-canto-dev-control-boundaries-ghsa.md)
- [**OpenFGA's Check/BatchCheck/ListObjects can return incorrect results on timeout or cache cancellation: a request that reaches its deadline before evaluation finishes, or a Check cancelled before it finishes, can return or cache an incorrect authorization answer (CVE-2026-137181, high, fixed 1.23.0)**](alerts/2026-06-11-geoserver-wsgidav-openfga-devguard-filament-boundary-batch-ghsa.md)
- [**Vite+ shell-code interpolation and unverified package-manager download: `vp env use` prints `export {variable}={value}` with the registry-supplied version string unquoted and unchecked, and the setup path downloads the pinned package manager with no digest check (GHSA-p79r-mf8q-r78h, GHSA-5qr3-w62x-jmwx, high)**](alerts/2026-05-06-package-cache-and-cluster-credential-boundary-batch-ghsa.md)
- [**OpenTelemetry Collector metadata partition-key collisions: the exporter queue-batching code joins metadata key names and values with a single NUL byte and no length prefixes, so two different metadata layouts produce the same partition key and the batch is exported under the first request's metadata (GHSA-cx3c-rmcx-ff35, medium)**](alerts/2026-04-30-opentelemetry-otlp-disk-retry-temp-blob-injection-ghsa-4625-4j76-fww9.md)
- [**PinePaper MCP and mcp-gitlab fail open on unrecognized paths: server-side URL fetches follow redirects without re-checking each hop and skip the NAT64 local-use prefix, and the per-project allowlist returns "allow" when the path shape is unparseable, so any group/instance/user-level endpoint bypasses the gate (GHSA-r32g-3hfv-h4jj, GHSA-5xhm-p3jx-2fmc, medium)**](alerts/2026-08-06-agent-tool-policy-file-fetch-boundaries-ghsa.md)
- [**Pion DTLS verifies the wrong signature primitive: the handshake selects the verification primitive from the certificate's public-key type but derives the digest from the peer-controlled signature scheme, so an attacker with the peer's public certificate can impersonate it without the private key, and WebRTC SDP fingerprint checks do not prevent this (CVE-2026-135388, critical, fixed 3.1.13)**](alerts/2026-05-16-supply-chain-signature-ssrf-and-crypto-boundary-batch-ghsa.md)
- [**PyTables auto-unpickles HDF5 attributes: a `numpy.bytes_` scalar ending in `b'.'` is treated as a pickle with no allowlist, so merely opening a malicious `.h5` and reading a metadata attribute executes attacker-controlled code (CVE-2026-134019, critical, tables <= 3.11.1)**](alerts/2026-06-30-model-parser-deserialization-identity-boundaries-ghsa.md)
- [**Hugo theme-defined module replacements bypass mount restrictions: a theme with `module.replacements` pointing outside `themesDir` mounts the directory as `assets`, widening the Node.js `--allow-fs-read` sandbox (GHSA-r73q-gwx2-fpxm, medium, Hugo >= 0.152.0 < 0.168.0)**](alerts/2026-06-19-tilt-network-ai-canto-dev-control-boundaries-ghsa.md)


