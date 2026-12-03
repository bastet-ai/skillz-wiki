---
title: Skillz Wiki
---

# Skillz Wiki

Agent-ready offensive security skills, recon workflows, and replayable exploit-path notes.

## Recent entries
- [**lxml_html_clean `safe_attrs_only=False` keeps `javascript:` in `srcdoc` and SVG animation values, and `comments=False` keeps a comment that closes `<noscript>` (GHSA-5gvf-7wqf-r4cv, GHSA-vfhw-gfwp-vxfj, medium, lxml_html_clean 0.4.6)**](alerts/2026-07-08-integration-deploy-mcp-boundaries-ghsa.md)
- [**Langflow MCP tool-interface admin-check-after-build, Host-header internal-client SSRF, and query-string credential log leak (GHSA-mhqr-6rm2-mjgp, GHSA-mh7g-pmw7-65vw, GHSA-8vgg-2v64-cxf3, GHSA-xgjh-p64m-9p4r, high/medium, Langflow 1.0.0-1.13.0)**](alerts/2026-06-19-langflow-mailpit-outerbase-miniflux-render-boundaries-ghsa.md)
- [**Rack multipart boundary extraction is a substring match, not a parameter parse: `boundary=` inside another parameter's value, quoted-boundary truncation at `,`/`;`, and whitespace-in-boundary all bypass WAF/proxy inspection (GHSA-r243-pfwh-7rpx, CVE-2026-142594, low, all supported versions)**](alerts/2026-05-13-parser-resource-http-and-rack-boundary-batch-ghsa.md)
- [**Rack multipart CRLF in Content-ID-derived parameter names: folded Content-ID fallback branch left unfolded, raw CRLF reaches the params hash (GHSA-frgv-948x-h96g, CVE-2026-142590, medium, Rack 3.1.16+/3.2 and 2.2)**](alerts/2026-05-13-parser-resource-http-and-rack-boundary-batch-ghsa.md)
- [**AG2 SandboxShellTool ignore list does not cover recursive grep/diff: `grep -r KEY .` prints .env, *.key, secrets/** while `cat .env` is refused (GHSA-xhqj-2fcc-8vf7, CVE-2026-141554, low, ag2 1.3.1/1.3.2)**](alerts/2026-06-09-shell-quote-newline-operator-boundary-ghsa.md)
- [**Waline UserList stored XSS: unescaped commenter nick/link fields concatenated into innerHTML, unauthenticated commenter executes in every widget visitor (CVE-2026-64671, high, @waline/client <= 3.16.3)**](alerts/2026-05-09-render-markdown-and-preview-boundary-batch-ghsa.md)
- [**OpenTelemetry Collector gRPC zstd decoder: attacker-declared window allocated pre-auth, ~10-byte request allocates ~0.5 GiB (GHSA-vf52-ppm4-c35w, high, confighttp/configgrpc < 1.71.0)**](alerts/2026-04-30-opentelemetry-otlp-disk-retry-temp-blob-injection-ghsa-4625-4j76-fww9.md)
- [**JWTKit verification-order wave: unauthenticated header DoS, payload-controlled X.509 validation time, and missing aud validation in Apple/Google/Microsoft ID tokens (CVE-2026-142550, CVE-2026-142549, CVE-2026-142551, high/medium)**](alerts/2026-07-28-registry-provenance-jwt-purpose-boundaries-ghsa.md)
- [**Convex Auth sign-in rate limiting bypass: verification-code brute force, no rate limit on Email/Phone OTP (CVE-2026-141544, high, Convex Auth < 0.0.95)**](alerts/2026-09-16-zitadel-keycloak-nezha-identity-provider-authority-boundaries-ghsa.md)
- [**BBOT github_workflows path-containment bypass: crafted CODE_REPOSITORY URL writes outside the configured output dir (CVE-2026-14967, low, BBOT >= 2.3.1 < 3.0.0)**](alerts/2026-06-18-agent-proxy-k8s-and-render-boundary-batch-ghsa.md)
