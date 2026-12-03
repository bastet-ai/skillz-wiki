---
title: Skillz Wiki
---

# Skillz Wiki

Agent-ready offensive security skills, recon workflows, and replayable exploit-path notes.

## Recent entries
- [**Pion DTLS session-store role confusion and premature-caching client-auth bypass: shared SessionStore between outbound and listener, sessions cached before Finished (GHSA-cqhp-ggp7-58qj, GHSA-hhpj-h56m-9f2p, medium, pion/dtls v3 >= 3.0.0 < 3.1.13)**](alerts/2026-05-16-supply-chain-signature-ssrf-and-crypto-boundary-batch-ghsa.md)
- [**KiCad MCP Pro variant export tools write outside KICAD_MCP_WORKSPACE_ROOT: unvalidated variant/output_name arguments escape the root (GHSA-wfmg-598x-58c5, CVE-2026-141546, high, kicad-mcp-pro 4.20.0)**](alerts/2026-07-08-integration-deploy-mcp-boundaries-ghsa.md)
- [**CredSweeper GitHub Action argument injection via --log_config: raw CLI token inputs reach logging.config.dictConfig callable factories (GHSA-q5pw-pp6j-mvfc, Samsung/CredSweeper >= 1.11.6 <= 1.16.0)**](methodology/github-actions-static-analysis-recon.md)
- [**Moby unprivileged local users inject frames into encrypted Swarm overlay networks: VXLAN encryption filter matches packet shape, not source identity (GHSA-6m9p-4h64-m6vh, CVE-2026-92542, medium, Docker Engine < 29.8.2)**](alerts/2026-05-14-portainer-control-plane-host-boundary-batch-ghsa.md)
- [**lxml_html_clean `safe_attrs_only=False` keeps `javascript:` in `srcdoc` and SVG animation values, and `comments=False` keeps a comment that closes `<noscript>` (GHSA-5gvf-7wqf-r4cv, GHSA-vfhw-gfwp-vxfj, medium, lxml_html_clean 0.4.6)**](alerts/2026-07-08-integration-deploy-mcp-boundaries-ghsa.md)
- [**Langflow MCP tool-interface admin-check-after-build, Host-header internal-client SSRF, and query-string credential log leak (GHSA-mhqr-6rm2-mjgp, GHSA-mh7g-pmw7-65vw, GHSA-8vgg-2v64-cxf3, GHSA-xgjh-p64m-9p4r, high/medium, Langflow 1.0.0-1.13.0)**](alerts/2026-06-19-langflow-mailpit-outerbase-miniflux-render-boundaries-ghsa.md)
- [**Rack multipart boundary extraction is a substring match, not a parameter parse: `boundary=` inside another parameter's value, quoted-boundary truncation at `,`/`;`, and whitespace-in-boundary all bypass WAF/proxy inspection (GHSA-r243-pfwh-7rpx, CVE-2026-142594, low, all supported versions)**](alerts/2026-05-13-parser-resource-http-and-rack-boundary-batch-ghsa.md)
- [**Rack multipart CRLF in Content-ID-derived parameter names: folded Content-ID fallback branch left unfolded, raw CRLF reaches the params hash (GHSA-frgv-948x-h96g, CVE-2026-142590, medium, Rack 3.1.16+/3.2 and 2.2)**](alerts/2026-05-13-parser-resource-http-and-rack-boundary-batch-ghsa.md)
- [**AG2 SandboxShellTool ignore list does not cover recursive grep/diff: `grep -r KEY .` prints .env, *.key, secrets/** while `cat .env` is refused (GHSA-xhqj-2fcc-8vf7, CVE-2026-141554, low, ag2 1.3.1/1.3.2)**](alerts/2026-06-09-shell-quote-newline-operator-boundary-ghsa.md)
- [**Waline UserList stored XSS: unescaped commenter nick/link fields concatenated into innerHTML, unauthenticated commenter executes in every widget visitor (CVE-2026-64671, high, @waline/client <= 3.16.3)**](alerts/2026-05-09-render-markdown-and-preview-boundary-batch-ghsa.md)
