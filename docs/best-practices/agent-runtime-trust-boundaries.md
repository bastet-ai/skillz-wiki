# Agent Runtime Trust Boundaries Need Final Guards

**Date**: 2026-04-29  
**Status**: Durable guidance

Agent runtimes have more than one trust boundary: model-visible tools, workspace configuration, per-channel callbacks, browser profiles, paired devices, MCP/LSP helpers, and operator-only gateway settings. A single early policy pass is not enough if later merge steps, config loaders, or callback adapters can reintroduce privileged behavior.

This guidance distills a cluster of OpenClaw advisories published for the 2026.4.20 release. The reusable lesson is broader than one product: every path that turns untrusted workspace state or model-influenced input into runtime authority needs a final guard at the point of effect.

## Risk pattern

- **Policy bypass after filtering**: bundled MCP/LSP tools or helper capabilities are appended after the normal allow/deny pipeline.
- **Workspace-to-runtime escalation**: `.env` files or workspace config override host/runtime-control variables, API hosts, loader hooks, or child-process startup behavior.
- **Model-to-operator config drift**: agent-accessible config mutation paths can persist changes to sandboxing, auth/TLS, plugin enablement, SSRF policy, MCP servers, hooks, or filesystem hardening.
- **Callback trust confusion**: channel card actions, paired-device sessions, or cron awareness events are reclassified as a more trusted context than the caller actually has.
- **Strict-mode SSRF gaps**: profile creation or media-upload paths normalize URLs but skip the same SSRF checks enforced by later or alternate paths.

## Defensive rules

- Run a **final effective tool-policy pass** after all dynamic tools, bundled MCP/LSP helpers, compaction tools, and per-agent overrides are merged.
- Reserve runtime-control namespaces such as `OPENCLAW_*`, loader hooks, and API host overrides from workspace dotenv/config injection.
- Filter child-process environments through a denylist for startup-sensitive variables like `NODE_OPTIONS`, `LD_PRELOAD`, `DYLD_*`, `BASH_ENV`, and language-specific preload hooks.
- Treat sandbox policy, auth/TLS, plugin enablement, hook routing, SSRF policy, MCP server config, and filesystem hardening as **operator-trusted settings** that model-driven config mutation cannot change.
- Resolve channel context from authoritative metadata before dispatching callbacks; never infer DM/group policy from a replayable card payload alone.
- Preserve untrusted labels when isolated automation emits awareness/system events into a user session.
- Apply SSRF validation at **creation time and use time** for browser profiles, media uploads, webhook destinations, and configured base URLs.

## Validation checklist

- Can a workspace `.env` alter runtime behavior, update flow paths, API destinations, or process startup code?
- Does every tool source pass through the same final allow/deny/profile policy after dynamic expansion?
- Are operator-trusted config paths blocked for model-driven patch/apply operations, including arrays and per-agent overrides?
- Do paired-device and channel-callback actions prove caller scope before operating on global state?
- Are untrusted automation outputs visibly labeled as untrusted when surfaced in another session?
- Do strict SSRF rules run before a URL is stored, not only before it is fetched?

## References

- GitHub advisory: <https://github.com/advisories/GHSA-7jm2-g593-4qrc>
- GitHub advisory: <https://github.com/advisories/GHSA-qrp5-gfw2-gxv4>
- GitHub advisory: <https://github.com/advisories/GHSA-h2vw-ph2c-jvwf>
- GitHub advisory: <https://github.com/advisories/GHSA-mj59-h3q9-ghfh>
- GitHub advisory: <https://github.com/advisories/GHSA-hxvm-xjvf-93f3>
- GitHub advisory: <https://github.com/advisories/GHSA-72q8-jcmc-97wx>
- GitHub advisory: <https://github.com/advisories/GHSA-j4c5-89f5-f3pm>
- GitHub advisory: <https://github.com/advisories/GHSA-xrq9-jm7v-g9h7>
- GitHub advisory: <https://github.com/advisories/GHSA-c4qg-j8jg-42q5>
- GitHub advisory: <https://github.com/advisories/GHSA-57r2-h2wj-g887>

## November 30 follow-up: AIL Framework MISP/WebHook exporter SSRF (CVE-2026-138678 / [GHSA-4w43-m4hp-cf3f](https://github.com/advisories/GHSA-4w43-m4hp-cf3f), medium)

- **AIL Framework before the fix, authenticated users configure arbitrary outbound HTTP/HTTPS destinations for MISP event export and WebHook notifications.** The prior validation only checked that the URL used an `http` or `https` scheme and contained a netloc, never whether the resolved IP was public. The application followed HTTP redirects and permitted proxy connections, and DNS resolution was performed only at configuration time, not re-verified at connection time. Any authenticated user with the ability to save a MISP URL or a Tracker webhook URL could direct the server to make requests to internal or private network addresses (loopback, RFC 1918, link-local, cloud metadata endpoints), effectively enabling SSRF against the deployment's internal network.
- **Rules:** (1) Enumerate every user-configurable outbound-fetch field (MISP URL, webhook URL, tracker endpoint, base URL, callback URL) and test each independently, not just the obvious "URL" input. (2) The validation battery for each: scheme check (`http`/`https` only, no `file:`, `gopher:`, `data:`), netloc presence, resolved-IP classification (public vs RFC1918/loopback/link-local/metadata), redirect handling (does the redirect target get re-validated?), proxy handling (does the proxy itself get validated?), and DNS-rebinding (does the resolver get re-checked at connection time, or only at config time?). (3) DNS resolution at config time only is a standing gap: a hostname that resolves to a public IP at save time can rebind to a private IP at fetch time. (4) Redirects and proxies are two more paths to reach internal services even when the initially configured URL appeared public, so the redirect-target and proxy-target legs need the same battery as the initial URL. (5) The MISP exporter is a good fingerprint: it is a server-side outbound fetch driven by user-supplied config, so the same shape applies to any "export to external service" or "notify external webhook" feature.
- **Validation boundary:** your own lab AIL Framework instance, your own callback listener, and synthetic internal canary services only; never exfiltrate real MISP events or real webhook payloads.
