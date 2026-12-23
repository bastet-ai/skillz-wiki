---
title: "Vaadin wave (10 GHSAs): raw-body upload limit bypass and session lock leak"
---

# Vaadin wave (10 GHSAs): raw-body upload limit bypass and session lock leak

**Wave in one line:** Ten Vaadin advisories published 2026-12-18 through 2026-12-22 split across three operator boundaries: the upload limit gate only understands multipart bodies, a non-integer `v-uiId` throws while the session lock is held, and several component-level trusts put attacker-controlled keys, file names, SVG markup, or chart JSON where the framework treats them as trusted code or configuration.

Source: GitHub Security Advisories, Vaadin wave 2026-12-18 through 2026-12-22: [GHSA-g2p2-75pc-2pm6](https://github.com/advisories/GHSA-g2p2-75pc-2pm6), [GHSA-xfv2-cqh5-2wc4](https://github.com/advisories/GHSA-xfv2-cqh5-2wc4), [GHSA-q4r3-45q2-2846](https://github.com/advisories/GHSA-q4r3-45q2-2846), [GHSA-25pm-c39m-65gr](https://github.com/advisories/GHSA-25pm-c39m-65gr), [GHSA-gw7g-m6j7-48mw](https://github.com/advisories/GHSA-gw7g-m6j7-48mw), [GHSA-4j9p-q6f9-vmwg](https://github.com/advisories/GHSA-4j9p-q6f9-vmwg), [GHSA-hcrc-q55c-m29x](https://github.com/advisories/GHSA-hcrc-q55c-m29x), [GHSA-gwfx-7pfc-xg68](https://github.com/advisories/GHSA-gwfx-7pfc-xg68), [GHSA-7574-87vg-px7c](https://github.com/advisories/GHSA-7574-87vg-px7c), [GHSA-cfx6-c7xx-c77g](https://github.com/advisories/GHSA-cfx6-c7xx-c77g). Version fields are filled for most legs, so the advisory pages are the canonical band source; several lines are out of maintenance with no fix.

| Leg | Advisory / CVE | Severity | Boundary | Fixed / affected notes |
| --- | --- | --- | --- | --- |
| Raw-body upload limits | GHSA-g2p2-75pc-2pm6 / CVE-2026-149638 | High | Request-size, file-size and file-count limits enforced only for `multipart/form-data` | Fixed 25.3.10, 24.10.16, 24.9.28, 24.7.22, 24.4.31, 23.6.22, 14.14.12; 25.4.0-rc5. Vaadin 10 and 22 lines have no fix |
| Framework 8 session lock | GHSA-xfv2-cqh5-2wc4 / CVE-2026-110803 | High | `v-uiId` non-integer makes `Integer.parseInt` throw while the session lock is held | `vaadin-server` 8.16.0 to 8.31.1, fixed 8.32.2; no auth beyond a session cookie |
| Reserved `@v-` JSON keys | GHSA-q4r3-45q2-2846 / CVE-2026-149639 | Low | JSON parameter keys starting `@v-` in `executeJs`, `callJsFunction`, `JsFunction` | Vaadin 25.0 to 25.2 affected; fixed 25.3.10 and 25.4.0-rc5; 24 and older not affected |
| Rich-text editor Quill video embed | GHSA-25pm-c39m-65gr / CVE-2026-120350 | Medium | `asDelta()` persisted Quill 2.0.3 content with an iframe video embed | Fixed 25.2.13, 25.3.5; 25.0 and 25.1 out of maintenance |
| Push endpoint CORS | GHSA-gw7g-m6j7-48mw / CVE-2026-110737 | Low (CVSS v4 2.3) | Push endpoint reflects `Origin` with credentials; Atmosphere `DROP_ACCESS_CONTROL_ALLOW_ORIGIN_HEADER` unset | Affects Flow and Framework 7.1.0+; not the WebSocket transport; exact fixed thresholds in the advisory |
| Icon SVG sink | GHSA-4j9p-q6f9-vmwg / CVE-2026-136173 | Low | `<vaadin-icon src>` and Flow `SvgIcon` render fetched SVG with Lit `unsafeSVG` | Multi-line 24.2 onward affected; fixed thresholds in the advisory |
| Download file name | GHSA-hcrc-q55c-m29x / CVE-2026-120326 | Low | `DownloadEvent.setFileName` / `inline` insert an unescaped name inside a quoted Content-Disposition value | Fixed 24.9.26, 24.10.14, 25.2.13, 25.3.5 |
| Deep merge prototype pollution | GHSA-gwfx-7pfc-xg68 / CVE-2026-91860 | Medium | Vaadin Charts and Component Base deep merge writes onto `Object.prototype` | Fixed thresholds in the vendor advisory |
| Spreadsheet comment authorization | GHSA-7574-87vg-px7c / CVE-2026-93547 | Medium | Authenticated spreadsheet viewer can add or replace cell comments on protected and locked sheets | Fixed thresholds in the vendor advisory |
| Highcharts bundled version | GHSA-cfx6-c7xx-c77g / CVE-2026-107588 | Low | Vaadin Charts bundles Highcharts 9.2.2 or 12.2.0 with five Highsoft issues | Fixed Vaadin releases apply workarounds only; Highcharts version in the dependency tree is unchanged |

## Upload limits only cover multipart bodies

Vaadin Flow enforced request size, file size, and file count limits configured on an `UploadHandler` or the legacy `StreamReceiver` only when the upload arrived as `multipart/form-data`. A raw request body was passed through without those checks.

Operational consequences:

- Since Vaadin 25.0 the Upload component sends raw request bodies by default, so an ordinary form upload and an attacker-crafted request take the same path. On earlier versions the attack needs a crafted request, which means the handler URL must be discovered from the page or from the upload component's client-side configuration.
- The precondition is narrow but common: the application must configure upload limits and the upload view must be reachable. If it is reachable without login, no authentication is needed.
- A body of any size exhausts memory or disk, and a handful of concurrent requests is enough to take the server down. Report as an availability finding with the exact handler URL, configured body shape, and raw-body proof.
- Servlet container and Spring multipart limits do not cover this path: Tomcat `maxPostSize`, Jetty form limits, and `spring.servlet.multipart.*` all apply to form or multipart parsing. A reverse-proxy body cap or a servlet filter that rejects or caps raw bodies is the interim control.
- Fixed releases: Vaadin 25.3.10, 24.10.16, 24.9.28, 24.7.22, 24.4.31, 23.6.22, 14.14.12, and 25.4.0-rc5. The 10 and 22 lines got no fix.

Probe order for a lab app: confirm the upload view and configured limits, capture the multipart request, replay the same body as `application/octet-stream` with an oversized marker, then send a second concurrent request. Negative control is the multipart request at the same size, which should hit the limit.

## Session lock leak on a non-integer `v-uiId`

Vaadin Framework 8 parses `v-uiId` with `Integer.parseInt` while holding the session lock. A non-integer value throws before the lock is released, so the container thread returns to its pool still owning the lock. Every later request to that session blocks forever, and repeating the request exhausts the thread pool and takes the application down. There is no authentication requirement beyond a session cookie.

This is a small input-validation bug with a large thread-state effect, so the useful pentest pattern is the request sequence, not a payload:

1. Obtain any valid session cookie (anonymous sessions count on most Vaadin 8 deployments).
2. Establish a baseline request that shows normal response timing for that session.
3. Send a request with a non-integer `v-uiId`, then a valid `v-uiId` request with a short timeout. The second one hangs while the lock is never released.
4. Verify that a fresh session on the same instance remains healthy, then repeat to observe pool exhaustion.

Workaround before patching: reject requests whose `v-uiId` is not an integer in a `VaadinServlet.service()` override. Affected versions: `vaadin-server` and `vaadin-server-mpr-jakarta` from 8.16.0 and 8.18.0 respectively, fixed in 8.32.2. Vaadin 10 and later and Vaadin Framework 7 are not affected.

## Reserved `@v-` keys in JSO invocation parameters

On Vaadin 25.0 to 25.2, JSON objects whose keys start with `@v-` are reserved internal shapes. If an application passes a JSON object with attacker-controlled keys into `executeJs`, `callJsFunction`, or a `JsFunction` parameter:

- On 25.2 and 25.3 the reserved structure can run script, so data stored by one user can execute in another user's session when viewed.
- On 25.0 and 25.1 it cannot run script but can make the page call its own server callbacks or reference other page elements.

This is a key-namespace collision between application data and framework metadata, the same family as prototype pollution. Test with a benign marker key (for example a key named `@v-` plus a known property name) and compare how the generated JavaScript treats it. Fixed in Vaadin 25.3.10 (flow-server 25.3.11) and 25.4.0-rc5; 25.0 to 25.2 got no fix. Workaround: pass untrusted objects as a JSON string and parse them inside the script, or strip every key starting with `@v-` before passing it.

## Rich-text editor: Quill 2.0.3 video embed survives `asDelta()`

Only content persisted through `asDelta()` is affected. The default HTML value from `setValue` / `getValue` is sanitized on the server against a safelist that permits no iframe, so the embed does not survive that path. Quill 2.0.3 is bundled at a fixed version, so upgrading Quill itself cannot fix it; the fix is in `@vaadin/rich-text-editor` 25.2.17 and 25.3.5 (Vaadin 25.2.13 and 25.3.5).

Validation approach: store a delta containing a video embed with an owned benign marker, then view the stored value. The advisory describes a browser parser differential in the embedded iframe path, so test both the server-side delta sanitizer and the live DOM result. Never use a production document or another user's session.

## Push endpoint: reflected Origin with credentials

The push endpoint reflects the request `Origin` into `Access-Control-Allow-Origin` and also emits `Access-Control-Allow-Credentials: true` unless `org.atmosphere.cpr.dropAccessControlAllowOriginHeader` is set. Exploitation needs the push identifier, and the issue is not present in the WebSocket transport. It is present in every Flow release and in Vaadin Framework from 7.1.0.

A cross-origin page can therefore make credentialed calls to the push endpoint when the origin is accepted and the push identifier is known. Enumerate push identifiers from page bootstrap state and compare browser cross-origin behavior against a valid session. In Spring Boot the Vaadin servlet must be registered explicitly for the init parameter to apply, which is a useful configuration fingerprint.

## Icon SVG, file name, prototype pollution, spreadsheet comments, bundled Highcharts

- **Icon SVG sink (GHSA-4j9p-q6f9-vmwg):** `<vaadin-icon src>` fetches an SVG and renders it with Lit `unsafeSVG` without sanitization, so SVG event-handler attributes execute script in the application origin when the application binds `src` to attacker-influenced data. Flow `SvgIcon` constructors and `setSrc` reach the same sink. Use a marker SVG with a harmless event handler and an owned callback or DOM marker.
- **Download file name (GHSA-hcrc-q55c-m29x):** `DownloadEvent.setFileName` and `inline` place a file name inside a quoted Content-Disposition value without escaping quotes, backslashes, or control characters. The practical case is re-serving an uploaded file under the name the user uploaded. Test with a double quote and a `filename*=` parameter; the browser can be made to choose a different saved name or extension. Reject or escape quotes, backslashes, and control characters before passing a name.
- **Deep merge prototype pollution (GHSA-gwfx-7pfc-xg68):** Vaadin Charts and Component Base deep merge helpers write onto `Object.prototype` when the application merges an untrusted object into chart configuration or a component's `i18n` property. Use a `__proto__` marker and a harmless property, and check for cross-object visibility in a lab page.
- **Spreadsheet comment authorization (GHSA-7574-87vg-px7c):** A missing authorization check lets an authenticated user add or replace cell comments on a sheet with protection enabled, including locked cells. Writing a comment to a non-existent cell also creates the row and cell. Test with a lab spreadsheet and a second ordinary user; the security boundary is the sheet protection state, not the comment content.
- **Bundled Highcharts (GHSA-cfx6-c7xx-c77g):** Vaadin Charts bundles Highcharts 9.2.2 or 12.2.0 and five Highsoft issues reach it: prototype pollution through dotted `series.keys` paths, XSS through `credits.href`, `breadcrumbs.style`, HTML text parsing while printing, and `xlink:href` in exported charts. Applications are affected where attacker-controlled data reaches chart configuration. The fixed Vaadin versions apply Highsoft's recommended workarounds at load time and keep the same Highcharts version, so a dependency scan still reports 9.2.2 or 12.2.0 on a fixed release.

## Operator rules

- **Fingerprint before choosing a leg.** Extract the Vaadin platform and Flow Server versions from the application's dependency manifest or build metadata, then map to the fixed thresholds above. The 24.x and 25.x lines have different affected sets for the component legs, and several 25.0 to 25.2 lines received no fix.
- **Treat request-body parsing as the limit gate, not the multipart parser.** On any Vaadin upload surface, send the same body as multipart and raw, and diff limit enforcement. Check the reverse proxy's raw-body cap separately.
- **Reserved-key and prototype keys are data-to-code boundaries.** Submit `@v-` keys, `__proto__`, and dotted chart keys as ordinary application data and observe whether the framework consumes them as metadata.
- **A single session can take down a shared thread pool.** When testing Vaadin 8, capture the lock-held hang with a short timeout and compare against a fresh session; do not run the repeat loop against a production pool.
- **User-supplied names and SVG are server-to-browser sinks.** Test file-name round trips and icon `src` with marker-only content and owned callbacks.

!!! warning "Authorized validation only"
    Use a disposable Vaadin lab application at the matching minor version, lab accounts, marker-only uploads, harmless SVG, and owned callback listeners. Do not run raw-body floods, lock-exhaustion loops, or prototype-pollution payloads against shared deployments.
