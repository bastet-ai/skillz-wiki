---
title: Electron renderer, session, protocol, and platform-authority boundaries
---

# Electron renderer, session, protocol, and platform-authority boundaries

Sixteen August 5 Electron advisories expose a reusable desktop-application testing pattern: an app may declare renderer, origin, iframe-sandbox, child-window, DevTools, session, path, process-signing, or GPU-process boundaries while a later Electron API makes its decision from different authority data. Validate the exact transition with a disposable app, inert fixtures, and patched sinks rather than accessing files, devices, credentials, or host privileges.

Primary validation seeds:

- context bridge isolation bypass [GHSA-h7rp-cf8h-j98x](https://github.com/advisories/GHSA-h7rp-cf8h-j98x);
- untrusted `window.open()` feature strings reaching privileged `BrowserWindow` options [GHSA-v93f-fgjr-hjrj](https://github.com/advisories/GHSA-v93f-fgjr-hjrj);
- custom-protocol cross-origin reads [GHSA-v3j7-r9gq-3gjw](https://github.com/advisories/GHSA-v3j7-r9gq-3gjw);
- iframe permission-origin confusion [GHSA-9pf5-hg6p-4pwp](https://github.com/advisories/GHSA-9pf5-hg6p-4pwp) and native-autofill UI positioning [GHSA-x8rc-wpg4-grpf](https://github.com/advisories/GHSA-x8rc-wpg4-grpf);
- HTTP redirect into the local-file loader [GHSA-v64r-4m7r-3mvq](https://github.com/advisories/GHSA-v64r-4m7r-3mvq);
- `ProtocolResponse.url` default-session cache reuse [GHSA-r4w5-6pfg-jxp5](https://github.com/advisories/GHSA-r4w5-6pfg-jxp5) and extension APIs crossing session boundaries [GHSA-m55f-7gqj-fr98](https://github.com/advisories/GHSA-m55f-7gqj-fr98);
- `shell.openPath()` embedded-NUL path disagreement [GHSA-5c9j-mhmv-5xgx](https://github.com/advisories/GHSA-5c9j-mhmv-5xgx);
- spoofable macOS same-signed-parent checks [GHSA-jm7p-cc5g-qwxx](https://github.com/advisories/GHSA-jm7p-cc5g-qwxx);
- off-screen rendering geometry trusted across the GPU/main-process boundary [GHSA-pfmc-3mgc-p6fp](https://github.com/advisories/GHSA-pfmc-3mgc-p6fp);
- sandboxed-iframe popup and external-protocol decisions that lose frame sandbox state [GHSA-9f4c-93c8-jc8g](https://github.com/advisories/GHSA-9f4c-93c8-jc8g) and [GHSA-p2rr-rvmm-c5fp](https://github.com/advisories/GHSA-p2rr-rvmm-c5fp);
- DevTools dock-mode data reaching frontend JavaScript [GHSA-4f78-qhmw-8j8m](https://github.com/advisories/GHSA-4f78-qhmw-8j8m) and reveal-in-file-manager requests reaching a platform shell-open sink [GHSA-f2r8-jv7c-xqmp](https://github.com/advisories/GHSA-f2r8-jv7c-xqmp); and
- context-bridge object copies honoring attacker-influenced prototype setters [GHSA-ff2p-hmqr-hxm4](https://github.com/advisories/GHSA-ff2p-hmqr-hxm4).

!!! warning "Disposable Electron apps and denied sinks only"
    Use synthetic renderer content, canary protocol bodies, owned HTTP redirectors, temporary files, fake permission/device identifiers, empty browser sessions, detached UI screenshots, and patched file/process/device/extension sinks. Never read host files, request real camera or microphone access, load unknown extensions, inherit production TCC/keychain authority, compromise a GPU process, or execute renderer, preload, Node.js, or shell code.

## 1. Map the authority graph before testing

Inventory each `BrowserWindow`, `WebContents`, `WebFrameMain`, `session`, custom scheme, extension, and main/preload IPC handler. Record at least:

| Component | Authority data to capture | Dangerous transition |
| --- | --- | --- |
| renderer and iframe | top origin, frame origin, sandbox, `contextIsolation`, `nodeIntegration` | untrusted JavaScript to preload/main capability |
| iframe navigation | raw URL, sandbox tokens, user activation, OpenURL disposition | sandboxed content to popup or external application |
| child-window creation | opener origin, raw feature string, parsed options, handler override | web content to main-process file/network option |
| `contextBridge` API | exposed method, Promise return, IPC channel, argument schema | page object/prototype state to isolated-world invocation |
| DevTools | caller, target `webContents`, raw dock mode, extension trust, reveal target | renderer/extension data to DevTools frontend or platform shell |
| custom protocol | scheme privileges, handler session, request origin, response URL/session | remote origin to custom data or another network/cache partition |
| `net.fetch()` / `net.request()` | initial URL, every redirect target, final scheme and resource class | approved remote URL to local resource |
| permission handler | top frame, requesting frame, `requestingOrigin`, `details.securityOrigin` | child-frame request to camera/microphone/serial authority |
| extension | loading session, target tab session, target frame | extension privilege crossing an intended partition |
| `shell.openPath()` | raw string, validation result, platform API argument | approved filename to a different platform-parsed path |
| macOS launch | actual parent PID, code-sign identity, fuses, environment | local process to signed-app authority |

Do not treat secure-looking flags as proof. The question is whether the value used by the final privileged API is bound to the same frame, session, origin, path, or process that the app approved.

## 2. Test context-bridge Promise wrappers without executing the bypass

The context-isolation record applies when untrusted content can call Promise-returning functions exposed through `contextBridge`, a common wrapper around `ipcRenderer.invoke`. Build an affected and fixed Electron fixture with:

- one sandboxed test window loading only local inert HTML;
- a preload that exposes one Promise-returning method whose implementation returns a random marker;
- a patched bridge/IPC sink that records world identity, receiver/prototype identity, channel, and arguments; and
- no filesystem, process, network, clipboard, credential, or native-module capability.

Run ordinary calls plus controlled modifications to page-world function binding/prototype behavior. A bounded positive is **page-world state changes the invocation path so the recorder observes isolated-world object or capability access that the fixed build rejects**. Stop there. Do not expose `require`, `ipcRenderer`, shell calls, environment variables, or a command primitive.

Test sandboxed and unsandboxed windows separately. The advisory says unsandboxed or Node-integrated renderers may turn isolation failure into Node.js access, but that stronger result must not be inferred from an isolated-world marker alone.

## 3. Build a frame-origin permission matrix

For camera, microphone, serial, and, as of the October 21 Electron advisory wave, **HID and USB** ([GHSA-fw47-9c62-h3vw](https://github.com/advisories/GHSA-fw47-9c62-h3vw) / CVE-2026-113800, fixed 45.0.0-alpha.5/44.3.0/43.7.0/42.11.3: `setPermissionCheckHandler` received the top-level frame's origin for hid/usb checks made from an iframe, so an origin-gated app granted an embedded frame device access intended for the top page; same class as the earlier iframe permission-origin leg, two more features added to the tested set. Audit note: the vendor's own workaround points at the right place, decide in `select-hid-device`/`select-usb-device` using `details.frame`, i.e., the *selector* callbacks carry the true frame while the *check* handler may not, test both entry points separately), permission checks, use fake permission requests or patch the grant callback before it reaches a device. Test:

| Top frame | Requesting frame | Delegation | Decision fields to compare |
| --- | --- | --- | --- |
| trusted A | trusted A | direct | `requestingOrigin`, `securityOrigin`, frame identity |
| trusted A | owned cross-origin B | absent | same fields plus deny reason |
| trusted A | owned cross-origin B | explicit | same fields plus delegated feature |
| owned B | trusted A | nested control | same fields plus top-frame identity |

A positive for the origin-confusion advisory is **the vulnerable handler receives or authorizes from origin A while the actual requesting frame is B**, with a patched permission sink recording the would-be decision. No physical device should be opened.

For the native-autofill record, render a fake trusted button and a cross-origin owned iframe in a detached test window. Capture frame bounds, requested popup geometry, final native-widget bounds, and a screenshot containing no credentials. Report only if the child can place the native widget outside its own rectangle over trusted UI. Do not solicit or enter real autofill data and do not turn the fixture into a credential prompt.

### Child-window feature-string authority

The `window.open()` follow-up applies only when untrusted content can create a child window and the app does not deny the request or replace every child option in `setWindowOpenHandler`. Use a disposable app whose opener loads only owned inert HTML. Patch `BrowserWindow` construction and every file/network-consuming option before any resource is opened.

For each test, capture:

1. opener URL, origin, frame identity, and trust class;
2. raw `window.open()` feature string;
3. Electron's parsed child-window options;
4. the handler result and `overrideBrowserWindowOptions` value;
5. the final option object delivered to the patched constructor; and
6. any file or network authority that the option would have selected.

Compare an omitted handler, a handler that returns `allow` without overrides, an explicit allowlist override, and a deny control. Use ordinary display options as negative controls and inert synthetic path/URL markers for options that can cause main-process access. A bounded positive is **untrusted feature string -> non-allowlisted privileged option survives parsing -> patched main-process constructor or resource recorder receives the attacker-selected marker**. Do not name or open a host file, contact an unowned URL, or create an actual privileged child.

Keep the claim narrow: feature parsing reaching a denied file/network recorder proves option-authority injection. It is not renderer code execution, Node.js access, file disclosure, or SSRF unless the application's real downstream behavior is separately demonstrated with authorized synthetic resources.

## 4. Separate custom-scheme access from protocol-handler authorization

Register a canary scheme with combinations of `supportFetchAPI` and `corsEnabled`. Return only a random response marker. From same-origin and owned cross-origin frames, record:

1. request initiator origin and frame;
2. scheme privilege registration;
3. `Origin` header delivered to the handler;
4. handler authorization decision;
5. browser CORS decision; and
6. whether the page can read the marker body.

The relevant positive is **an owned cross-origin page reads the full custom-scheme marker when fetch support is enabled but CORS is not enforced**. A request reaching the handler without readable response data is not the same impact. Keep protocol-level CORS and application-level origin authorization as separate controls.

## 5. Trace every redirect to its final resource class

Patch the local-resource loader to return a synthetic marker keyed to a temporary path; do not let it open the filesystem. Use an owned HTTP server that produces one-hop and multi-hop redirects. Record the initial URL, each status and `Location`, normalized redirect URL, final scheme, loader selected, and whether the app forwards the response body.

Exercise:

- no redirect and same-origin HTTP controls;
- cross-origin HTTP redirects;
- remote-to-custom-scheme and remote-to-local-resource canaries;
- `redirect: "follow"`, `"manual"`, and `"error"`; and
- both `net.fetch()` and `net.request()` paths used by the target.

A bounded positive is **attacker-influenced remote URL -> redirect accepted -> patched local loader selected -> synthetic local marker returned to the app's response sink**. Do not name, select, or read a real local file. If the app consumes a status only and never exposes the body, report the reachable loader transition without claiming file disclosure.

## 6. Prove session isolation with paired markers

Create two in-memory or temporary partitions, A and B. Seed each cache with a different random body for the same owned URL. Register the custom protocol only in B and return a `ProtocolResponse.url` without an explicit session, then repeat with B supplied explicitly.

Capture:

- protocol-handler registration session;
- response `url` and explicit/implicit `session` field;
- network request session;
- cache key and cache-hit partition; and
- body-marker hash returned to the caller.

A positive is **handler in B -> omitted response session -> default-session/A cache marker returned**, while the explicit-B and fixed-build controls return B. Use marker hashes, not body content, in evidence.

For extension boundaries, load a locally authored inert extension into A and create marker-only tabs in A and B. Replace navigate, script, and tab-read operations with recorders. A positive requires an A extension resolving a B target and reaching a recorder that the fixed build denies. Never load third-party extensions or read real page content.

## 7. Compare string validation with platform path consumption

For `shell.openPath()`, use only temporary files with random names and patch the final platform-open call. Build a byte-aware table containing:

- raw JavaScript string and UTF-16 code units;
- embedded-NUL location;
- extension/allowlist decision;
- any `fs.stat()` or equivalent result;
- argument observed by the platform-open recorder; and
- which temporary canary would be selected.

Compare ordinary paths, allowed and disallowed-looking suffixes, an embedded NUL between them, and platform separator variants. A positive is **string validator approves one apparent suffix while the platform recorder selects the prefix before the NUL as a different file identity**. Do not open an application, executable, document, URL handler, or host file.

This is a parser differential, not generic path traversal. Keep extension-policy bypass, path canonicalization, and actual application launch as separate claims.

## 8. Treat process-sign identity as an authenticated channel

The macOS record is relevant only when an app enables fuse restrictions that permit `ELECTRON_RUN_AS_NODE` or `NODE_OPTIONS` behavior for a same-signed parent. Use a disposable, ad-hoc-signed fixture with no entitlements and fake environment markers. Patch startup before Node option processing.

Record actual parent PID, executable identity, signing requirement, audit-token/process ancestry data, result of Electron's parent check, restricted environment variables present, and denied startup decision. Compare intended same-signed parent, unsigned control parent, and the affected-versus-fixed behavior described by the advisory.

A bounded positive is **a differently signed local process is classified as an allowed same-signed parent and its fake restricted variable reaches the startup recorder**. Never run under a production app signature, request TCC entitlements, access Keychain, or execute a Node option.

## 9. Keep GPU memory-safety validation non-exploitative

The off-screen rendering record requires a separately compromised GPU process and is not a normal renderer-to-main-process primitive. First determine whether `webPreferences.offscreen` is enabled. If authorized source-level validation is needed, patch image creation and shared-memory reads, then feed synthetic geometry/stride/size metadata into an isolated harness.

Record declared dimensions, computed byte requirement, shared-memory allocation size, checked arithmetic result, and denied image creation. An affected build accepting geometry whose required range exceeds the supplied buffer is sufficient. Do not exploit a GPU process, read adjacent memory, or run a crash against a shared desktop session.

## 10. Replay iframe sandbox decisions at the final navigation sink

The popup and external-protocol follow-ups apply when owned untrusted content runs in a sandboxed iframe and Electron later handles a new-window or external-protocol navigation without preserving that frame's sandbox restrictions. Build a local fixture with a top frame and child frame on distinct owned origins. Vary only `allow-popups`, user activation, URL class, and the application's permission/window handler.

Patch `BrowserWindow` creation and the platform external-open call before either can act. For every attempt, record:

1. top-frame and initiating-frame origins;
2. the complete iframe sandbox-token set;
3. user-activation state and navigation disposition;
4. raw and normalized URL plus whether it selects an ordinary owned HTTPS route or an inert test protocol;
5. `setWindowOpenHandler` or `setPermissionRequestHandler` input and result; and
6. whether the denied child-window or platform-open recorder was reached.

Use an iframe without `allow-popups` as the positive candidate, an otherwise identical iframe with explicit permission as a behavior control, and explicit-deny handlers as policy controls. A bounded positive is **the affected build loses the initiating frame's sandbox state and reaches the patched popup or external-open recorder while the fixed build denies the same event**. Never register or invoke a real application protocol, launch a process, or navigate outside owned origins. Popup reachability and external-application reachability are separate findings.

## 11. Trace DevTools parameters to frontend and platform authority

For dock-mode injection, first prove that untrusted application data can influence `webContents.openDevTools({ mode })` or invoke the equivalent operation on an embedded `<webview>`. Patch the DevTools frontend command/evaluation boundary and submit fixed allowlisted modes plus inert delimiter-bearing marker strings. Capture the raw mode, serialized frontend message, parsed value, selected DevTools operation, and denied evaluator record. A positive is **the marker changes frontend command structure or reaches a script-evaluation recorder on the affected build but is treated as data or rejected on the fixed build**. Do not execute JavaScript, expose Node.js, or infer host code execution from the parser differential alone.

The reveal-in-file-manager record has a different prerequisite: the tester must already control script in the DevTools frontend, such as through a deliberately authored lab extension. Use only an inert temporary file and patch both reveal and shell-open platform calls. Record requested action, target identity, chosen platform API, and affected-versus-fixed result. A positive is **a reveal request selects the shell-open recorder rather than the file-manager reveal recorder**. This proves a DevTools-to-platform action mismatch, not that ordinary page JavaScript can execute native files. Never load an unknown extension or open the marker.

## 12. Test object-copy semantics across `contextBridge`

This follow-up applies when a preload-exposed API accepts object arguments from untrusted content and reads their properties without own-property checks. Expose a marker-only lab method and patch the downstream capability. Compare plain own-property objects, inherited properties, objects with controlled prototype setters, null-prototype copies, and fixed-build behavior.

Record the page-world object's own keys and prototype identity, every getter/setter callback observed by a no-op recorder, the copied isolated-world object's own keys and prototype, and the marker delivered to the denied capability. A bounded positive is **copying or consuming the argument invokes an inherited attacker-controlled setter or lets inherited state alter the preload decision**, while an own-property/null-prototype control does not. Stop at that callback or marker differential. Do not mutate global prototypes, expose filesystem/process/network capabilities, or call this arbitrary code execution unless a separate authorized application-specific sink proves it.

## Reporting boundaries

- Preserve affected and fixed Electron versions, app flags, frame/session identities, raw-to-normalized values, and the final denied sink.
- A child feature string reaching a privileged option is not file or network access unless a synthetic resource reaches the corresponding owned recorder.
- A context-isolation marker is not automatically Node.js code execution.
- A redirect reaching a local loader is not file disclosure unless a synthetic body reaches an app-controlled response sink.
- A permission-origin mismatch is not real device access; use patched callbacks only.
- Session-cache and extension findings require two distinct partitions and marker identities.
- NUL-path disagreement proves parser mismatch, not arbitrary file execution.
- Parent-sign spoofing must remain inside a disposable unsigned/ad-hoc-signed fixture with no real platform privileges.
- GPU metadata acceptance is enough; never extract process memory or build a crash exploit.
- Preserve the initiating iframe's sandbox tokens through the final popup or external-protocol decision; a handler event alone is not an application launch.
- DevTools dock-mode parsing, DevTools script control, and shell-open selection are three distinct prerequisites and claims.
- A context-bridge prototype callback proves object-boundary policy drift, not host capability access by itself.

## November 11 follow-up: MQTTX desktop, broker-controlled topic names and payloads reach tooltip render in an Electron renderer with nodeIntegration enabled ([GHSA-55f4-qr9r-gp5r / CVE-2026-126495](https://github.com/advisories/GHSA-55f4-qr9r-gp5r), medium, desktop through 1.13.3)

Protocol-client desktop tools (MQTT/AMQP/Kafka/Redis/Browser devs) render **server- or peer-controlled strings** (topic names, payload previews, JSON-tree keys, client IDs) in tooltips and tree widgets. MQTTX published topic names or payloads containing script, victims hovering Topic Tree or JSON tree nodes execute it in the Electron renderer, and this renderer runs with **`nodeIntegration` enabled**, so a stored XSS from anyone who can publish to a subscribed topic becomes local code execution on the analyst's workstation.

Operator rules:

1. **For any protocol-client desktop app, the trust boundary is the protocol peer, not the app's own UI inputs.** A malicious or compromised broker, or write access to any topic a target subscribes to, is the attacker position. Test with your own broker and a victim profile: publish an inert DOM-marker topic name and payload, hover the tree nodes, and record whether the marker executes or renders as text.
2. **`nodeIntegration: true` turns every renderer XSS into host code execution; it is the first thing to check, not the last.** Fingerprint from the app's `package.json`/`main.js` in an installed copy (Electron apps ship unpacked or asar-readable: `npx asar extract app.asar .`), grep `nodeIntegration`, `contextIsolation: false`, `webSecurity: false`. Report the renderer capability gap alongside the XSS; the pairing is the severity.
3. **Tooltip sinks are routinely forgotten by sanitizers that cover the main view.** Include hover/title/aria-label/copy-to-clipboard renderings in the XSS battery for every tree/table widget, the same "render-path-only privacy model" miss family seen on the WP alternate-surface pages.

## November 26 follow-up: SiYuan eight-leg wave, plaintext WebDAV sync as the injection channel into a Node-integrated Electron app ([GHSA-rhmr-p79w-78j3 / CVE-2026-137471](https://github.com/advisories/GHSA-rhmr-p79w-78j3) critical + 7 more, 3.6.2-3.8.11)

SiYuan (local-first notes app, desktop Electron with Node integration) shipped eight advisories at once; the durable axes for any desktop app with a sync/peer channel:

1. **Cleartext sync protocol responses are network-injectable XSS into the renderer.** WebDAV sync error formatting skipped HTML escaping for malformed-response errors, so an on-path attacker altering a plaintext HTTP WebDAV response injects event-handler markup into the Electron notification renderer, executing with Node integration as the logged-in user when the victim manually starts sync ([GHSA-rhmr-p79w-78j3](https://github.com/advisories/GHSA-rhmr-p79w-78j3)); a sibling leg accepts a non-hex 40-byte index id from WebDAV responses and joins it into the repo path unchecked, letting an on-path attacker overwrite workspace `.sy` files ([GHSA-2hww-873x-p7wp](https://github.com/advisories/GHSA-2hww-873x-p7wp)). Rule: for any desktop app with sync, fingerprint the sync transport first (scheme, TLS enforcement, cert validation, hostname verification). Plaintext HTTP sync + renderer-side error rendering = MITM-to-code-exec without ever touching the app's own input surface. Test with your own network position and a hostile sync server you control; never target a real user's sync endpoint.
2. **Client-computable auth cookies are a no-throttle brute-force oracle.** Published docs are protected by `publish-auth-<ID>` cookies the client derives as `SHA-256(ID + password)`; anyone can compute candidates locally and hammer `/api/filetree/getDoc` with no lockout ([GHSA-jhcc-wjvj-5463](https://github.com/advisories/GHSA-jhcc-wjvj-5463)). Audit rule: decode the cookie/token generation formula from frontend JS (it ships to the client anyway); if the formula contains only public ids plus a guessable secret, the protection is offline-crackable and server-side rate limits are the only real gate, test without them.
3. **Shared note packages and AI replies are stored-XSS carriers that reach OS commands.** Handler-named block attributes (`onmouseover`) survive shared `.sy.zip`/Markdown round-trips into the unsanitized preview pane, and the AI chat panel renders assistant replies into `innerHTML`, so prompt-injected model output executes in the Node-integrated renderer ([GHSA-8mjj-857q-w485](https://github.com/advisories/GHSA-8mjj-857q-w485), [GHSA-q78v-7r9v-pqm2](https://github.com/advisories/GHSA-q78v-7r9v-pqm2)). Extends the MQTTX rule above: in desktop note/knowledge tools, test the **file-import and shared-package path** and the **model-reply render path** as separate sinks from user typing; both skip the editor's sanitizer.
4. **Denylist-based copy tools omit whole filesystem roots.** Admin-token holders copy other users' `authorized_keys`, Docker/AWS configs via `globalCopyFiles`/`workspaceCopyFiles` because `/home`, `/mnt`, `/media`, `/snap` were not in the denylist, then read them back through `getFile` ([GHSA-m74q-q7r8-37r6 / CVE-2026-137472](https://github.com/advisories/GHSA-m74q-q7r8-37r6)). Denylist rule from the extraction page applies to copy APIs too: enumerate mount roots, not just `..`. Also `conf.json` at mode 0644 exposes the cleartext admin AccessAuthCode to any local user ([GHSA-69ch-26gg-2vj6](https://github.com/advisories/GHSA-69ch-26gg-2vj6)): after any local foothold, stat app config dirs before hunting tokens elsewhere.

## November 27 follow-up: GNOME Epiphany form autofill, a page-controlled element `id` is sprintf'd into the browser's privileged autofill script world, one quote-break reaches the credential APIs (CVE-2026-77682 / [GHSA-8892-xp9x-wfv3](https://github.com/advisories/GHSA-8892-xp9x-wfv3))

Epiphany's autofill builds a CSS selector by interpolating a form element's `id` attribute (`path.unshift(`#${el.id}`)`) and the browser process later splices that selector into JavaScript with `sprintf`, wrapped in single quotes: `EphyAutofill.fill(PAGE_ID, 'SELECTOR', FILL_CHOICE)`. A crafted `id` like `a'); PAYLOAD; var _('` breaks the string literal and executes in the **private autofill script world**, which hosts the `EphyAutofill` credential APIs and password-manager save/request handlers; the PoC injected credentials into another domain and enumerated permission-granted domains via `Ephy.permissionsManager`.

Operator rules:

1. **The privileged world boundary inside browsers and Electron apps is a string-concatenation boundary waiting for a quote.** Any time web-content-derived strings (ids, names, URLs, titles) are interpolated into code evaluated in a chrome/privileged extension world, test quote-break payloads: `a'); marker; var _('`, backticks into template literals, and `</script>` into innerHTML sinks. This is the MQTTX/SiYuan rule from this page (protocol/peer data into renderer) moved one layer down: the *page itself* is the untrusted protocol peer of the browser's privileged JS worlds.
2. **Score the injected world by the APIs it hosts, not by the page origin.** Autofill worlds hold credential fill/save handlers and permission stores; DevTools-adjacent and update-world contexts hold process handles. When you prove injection into any privileged world, enumerate that world's exposed globals (`Ephy*`, `ipcRenderer`, `require`-adjacents) and report reachability to credential APIs as the impact, as the MQTTX nodeIntegration pairing rule prescribes.
3. Validation: your own browser build/profile, disposable forms on your own pages, inert marker statements and self-owned autofill entries; never inject into a victim profile or touch real credential stores.

## December 8 follow-up: Psono Android credential-provider intents, custom URI schemes, and WebAuthn origin binding (CVE-2026-147391 / [GHSA-5q9f-7vc4-qgfv](https://github.com/advisories/GHSA-5q9f-7vc4-qgfv), CVE-2026-147393 / [GHSA-4cgh-97w9-2w2x](https://github.com/advisories/GHSA-4cgh-97w9-2w2x), CVE-2026-147396 / [GHSA-g82g-34wj-p443](https://github.com/advisories/GHSA-g82g-34wj-p443), CVE-2026-147388 / [GHSA-62vq-p249-4xg8](https://github.com/advisories/GHSA-62vq-p249-4xg8), CVE-2026-147389 / [GHSA-5wgh-v26r-w8mf](https://github.com/advisories/GHSA-5wgh-v26r-w8mf), CVE-2026-147390 / [GHSA-r8q5-hhcj-p2xc](https://github.com/advisories/GHSA-r8q5-hhcj-p2xc))

A six-advisory coordinated wave on Psono Android and the Psono Client browser extension lands on this page's crown-jewel rule: the protocol peer is the trust boundary, and the privileged world boundary inside browsers and Electron apps is a string-concatenation boundary waiting for a quote. Each leg generalizes past Psono:

- **Android credential-provider intents are unauthenticated** (5q9f, CVE-2026-147391): the exported MainActivity accepted `ACTION_SEND` intents containing caller-controlled routing and credential request data without requiring the request to originate from Android Credential Manager or the Autofill framework. Any installed application could invoke the activity directly and impersonate a credential request; if the vault was unlocked and the user selected a credential, the calling application could receive the resulting password credential or passkey assertion. Rule: for any exported Android activity that handles credential requests, validate the caller identity (Credential Manager or Autofill framework), not just the intent shape. Grep fingerprint: `ACTION_SEND`, `ACTION_VIEW`, `ACTION_SENDTO`, `getIntent()`, and any `ACTION_*` in the manifest.
- **Custom URI schemes are not exclusive** (4cgh, CVE-2026-147393): the Android app receives SAML/OIDC callbacks through the custom `com.psono.psono` URI scheme; Android does not provide exclusive ownership of custom URI schemes, so another installed application can register the same scheme and receive the callback containing the victim's valid SSO token identifier. The login exchange accepted that identifier together with a caller-generated session public key, so a malicious application that intercepted and redeemed the callback could receive a Psono session for the victim's account encrypted to an attacker-controlled key. Rule: for any custom-scheme callback, assume another installed app can intercept; test with a second app on the same device that registers the same scheme and observe the callback. Grep fingerprint: `com.psono.psono`, `ACTION_VIEW`, `intent-filter`, `scheme`, and any `getStringExtra`/`getString` on the callback intent.
- **Passkey response origins are not bound to the requester** (g82g, CVE-2026-147396): the Android credential-provider flow received `callingAppInfo` but did not use its signing information or an allowlist-verified browser origin; the Dart passkey handlers constructed `clientDataJSON.origin` as `https://<rpId>` from the requested relying-party identifier, including that fabricated origin in signed authentication assertions and registration responses. A malicious installed application could request another relying party's passkey through Android Credential Manager; if the user opened the Psono vault and selected a matching passkey, the attacker could receive an assertion for an attacker-supplied challenge carrying the fabricated HTTPS origin. Rule: for any passkey/WebAuthn flow, validate the origin against the browser-authenticated runtime message sender, not the requested relying-party identifier. Grep fingerprint: `clientDataJSON`, `origin`, `rpId`, `callingAppInfo`, and any `origin` construction in the passkey handler.
- **WebAuthn request messages are trusted from arbitrary JavaScript** (62vq, CVE-2026-147388): the extension background passkey handlers validated the relying-party identifier against the origin supplied in the message payload, not the browser-authenticated runtime message sender. A malicious website could claim another HTTPS origin and request a passkey assertion or registration for that origin. Rule: for any WebAuthn request, validate the origin against the browser-authenticated runtime message sender, not the message payload. Grep fingerprint: `WebAuthn`, `origin`, `rpId`, and any `validateOrigin`/`validateOrigin` in the background script.
- **Extension autofill messages go to every frame** (5wgh, CVE-2026-147389): the extension sent sensitive autofill messages to every content-script frame in the active browser tab instead of only the frame where autofill was requested. Because Psono content scripts run in all frames, an attacker-controlled frame could receive the same autofill event and place the supplied data into fields readable by that frame's JavaScript. Rule: for any browser-extension autofill, validate the target frame; a content script running in all frames is a cross-frame data-leak surface. Grep fingerprint: `content_scripts`, `all_frames`, `autofill`, and any `sendMessage`/`postMessage` in the content script.
- **Browser-extension callbacks are not bound to the extension** (r8q5, CVE-2026-147390): a content script detected navigation to `https://psono.com/redirect` and forwarded the URL fragment to the extension background process, which routed the included token identifier into the login flow without validating a client-generated state value. An attacker with a valid, unconsumed SSO token for their own account on the victim's configured Psono deployment could navigate a logged-out victim to a crafted callback URL and cause the extension to establish a session for the attacker's account. Rule: for any browser-extension SSO callback, validate the state value and the exact callback URI components; a content script detecting navigation is not a binding. Grep fingerprint: `psono.com/redirect`, `URL fragment`, `getStringExtra`, and any `token` extraction in the content script.
- Validation boundary: lab Psono Android and Psono Client browser extension with disposable accounts/objects, your own Duo-callback-style owned endpoints, and only synthetic vault items; never target hosted deployments or replay assertions captured from anyone else's session.
