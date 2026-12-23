---
title: "Apache Wicket wave (8 GHSAs): page-store index deserialization and SSO session fixation"
---

# Apache Wicket wave (8 GHSAs): page-store index deserialization and SSO session fixation

**Wave in one line:** The Apache Wicket PMC fixed 10 CVEs in 10.13.0 and 11.1.0 on 2026-12-15; GitHub carries 8 of them as GHSAs. The operator-grade legs sit on four boundaries: the page store deserializes an index file that page-store encryption does not cover, `signIn(true)` marks a session signed in without changing its id, resource-bundle class names land in single-quoted JavaScript literals, and the framework's origin-isolation records and native WebSocket messages bypass the checks the servlet filter applies.

Sources: [GHSA-rqmx-2xw5-prxq / CVE-2026-145855](https://github.com/advisories/GHSA-rqmx-2xw5-prxq), [GHSA-9c4w-78c8-64j4 / CVE-2026-135192](https://github.com/advisories/GHSA-9c4w-78c8-64j4), [GHSA-fmq9-rx2x-mg98 / CVE-2026-123778](https://github.com/advisories/GHSA-fmq9-rx2x-mg98), [GHSA-38hc-5h4h-m5jg / CVE-2026-147527](https://github.com/advisories/GHSA-38hc-5h4h-m5jg), [GHSA-fwcw-9f59-553m / CVE-2026-135469](https://github.com/advisories/GHSA-fwcw-9f59-553m), [GHSA-rmjv-mhrm-p92v / CVE-2026-143880](https://github.com/advisories/GHSA-rmjv-mhrm-p92v), [GHSA-7vr9-g4gj-j9r4 / CVE-2026-137928](https://github.com/advisories/GHSA-7vr9-g4gj-j9r4), [GHSA-f447-mcjj-7fv2 / CVE-2026-147398](https://github.com/advisories/GHSA-f447-mcjj-7fv2). The ASF announcement thread also lists CVE-2026-120394 (UrlValidator ReDoS, medium) and CVE-2026-147544 (`wicket-ajax-baseurl` host choice, low) without a GHSA in the feed: [Apache Wicket: 10 CVEs fixed in 10.13.0 and 11.1.0](https://openwall.com/lists/oss-security/2026/12/15/47). Fix bands: `wicket-core` and `wicket-auth-roles` 10.0.0 through 10.12.0 and 11.0.0; unsupported 8.x/9.x lines receive no fixes and several legs also apply there.

!!! warning "Authorized validation only"
    Use a disposable Wicket application at a matching minor version, lab accounts, and marker-only payloads. Never overwrite a production page-store folder, never send large ReDoS values at a production form, and never treat a lab deserialization marker as a production exploit.

## 1. DiskPageStore index deserialization bypasses page-store encryption

[GHSA-rqmx-2xw5-prxq / CVE-2026-145855](https://github.com/advisories/GHSA-rqmx-2xw5-prxq) (high, CVSS 4.0 7.3) is deserialization of untrusted data in `org.apache.wicket.pageStore.DiskPageStore`, the persistent page store in the default page manager.

- `DiskPageStoreIndex` is written when the application is destroyed and read back when the store is created again, on the first request after the application starts.
- It is read with a plain `java.io.ObjectInputStream` and no class restriction, so any `Serializable` class on the classpath that the file names is instantiated and its deserialization methods run before the content is found not to be an index. With a suitable gadget chain this can lead to code execution as the user running the application.
- Page-store encryption (`StoreSettings#setEncrypted(true)`) applies to the stored pages but not to the index, which is neither encrypted nor authenticated. Affected applications are those that enabled page-store encryption (not the default) because they treat the page-store folder as untrusted storage, and a party the application does not trust can write to that folder.
- On 10.x the default `DefaultCrypter` is not authenticated and does not make pages tamper-evident anyway, so the index matters to applications that configured an authenticated crypter such as `GCMSIVCrypter`.
- A clean shutdown replaces the index; a planted file takes effect on the next start. Applications using a persistent store other than `DiskPageStore` are not affected.

Operator rules:

1. **Fingerprint the persistence configuration, not just the Wicket version.** Grep source and config for `new DiskPageStore`, `StoreSettings`, `setEncrypted`, `GCMSIVCrypter`, `DiskPageStoreIndex`, and `StoreSettings#getFileStoreFolder`. A Wicket app with page-store encryption enabled is the target shape.
2. **The encrypted store is an untrusted-write assumption.** Enumerate who can write the store folder: container shared volumes, backup or restore pipelines, deployment artifact unpacking, co-tenant filesystem access, and any app-level upload path that reaches that directory. Check ownership and mode on the folder, not on the pages inside it.
3. **The index is the only unprotected artifact in the encrypted store.** When encryption is configured, modified pages fail to decrypt and are never deserialized; the index is the one file a store-folder writer can use to choose data the application deserializes.
4. **Classpath inventory before gadget work.** The reachable classes on the application classpath determine whether a gadget chain exists. Enumerate application dependencies from `pom.xml`/`mvn dependency:tree` and check for known gadget families before reporting exploitability.
5. **Trigger timing:** clean shutdown writes the index, next application start deserializes it. Note restart windows in change-freeze or deployment notes as a timing precondition.

Validation boundary: a disposable Wicket application with authenticated page-store encryption and a throwaway store folder; plant a synthetic `Serializable` marker payload as the index and restart; confirm the marker side effect. Never touch a production store directory.

## 2. Session fixation through `signIn(boolean)`

[GHSA-9c4w-78c8-64j4 / CVE-2026-135192](https://github.com/advisories/GHSA-9c4w-78c8-64j4) (high, CVSS 4.0 7.4) is session fixation in `AuthenticatedWebSession` (`wicket-auth-roles`).

- `AuthenticatedWebSession#signIn(boolean)` is the documented way to sign a session in after a persistent ("remember me") login or an external single sign-on result. It only sets the session's signed-in flag.
- Unlike `signIn(String, String)`, which renews the container session id on every successful authentication, `signIn(boolean)` does not call `org.apache.wicket.Session#changeSessionId()`. A session signed in this way keeps the id it had before sign-in.
- An application is affected where it authenticates through `signIn(true)` after validating a persistent login token or an external SSO result and does not renew the session id in its own code.
- Reaching the defect also requires an attacker to place a session id of their choosing in the victim's browser. `JSESSIONID` is set by the servlet container, not by Wicket, so this needs a position Wicket does not grant, such as control of a host under the same registrable domain or a container configured to carry the session id in the URL. The planted id must belong to a live session, which the attacker can obtain without an account; it does not have to be signed in.
- Applications authenticating only through `signIn(String, String)`, including `UsernamePasswordPanel`, are not affected.

Operator rules:

1. **Grep for the boolean overload.** Search for `signIn(true)`, `signIn(false)`, custom remember-me and SSO login adapters, and any caller that invokes the overload without a following `changeSessionId()`. This is a call-site audit, not a black-box guess.
2. **Test session-id planting positions.** Build a decision table of (pre-auth session id, sign-in path, post-auth session id): create an anonymous session, capture its id, have the victim sign in through the persistent-login or SSO route, and observe whether the authenticated session still answers to the pre-auth id.
3. **Planting channels to enumerate:** cookie scope on sibling hosts under the same registrable domain, URL-rewritten session ids (`;jsessionid=`), and containers configured to accept session ids from request parameters. A planted id from a sibling host or a top-level link is the realistic delivery.
4. **Remember-me and external SSO are the entry paths.** Persistence tokens that survive logout, and SSO callbacks that resolve to a local session, are the code paths to inspect for the boolean sign-in overload.

Validation boundary: disposable Wicket app with a remember-me flow, two browser profiles, and marker-only lab accounts. Do not capture or reuse real session cookies.

## 3. Resource-bundle strings reach single-quoted JavaScript literals

[GHSA-fmq9-rx2x-mg98 / CVE-2026-123778](https://github.com/advisories/GHSA-fmq9-rx2x-mg98) (high) is XSS through CSS class names read from resource bundles and written into generated JavaScript without escaping.

- `AutoLabelResolver`, which handles labels declared with `wicket:for`, reads css class names from `AutoLabel.CSS.error`, `AutoLabel.CSS.required`, and `AutoLabel.CSS.disabled` and writes them into single-quoted JavaScript string literals. `AutoLabelMarker#updateFrom()` emits that JavaScript during an Ajax request when validity, required state, or enabled state changes, as happens when a form submitted through Ajax fails validation.
- In `wicket-extensions`, `AjaxFileDropBehavior` writes the class it reads from `AjaxFileDropBehavior.CSS.dragover` into a string literal in the JavaScript it renders with the page for the drop zone, also without escaping.
- A value containing a single quote ends the literal, and what follows is executed as script in the application origin. These two places were not covered by the earlier fix for resource-bundle texts written into generated JavaScript, so releases containing that fix are still affected.
- Affected where a party other than the developer can influence the resolved text, for example through a custom `IStringResourceLoader` backed by a database or CMS, or a translation workflow accepting outside contributions. Shipped resource bundles contain plain class names; the class attribute rendered on the label is escaped and not affected.

Operator rules:

1. **Trace resource loaders to generated JavaScript.** Enumerate `IStringResourceLoader` implementations, bundle override routes, CMS-backed translation tables, and any path where users or editors can change `*.properties` values.
2. **Class-name keys are data fields, not styling constants.** In a lab bundle, set `AutoLabel.CSS.error` and `AjaxFileDropBehavior.CSS.dragover` to a value containing a single quote and marker JavaScript (`x');document.body.dataset.marker='1';//`), then trigger Ajax validation failure and the file-drop render; inspect the response literal and the DOM.
3. **Incomplete-fix genealogy.** The earlier fix covered some generated-JavaScript sinks; grep newer releases for unescaped bundle reads adjacent to those sinks. The two named components are the tell that resource-bundle values are still treated as trusted JavaScript source.
4. **Report the entry path.** A bundle value controlled only by the developer is not a finding; name the CMS field, translation import, or database loader that reaches the key.

Validation boundary: disposable Wicket app with a custom in-memory or DB resource loader; marker DOM only, no captured sessions or real user data.

## 4. Origin-isolation records and native WebSockets

Two lower-severity legs share one lesson: requests that resume a URL, or arrive over a WebSocket, do not pass through the same origin checks as a normal page request.

- **Origin record overwrite on re-interruption** ([GHSA-38hc-5h4h-m5jg / CVE-2026-147527](https://github.com/advisories/GHSA-38hc-5h4h-m5jg), low). `ResourceIsolationRequestCycleListener` records the Fetch Metadata and Origin headers of each request so that when `RestartResponseAtInterceptPageException` interrupts a request and `Component#continueToOriginalDestination()` later resumes its URL, the resuming request is judged on the origin that chose the URL as well as its own. The record remembered with the URL is always that of the interrupted request. When the resuming request is itself interrupted again before the listener has checked it, the URL is remembered a second time with the record of that resuming request, a same-origin redirect, and the record of the request that chose the URL is discarded. The listener obtains the targeted page before consulting its policies, so an interruption thrown during page instantiation, by the authorization strategy or from the page constructor, comes before the check. On the next resume the policies see only the same-origin record.
- **Missing origin validation on native WebSockets** ([GHSA-fwcw-9f59-553m / CVE-2026-135469](https://github.com/advisories/GHSA-fwcw-9f59-553m), low). `ResourceIsolationRequestCycleListener` refuses a request from another origin that invokes a listener on a page, but it never sees the handshake that opens a native WebSocket connection: the WebSocket path is excluded from the Wicket filter and the servlet container handles the handshake. `WebSocketAwareResourceIsolationRequestCycleListener`, the variant for applications using WebSockets, exempts every message received over the connection from the check. A page on another origin can therefore open a WebSocket connection to a page in the user's session, send messages that `WebSocketBehavior#onMessage()` processes as that user, and receive what the application sends back. With the plain listener the partial page update that answers a message is refused, but only after `onMessage()` has run.

Operator rules:

1. **Test the resume-after-interrupt state machine, not a single request.** Force an interception (`RestartResponseAtInterceptPageException`), induce a second interruption during the resume (page constructor or authorization strategy exception), then resume again from another origin and diff the origin decision. A listener that records only the latest request lets an attacker-launched URL carry a same-origin record.
2. **Instantiation happens before policy.** For any interception flow, check whether the targeted page is constructed before the origin policy is consulted, and whether a constructor or authorization-strategy exception can throw the flow into the second-record branch.
3. **Native WebSocket handshake bypasses the servlet filter.** Register a page route as a WebSocket path, open the connection from a foreign origin (lab page on another port or domain), and send a marker message. Record whether `onMessage()` runs and whether the response is refused only after processing. `WebSocketAwareResourceIsolationRequestCycleListener` exempting all messages makes Origin headers on the handshake the only possible gate.
4. **Decision table:** (origin, plain listener vs WebSocket-aware listener, HTTP page request vs WebSocket message, delivery direct vs through an intermediate origin) x (policy sees request origin, policy sees stored record).

Validation boundary: disposable app with both listener variants, lab account, and marker-only WebSocket messages.

## 5. CDATA termination in `WebSocketResponse.sendRedirect` and parameter-named cookie writes

- **XML envelope escape via `]]>`** ([GHSA-rmjv-mhrm-p92v / CVE-2026-143880](https://github.com/advisories/GHSA-rmjv-mhrm-p92v), low, CWE-91). `org.apache.wicket.protocol.ws.api.WebSocketResponse`, used while processing a native WebSocket message or push, implements `sendRedirect(String)` by sending an ajax-response envelope that carries the redirect URL in a CDATA section and writes the URL as it is. A URL containing the sequence `]]>` ends the CDATA section early, and what follows is read as further elements of the envelope. The Wicket JavaScript client processes every ajax-response it receives over a WebSocket and executes header contributions and priority evaluations before it acts on the redirect, so injected elements run script in the application's origin even when the redirect target itself was validated. Affected where the application redirects, while handling a WebSocket message or push, to a URL string it built itself through `RedirectToUrlException`, `RedirectRequestHandler`, or `WebResponse#sendRedirect(String)` and that string contains attacker-influenced unencoded data.
- **Request parameter chooses the response cookie name** ([GHSA-7vr9-g4gj-j9r4 / CVE-2026-137928](https://github.com/advisories/GHSA-7vr9-g4gj-j9r4), low, CWE-472). `AjaxDownloadBehavior#markCompleted(IResource.Attributes)`, and its overload that also takes a `CookieDefaults.SameSite`, adds a cookie whose value is `complete` and whose path is `/`, taking the cookie name from the `wicket-ajaxdownload` request parameter. The behavior writes its generated name into that parameter when it builds the download URL, but `markCompleted()` does not check that the parameter still holds such a name, so whoever requests the resource chooses which cookie the response sets. The resource-reference URL does not depend on the session, so another site can make a visitor's browser request it through a top-level navigation; the response replaces any cookie the browser holds for the application's host at path `/` with the value `complete`, or sets one in advance. For an application deployed at the context root this includes the servlet container's session cookie, and the visitor's session is lost.

Operator rules:

1. **CDATA is a delimiter, not an escaping context.** Any redirect URL, message, or header contribution placed inside `<![CDATA[ ... ]]>` in a JSON/XHR-style envelope is injectable when the value contains `]]>`. Probe with `RedirectToUrlException` or an equivalent server-built redirect carrying `]]><evaluate><![CDATA[` in a lab and observe whether the Wicket client evaluates injected header contributions before following the redirect.
2. **Parameter-named cookie writes are a cookie-tossing primitive.** Grep for `addCookie` calls whose cookie name comes from a request parameter. Then test a top-level cross-site navigation to the download resource URL with a chosen cookie name (for example `JSESSIONID`) and value `complete`; check what the response sets and whether the session cookie at path `/` is overwritten.
3. **Resource URLs without session binding are cross-site reachable.** A signed-in visitor can be driven from an attacker page to any resource URL; verify whether the response sets cookies and whether the download token or session is present.
4. **Frame the impact precisely:** cookie name control at path `/` lets an attacker destroy a session or pre-seed a same-named cookie before sign-in, and CDATA escape yields script in the application origin from a server-built URL.

Validation boundary: local Wicket app with WebSocket push and AjaxDownloadBehavior; disposable browser profiles and marker cookies; never overwrite a production session cookie.

## 6. StatelessForm submission authorization and the two ASF-only legs

- **Incorrect authorization on request-created form instances** ([GHSA-f447-mcjj-7fv2 / CVE-2026-147398](https://github.com/advisories/GHSA-f447-mcjj-7fv2), low, CWE-863). When a form is submitted to a page instance created for the request itself, as happens on every submission of `StatelessForm`, `ListenerRequestHandler` applies the `Component.RENDER` decision of `IAuthorizationStrategy`, and calls `onConfigure()`, only for the form and the components that contain it. Components inside the form, nested forms, and submitting components outside the form that refer to it are not configured on such an instance and keep the state they were constructed with: allowed to render, visible and enabled. Form processing reads that state to decide which submitting component may be invoked, which components are validated and have their model updated, and which nested forms are submitted. A request naming a button, link, or form component that the application denied with `Component.RENDER`, or hid or disabled in `onConfigure()`, is therefore processed as if the component had been rendered.
- **UrlValidator quadratic backtracking** (CVE-2026-120394, medium, ASF thread only). `UrlValidator` checks the authority part of a URL with a regular expression that backtracks quadratically when the authority contains no `@`. A long value submitted to a form field validated by `UrlValidator`, including `UrlTextField`, keeps a request thread busy for minutes to hours; repeated requests exhaust the server's request threads. Availability leg only; track when scope values service disruption.
- **Client-supplied `wicket-ajax-baseurl` picks the rendered host** (CVE-2026-147544, low, ASF thread only). `AbstractWebSocketProcessor` takes the base URL of a WebSocket connection from the client-supplied `wicket-ajax-baseurl` parameter without replacing its protocol, host, and port. A client can choose the host of absolute URLs rendered while events of its connection are processed, which matters where those URLs reach other people, for example by e-mail.

Operator rules for StatelessForm:

1. **Authorization must be configured on the instance that handles submission.** Enumerate authorization and `onConfigure()` rules that hide, disable, or deny `Component.RENDER` on buttons, links, and form components; then submit those components directly through the stateless form request path with a lab account.
2. **Test the hidden/disabled matrix.** For each form component and nested form, compare (visible, enabled, RENDER allowed) against (submitted, validated, model updated, nested form submitted) when the component is hidden or denied. A "denied" component whose `onSubmit()` runs is the finding.
3. **Request-created instances are the tell.** `StatelessForm` and any form that rebuilds its component tree per request will not have called `onConfigure()` on children; check for per-component authorization computed only in render-time callbacks.

## Operator workflow and reporting

1. **Fingerprint Wicket and the component mix.** Page markup (`wicket:extend`, `wicket:for`, `wicket:panel`, `wicket:child`), mounted page URLs under `/wicket/`, `wicket-ajax` and `wicket-ajax-baseurl` parameters, and error pages that expose `wicket-core` in stack traces. Then grep the source or decompiled classes for the components used: `DiskPageStore`, `AuthenticatedWebSession`, `ResourceIsolationRequestCycleListener`, `WebSocketAwareResourceIsolationRequestCycleListener`, `WebSocketBehavior`, `AutoLabelResolver`, `AjaxFileDropBehavior`, `AjaxDownloadBehavior`, `StatelessForm`.
2. **Prioritize deployments where the legs chain.** Internet-exposed Wicket apps with self-registration or external SSO using `signIn(true)`, page-store encryption enabled, CMS- or database-backed resource bundles, WebSocket push, and stateless forms with per-component authorization are the high-value report targets.
3. **Report the exact boundary crossed:** store file to `ObjectInputStream`, pre-auth session id to signed-in session, bundle value to generated JavaScript, origin record to resumed request policy, CDATA envelope to Wicket client execution, request parameter to response cookie name, or request-created form state to submission authorization.
4. **Include negative controls:** Wicket 10.13.0 or 11.1.0, `signIn(String, String)`, default resource bundles with developer-only text, no resource isolation listener, plain non-WebSocket request path, and a patched page-store crypter.

## See also

- [Apache Wicket folder upload traversal and session-boundary batch](2026-05-11-file-stream-framework-session-boundary-batch-ghsa.md): earlier Wicket session fixation, XSS, and sensitive-information legs in the same framework.
- [Framework file, observability, and parser boundary batch](2026-05-11-framework-file-observability-and-parser-boundary-batch-ghsa.md): Wicket folder-upload path traversal.
- [Canonicalization differentials at security gates](../methodology/canonicalization-differentials-at-security-gates.md): session-id rewriting and path normalization shapes.
- [Editor extension webview and file-write boundary testing](../methodology/editor-extension-webview-file-write-boundary-testing.md): other generated-HTML and client-side injection boundaries.

## 7. Dec 23 follow-up wave: markup as package resource, upload-limit drift, and escape legs

Published Dec 23 2026 (GHSA batch 19:30Z). The markup-serving legs are the durable axes; the XSS legs restate the bundle-to-generated-JavaScript sink from section 2 in new call sites.

- **Component markup served as a package resource under two name/class-loader conditions** ([GHSA-7jw6-8mj7-6rq2 / CVE-2026-84177](https://github.com/advisories/GHSA-7jw6-8mj7-6rq2), low, CWE-284) and ([GHSA-3hjq-2xr3-p7px / CVE-2026-84172](https://github.com/advisories/GHSA-3hjq-2xr3-p7px), low, CWE-284). A component's own markup is exposed as a package resource when its class name contains an underscore, or when `wicket-core` runs under its own class loader. Markup files that were never intended to be fetched directly become readable package resources; in Wicket deployments markup often carries component structure and sometimes configuration-shaped comments. Treat this as an information-disclosure leg to pair with the deserialization and session legs, not a standalone critical.
- **Configured upload limits not enforced by the standalone file upload resource** ([GHSA-w478-29fp-9q59 / CVE-2026-84170](https://github.com/advisories/GHSA-w478-29fp-9q59), medium, CWE-400). `FileUploadToResourceField` accepts a client-asserted upload result and allocates the size it names ([GHSA-7x2v-qvvr-3xhg](https://github.com/advisories/GHSA-7x2v-qvvr-3xhg)). Upload-limit configuration applied to form submissions does not reach the standalone upload resource path. Operator rule: test every upload entry point (form, drop, standalone resource) against the configured max-size setting and compare accepted sizes per path.
- **Escape and window-name XSS legs** ([GHSA-f8h3-wpxx-57r3 / CVE-2026-83559](https://github.com/advisories/GHSA-f8h3-wpxx-57r3), medium, CWE-79); ([GHSA-cvcm-96v9-xgwm / CVE-2026-82956](https://github.com/advisories/GHSA-cvcm-96v9-xgwm), high, CWE-79); ([GHSA-8xp3-3x4j-prp2 / CVE-2026-111089](https://github.com/advisories/GHSA-8xp3-3x4j-prp2), high, CWE-79); ([GHSA-58xq-c93x-4pwm / CVE-2026-87718](https://github.com/advisories/GHSA-58xq-c93x-4pwm), medium, CWE-693). `JavaScriptUtils#escapeQuotes` does not escape the backslash, so escaped output can leave its string literal; `AjaxNewWindowNotifyingBehavior` reflects a client-supplied window name; resource-bundle text is written unescaped into generated JavaScript and markup; nested request-handler delegates skip CSP header emission. Same sink family as section 2: run the string-context escape battery (backslash, quote, newline, `</script>`) against every generated-JS and markup interpolation, and check CSP presence on delegate-rendered responses.

Operator rule for this wave: class-name shape (underscore) and class-loader placement are fingerprintable from component naming in stack traces and error pages; the upload-limit drift test is a two-path comparison that belongs in every Wicket upload review.
