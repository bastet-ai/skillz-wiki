---
title: Return URL scheme-bypass testing
---

# Return URL scheme-bypass testing

Return/continue/back URL parameters are small, high-value targets because they often cross three contexts: request input, session storage, and final HTML rendering. A filter that removes tags is not enough when the sink is an `href`, redirect, or post-login navigation target.

Use this playbook during authorized web testing when an app accepts `returnUrl`, `next`, `continue`, `redirect`, `back`, `return_to`, `destination`, or `url`-like parameters.

## Operator signal

Craft CMS [GHSA-fvwq-45qv-xvhv / CVE-2026-31859](https://github.com/advisories/GHSA-fvwq-45qv-xvhv) is the pattern to remember: a previous fix sanitized return URLs with PHP `strip_tags()`, but `strip_tags()` only removes HTML tags. It does not reject executable URL schemes, `data:` documents, or protocol-relative off-origin URLs before the value is stored and rendered into an `href`.

CakePHP Authentication [GHSA-hhpq-7wg4-36jm / CVE-2026-55590](https://github.com/advisories/GHSA-hhpq-7wg4-36jm) adds the adjacent open-redirect pattern: post-login redirect helpers that try to allow only local targets can still be bypassed with backslash-normalization quirks if they validate before converting `\` into URL path separators.

Gogs [GHSA-xxhq-69mf-w8cr / CVE-2026-52802](https://github.com/advisories/GHSA-xxhq-69mf-w8cr) is the same bug class in a Git forge: `redirect_to` values such as `/a/../\\example.com` passed a leading-slash same-site check, then browser normalization turned the destination into a protocol-relative off-origin URL.

Apache Shiro Jakarta EE [GHSA-7pq2-fhx9-x464 / CVE-2026-48589](https://github.com/advisories/GHSA-7pq2-fhx9-x464) adds a header-sourced variant: post-login redirects can trust the client-controlled `Referer` header when no explicit saved request is present. Treat `Referer` as another return-target input, not as browser-authenticated state.

React Router [GHSA-wrjc-x8rr-h8h6 / CVE-2026-53669](https://github.com/advisories/GHSA-wrjc-x8rr-h8h6) and [GHSA-jjmj-jmhj-qwj2 / CVE-2026-53668](https://github.com/advisories/GHSA-jjmj-jmhj-qwj2) extend the same method to client-side navigation: mixed leading slash/backslash forms and relative colon-bearing paths can cross from route interpretation into browser URL interpretation. Test `<Link>`, `useNavigate()`, and redirect results independently; the full [React Router navigation and hydration workflow](../alerts/2026-06-03-react-router-redirect-rsc-and-manifest-boundary-batch-ghsa.md#july-23-navigation-rsc-and-hydration-follow-up) also covers RSC protocol checks and manual SSR error deserialization.

GeoNetwork [GHSA-pjp7-q6wp-97qx / CVE-2026-53573](https://github.com/advisories/GHSA-pjp7-q6wp-97qx) adds a post-authentication differential across both OAuth2/OIDC and Keycloak login filters: a target classified as an in-application relative path before login can still normalize to an off-origin browser destination afterward. Preserve the login adapter, pre-login target, stored representation, final `Location`, and browser-normalized URL as separate evidence.

The reusable lesson is broader than any one framework: URL sinks need URL parsing, canonicalization, and origin decisions made in the same representation the browser or redirect client will follow. The same representational-drift shape applies to **security gates** (origin, CORS, CSRF, host-trust, path allowlist) that disagree with the router, see [canonicalization differentials at security gates](canonicalization-differentials-at-security-gates.md).

## Preconditions

- You have explicit permission to test the application.
- The app accepts a user-controlled navigation target and later uses it in one of these sinks:
  - `Location` redirect
  - HTML `href` / `src` attribute
  - JavaScript navigation assignment
  - login/logout/session timeout “return” link
- You can observe the rendered page, response headers, or browser navigation without targeting real users.

## Recon checklist

Search request and client-side routes for navigation parameters:

```text
returnUrl
return_url
returnTo
return_to
next
continue
redirect
redirect_uri
back
destination
url
ref
referer
```

Prioritize flows that store the value across a session boundary:

- login required → unauthenticated request supplies return target → post-login link or redirect uses it
- forced reauthentication → original destination stored in session → “continue” link renders it
- logout/session-expired pages → `returnUrl` controls a visible anchor
- login handlers that fall back to the client-controlled `Referer` header when there is no saved request
- control-panel/admin CMS paths where XSS impact includes privileged actions

## Safe probe set

Use harmless marker payloads first and confirm where the value lands.

```text
/expected/local/path?bastet_marker=1
//example.invalid/bastet-marker
/\\example.invalid/bastet-marker
\\example.invalid\bastet-marker
javascript:alert(1)
data:text/html,bastet-marker
%2f%2fexample.invalid%2fbastet-marker
%5c%5cexample.invalid%5cbastet-marker
JaVaScRiPt:alert(1)
%6a%61%76%61%73%63%72%69%70%74:alert(1)
```

Do not send payloads that steal cookies, make privileged changes, or call external collection endpoints unless the rules of engagement explicitly allow it. For most reports, proving that an executable scheme or off-origin target survives into the sink is enough.

## Validation workflow

1. **Find the setter.** Send a navigation request with a unique marker in the candidate parameter.
2. **Trace persistence.** Check whether the marker survives across login, logout, session timeout, or an error page.
3. **Identify the sink.** Capture whether the value appears in:
   - response `Location`
   - an anchor such as `<a href="...">Continue</a>`
   - inline JavaScript
   - a client-side router state blob
4. **Classify the bug.**
   - `javascript:` / `data:` in `href` → reflected or stored-in-session XSS, depending on persistence
   - protocol-relative `//host` or absolute foreign origin → open redirect / phishing aid
   - backslash or encoded separator accepted before normalization → parser-differential open redirect
   - encoded scheme accepted after decode → canonicalization bypass
   - mixed-case scheme accepted → case-normalization miss
5. **Prove with minimum impact.** Use a benign `alert(1)` or visible DOM marker in a lab account, and record the request, response, rendered DOM, and click/navigation result.

### Concourse post-login double-decode redirect update

- Test only your own lab or explicitly authorized Concourse web endpoint and account. Do not send crafted login links to other users.
- Seed the login flow with a harmless owned destination such as `/sky/login?redirect_uri=/%252Fexample.invalid/\` and complete login in your own browser session.
- Positive evidence is the final `Location` or browser navigation resolving to the off-origin canary host after authentication, while a normal local `redirect_uri` remains on the Concourse origin.
- Capture the raw parameter, server response chain, browser-normalized destination, Concourse version, and patched negative control. Do not claim credential theft: the advisory notes the redirect happens after login completes and no credentials are leaked by the redirect alone.

### Shiro Jakarta EE `Referer` fallback redirect update

- Test only lab accounts and routes using `org.apache.shiro:shiro-jakarta-ee`; this pattern does not apply to every Shiro integration.
- Start from a login-required route without a pre-seeded saved request, then submit the login with a harmless `Referer` value such as `https://example.invalid/shiro-marker` or a same-origin negative control.
- Positive evidence is the post-login `Location` or browser navigation following the client-controlled `Referer` rather than a server-owned saved destination.
- Capture the module/version, raw `Referer`, login response chain, browser-normalized destination, and patched negative control. Do not send crafted login links to other users or collect credentials.

### GeoNetwork OAuth2/OIDC and Keycloak post-login differential

- Use one disposable GeoNetwork account, an owned identity-provider lab, and an `example.invalid` or owned destination. Do not send login links to another user.
- Exercise the OAuth2/OIDC and Keycloak filters independently. Start with a normal local target, then test protocol-relative, slash/backslash, encoded-separator, dot-segment, userinfo, and mixed-normalization forms one at a time.
- Capture the target as received, any session-stored value, the filter's local/foreign decision, final response `Location`, and the browser's resolved origin. A positive requires an off-origin result after a pre-login local-target decision; a rejected malformed value is not a bypass.
- Compare affected branches with 4.2.16 and 4.4.11. GeoNetwork 3.x and 4.0.x are archived according to the advisory, so do not infer a corrected build for those lines.
- Stop at navigation to a harmless marker page. This issue does not itself bypass authentication or disclose GeoNetwork data.

## What to report

A strong bug-bounty report should include:

- vulnerable parameter and route
- exact affected version or build if known
- the context where the value is rendered or redirected
- whether the value is one-shot, session-persistent, or account-persistent
- minimal payload used for proof
- screenshot or HAR showing the value reaching the sink
- impact scoped to the actual user context, such as admin-session XSS, account action CSRF assist, or trusted-origin phishing

## Heuristics that catch weak fixes

Flag fixes that rely only on string stripping or HTML cleanup:

```text
strip_tags(...)
replace("<", "") / replace(">", "")
escapeHtml(returnUrl) before placing the value in href
blacklist("javascript:") without canonicalization
startsWith("/") without rejecting "//"
allowing encoded slashes or backslashes before normalization
checking for a leading slash before replacing "\\" with "/"
```

Useful regression cases:

```text
//example.invalid/path
///example.invalid/path
/\\example.invalid\\path
\\example.invalid\path
%2f%2fexample.invalid%2fpath
%5c%5cexample.invalid%5cpath
javascript:alert(1)
java%0d%0ascript:alert(1)
 data:text/html,bastet
https://allowed.example.invalid.evil.example/
https://allowed.example.invalid@evil.example/
```

## Safe boundaries

- Keep testing in accounts and environments covered by authorization.
- Prefer `example.invalid` and visible markers over live attacker infrastructure.
- Stop at proof of controllable navigation or script execution unless the program explicitly permits deeper impact demonstration.
- Never test against real users; use your own browser session and lab account.

## Sources

- [GitHub Advisory Database: Craft CMS GHSA-fvwq-45qv-xvhv / CVE-2026-31859](https://github.com/advisories/GHSA-fvwq-45qv-xvhv)
- [Craft CMS fix commit](https://github.com/craftcms/cms/commit/cc9921c14897ee2b592a431c2356af8a04ce4cfe)
- [GitHub Advisory Database: CakePHP Authentication GHSA-hhpq-7wg4-36jm / CVE-2026-55590](https://github.com/advisories/GHSA-hhpq-7wg4-36jm)
- [GitHub Advisory Database: Gogs GHSA-xxhq-69mf-w8cr / CVE-2026-52802](https://github.com/advisories/GHSA-xxhq-69mf-w8cr)
- [GitHub Advisory Database: Concourse GHSA-8w27-c4vc-88q9 / CVE-2026-49826](https://github.com/advisories/GHSA-8w27-c4vc-88q9)
- [GitHub Advisory Database: Apache Shiro Jakarta EE GHSA-7pq2-fhx9-x464 / CVE-2026-48589](https://github.com/advisories/GHSA-7pq2-fhx9-x464)
- [GitHub Advisory Database: React Router GHSA-wrjc-x8rr-h8h6 / CVE-2026-53669](https://github.com/advisories/GHSA-wrjc-x8rr-h8h6)
- [GitHub Advisory Database: React Router GHSA-jjmj-jmhj-qwj2 / CVE-2026-53668](https://github.com/advisories/GHSA-jjmj-jmhj-qwj2)
- [GitHub Advisory Database: GeoNetwork GHSA-pjp7-q6wp-97qx / CVE-2026-53573](https://github.com/advisories/GHSA-pjp7-q6wp-97qx)
- [GeoNetwork post-login redirect fix PR 9307](https://github.com/geonetwork/core-geonetwork/pull/9307)

## December 8 2026 follow-up: Psono SAML RelayState and OIDC return_to_url, prefix-only allowlists and empty config ([GHSA-4wfm-gf22-g5h4](https://github.com/advisories/GHSA-4wfm-gf22-g5h4) / CVE-2026-147394, [GHSA-vrq3-q4cj-mvwj](https://github.com/advisories/GHSA-vrq3-q4cj-mvwj) / CVE-2026-147395)

Two Psono legs extend this page's return-URL family: SAML RelayState is an unvalidated redirect sink (`return_to_url` accepted at login initiation is used as the RelayState destination at the assertion consumer service with no destination allowlist; the server appends a freshly generated `saml_token_id` to the attacker-controlled destination, so an unauthenticated remote attacker who prepares a login link receives the victim's token when the victim completes authentication at the IdP), and OIDC return_to_url prefix checks are bypassed by empty `WEB_CLIENT_URL` (the server unconditionally appends `WEB_CLIENT_URL` to each provider's `OIDC_ALLOWED_REDIRECT_URLS`; when `WEB_CLIENT_URL` is empty, the prefix-based check accepts every `return_to_url` because every string starts with an empty string, even when the provider has an explicit allowlist; nonempty hostname-only prefixes also match attacker-controlled lookalike or user-info URLs because the destination host is not separately validated).

Operator rules:

1. **Treat `return_to_url`/RelayState as a redirect sink, not a validated return path.** Probe with an attacker-controlled destination, then replay the victim's flow and diff the token-bearing destination. Grep fingerprint: `return_to_url` in the login-initiation handler, `RelayState` in the ACS handler, and any `saml_token_id`/`saml_token` appended to a stored URL.
2. **Never trust a prefix-only allowlist on a redirect destination.** Probe the empty-config case (`WEB_CLIENT_URL` unset) and the lookalike-host case (`attacker.tld` vs `evil.attacker.tld`); require the destination host to be separately validated. Grep fingerprint: `OIDC_ALLOWED_REDIRECT_URLS`, `WEB_CLIENT_URL`, `return_to_url`, and any `startswith`/`prefix` check on the destination.
3. **The token-bearing destination is the exfil channel.** The server appends a freshly generated `saml_token_id` to the attacker-controlled destination; the attacker receives the victim's token when the victim completes authentication at the IdP. This is the same shape as the Craft CMS `strip_tags()` leg: the fix sanitizes the value, but the sink is a redirect, not an HTML attribute.
4. Validation boundary: lab Psono CE & EE with disposable accounts/objects, your own Duo-callback-style owned endpoints, and only synthetic vault items; never target hosted deployments or replay assertions captured from anyone else's session.
