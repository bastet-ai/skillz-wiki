# Mojolicious wave (3 GHSAs): proxy and origin credentials cross transport boundaries

**Wave in one line:** `Mojo::UserAgent` mixes origin cookies with proxy CONNECT traffic, and proxy credentials with redirected or reused-tunnel origin requests. Test transport phase and connection history, not just the destination URL.

## Sources and version boundaries

| Advisory | Reported boundary | Required condition |
|---|---|---|
| [GHSA-c474-q3g4-6cf6 / CVE-2026-160276](https://github.com/advisories/GHSA-c474-q3g4-6cf6) | Origin cookies, including Secure cookies, enter the pre-TLS CONNECT request; proxy response cookies enter the origin jar | HTTPS destination through an HTTP proxy and a populated cookie jar |
| [GHSA-gh5w-6x2j-m738 / CVE-2026-160258](https://github.com/advisories/GHSA-gh5w-6x2j-m738) | Redirect copies `Proxy-Authorization` to a server request | Credentialed proxy, enabled `max_redirects`, and a redirect destination reached over HTTPS or without that proxy |
| [GHSA-4cp8-7978-4vhv / CVE-2026-160261](https://github.com/advisories/GHSA-4cp8-7978-4vhv) | Later requests on an established tunnel expose proxy credentials to the destination | Credentialed proxy and an actually reused connection |

The global advisories describe versions **before 9.56** and were ingested on **December 30, 2026 UTC**, which is December 29 in Pacific time. The referenced [upstream audit fix, 139a8bd](https://github.com/mojolicious/mojo/commit/139a8bdb2bc06bb6b757dd86af85d0814bb28019), was committed on **December 23, 2026**. Its [Changes file](https://github.com/mojolicious/mojo/blob/139a8bdb2bc06bb6b757dd86af85d0814bb28019/Changes) still labels 9.56 `UNRELEASED`. That snapshot proves patch content, not the availability or installation of a released artifact. These three advisories are a focused subset of the larger audit, not the entire Mojolicious wave.

## Preconditions and inputs

Use an authorized isolated fixture with:

- One owned HTTP proxy recorder and two owned HTTPS origins with harmless marker routes.
- A test CA explicitly trusted by the fixture. Keep TLS verification enabled; no shared interception proxy or production traffic.
- A fresh `Mojo::UserAgent` for each baseline, plus a separate intentionally persistent instance for connection-reuse tests.
- Fake proxy credentials and synthetic cookie values used nowhere else. Include a Secure origin cookie, an ordinary origin cookie, and a proxy-response cookie marker.
- Exact framework revision, proxy configuration, redirect limit, cookie-jar configuration and recorded connection IDs.

Do not use real browsing cookies, corporate proxy credentials, internal destinations, metadata endpoints or customer services. Listener reachability is not evidence of credential leakage.

## Inspect three independent transitions

### 1. CONNECT is a proxy conversation, not an origin response

The [fixed cookie jar](https://github.com/mojolicious/mojo/blob/139a8bdb2bc06bb6b757dd86af85d0814bb28019/lib/Mojo/UserAgent/CookieJar.pm) invokes a shared skip predicate from both `prepare()` and `collect()`. The predicate excludes CONNECT and requests with `with_jar` disabled. This matters in both directions: suppressing outbound cookies alone does not establish that proxy `Set-Cookie` responses cannot change origin state.

Proposed replay:

1. Seed only synthetic cookies for the owned HTTPS origin.
2. Request its marker route through the owned HTTP proxy.
3. Capture CONNECT headers separately from the later origin request. Record header names and marker matches, not reusable values.
4. Have the fixture proxy return a synthetic `Set-Cookie` marker on its CONNECT response.
5. Inspect jar state and a later origin request independently. A failed tunnel is not proof of safe cookie collection.

### 2. A redirect rebuilds request authority

The [fixed transactor](https://github.com/mojolicious/mojo/blob/139a8bdb2bc06bb6b757dd86af85d0814bb28019/lib/Mojo/UserAgent/Transactor.pm) explicitly removes `Proxy-Authorization` when constructing a redirected request. The [parent implementation](https://github.com/mojolicious/mojo/blob/2bf8a6436df947ffdde83501c1442ab6d834dfb2/lib/Mojo/UserAgent/Transactor.pm) did not include it in that removal list.

Use an owned HTTP route that redirects to the second owned HTTPS origin. Compare redirects disabled versus enabled, and record the actual proxy/direct path for each hop. Test both 302 and 307 because request reconstruction differs by response status and method. The evidence is the fake proxy-credential marker arriving at the wrong recipient, not merely a redirect succeeding.

### 3. A reused socket may no longer terminate at the proxy

The [fixed user agent](https://github.com/mojolicious/mojo/blob/139a8bdb2bc06bb6b757dd86af85d0814bb28019/lib/Mojo/UserAgent.pm) checks the peer versus the connection endpoint when reusing a connection and clears `via_proxy` when necessary. A first-request-only test misses this branch.

Send two harmless requests with the same agent through the same tunnel. Prove reuse with connection IDs or the transaction's kept-alive metadata. Compare origin-visible header names on requests one and two, then repeat using a fresh connection. If the server closes the first connection, mark the reuse branch **not exercised**, not safe.

## Decision table and evidence

| Case | Expected recipient of origin cookies | Expected recipient of proxy authorization | Additional evidence |
|---|---|---|---|
| Direct HTTPS baseline | Matching origin only | None | Fresh connection |
| CONNECT handshake | Neither proxy request nor proxy response should consult the origin jar | Proxy only, if configured | Separate pre-TLS capture and jar before/after |
| First tunneled origin request | Matching origin only | Not the origin | Tunnel establishment and origin receipt |
| Second request on the same tunnel | Matching origin only | Not the origin | Verified socket reuse |
| Redirect to the second origin | Only cookies independently matching that origin | Not the redirected origin | Hop-by-hop recipient and route |

Repeat against the repaired revision, with empty and populated jars and with redirect following disabled. Keep automatic proxy discovery controlled so environment settings cannot silently change the tested route. Treat cookie leakage, proxy-driven jar mutation, redirect leakage and reuse leakage as separate observations.

## Reporting heuristic and verification limits

A useful report identifies the **credential owner, intended recipient, transport phase and actual recipient**. Include exact revisions, per-hop scheme/authority, proxy configuration, redirect settings, connection identity, and boolean marker-presence results. Do not include full authorization headers, cookie values, proxy URLs containing passwords or packet captures from unrelated traffic.

The reusable operator lesson: authorization-bearing headers need recipient-aware handling across tunnel setup, redirects and pooled connections. Testing the same URL twice can reach a different security branch.

**Verification performed for this page:** The exact upstream commit, parent/fixed user-agent code, fixed cookie jar, transactor, changelog and regression source were inspected. Local source assertions and isolated CONNECT skip-predicate checks were executed. The network replay above is proposed, not an executed exploit: no vulnerable framework, credential interception, proxy tunnel or customer request was run.
