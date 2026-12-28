# Geode Server wave (4 GHSAs): repository tokens become owner sessions

**Wave in one line:** A GitHub token's validity is not proof of its application binding or principal type; an IP address is not a unique device-login session either.

This is **geode-sdk/server**, the Geode mod index backend, not Apache Geode. Four advisories ingested on December 28, 2026 UTC describe related authentication boundaries. Upstream releases already removed token login on November 28, separated device attempts on December 2, and changed proxy-IP handling on December 5. Those are fix dates, not new December 28 releases.

## Confirmed boundaries and prerequisites

| Finding | Affected releases | Boundary and first fixed release |
| --- | --- | --- |
| [GHSA-9694-2w5v-w7xm](https://github.com/advisories/GHSA-9694-2w5v-w7xm), CVE-2026-160690 | 0.36.0 to before 0.61.2 | A valid user token issued through another OAuth application can become a Geode session. Requires possession of a token for the test identity; no-scope does not mean unusable for login. Fixed 0.61.2. |
| [GHSA-957f-2wqc-2434](https://github.com/advisories/GHSA-957f-2wqc-2434), CVE-2026-160691 | 0.39.2 to before 0.61.2 | When user lookup fails, installation-token fallback selects the sole repository's owner as the authenticated principal. A repository-scoped CI token is not an owner identity credential. Fixed 0.61.2. |
| [GHSA-xpq6-rxc9-fqcg](https://github.com/advisories/GHSA-xpq6-rxc9-fqcg), CVE-2026-160692 | 0.1.0 to before 0.61.3 | Starting device login returns an existing unexpired attempt for the same client IP. Independent clients behind one public address can share an attempt and compete for completion. Fixed 0.61.3. |
| [GHSA-292h-7mvm-4gx6](https://github.com/advisories/GHSA-292h-7mvm-4gx6), CVE-2026-160693 | 0.39.2 to before 0.61.4 | Caller-controlled forwarding headers steer effective client IP in login, polling and download accounting. It extends the previous login issue only where both vulnerable behaviors coexist. Fixed 0.61.4. |

The [token-login patch](https://github.com/geode-sdk/server/commit/7aa519a482b10e24edfa527dfe6421fa03f30b56) removes the route, rather than introducing an audience check to that route. The [device-attempt patch](https://github.com/geode-sdk/server/commit/6b04c513423715e5c66a3c15ca663435fa923efa) removes reuse by IP. The [client-IP patch and regression tests](https://github.com/geode-sdk/server/commit/d093442013a91c50767fa3af9290bad6e3259d2d) switch affected handlers to a socket-peer/trusted-proxy extractor. Treat each as an independent negative control, not one universal fix.

## Authorized operator workflow

### Inputs and containment

- A disposable Geode deployment with its database and upstream GitHub interactions isolated, plus fixed-version controls.
- Two synthetic developer identities, two browser profiles, a scratch repository and a test OAuth application. Prefer a mocked GitHub API for token classification and session-identity recording.
- An owned direct connection and an owned reverse proxy. Record the real peer separately from any effective-IP field.
- A recorder that replaces issued bearer values with opaque local labels before saving evidence. No production tokens, workflow logs, real device codes or authorization URLs in reports.

Do not test public mod infrastructure, solicit another user's OAuth consent, collect CI credentials, publish mods, approve updates, or change staff roles. Stop at a synthetic identity decision in the isolated deployment.

### 1. Discover every identity conversion, including fallback paths

In an authorized source checkout, use read-only searches:

```bash
rg -n 'github_token_login|get_installation|fetch_or_insert_github' src
rg -n 'get_one_by_ip|start_polling_auth|realip_remote_addr|ClientIp' src
```

Trace the route's input token through user lookup, installation lookup, principal selection and local session issuance. Record which failed lookup triggers fallback. Count accessible repositories separately from principal type: a list containing exactly one repository proves neither user ownership nor interactive user authentication.

**Proposed decision matrix, not an executed exploit:**

| Synthetic upstream fixture | Question for the local session recorder |
| --- | --- |
| Invalid token | Is issuance denied rather than rescued by an unrelated fallback? |
| User token from the intended application | Which synthetic user becomes the local principal? |
| Same synthetic user, token from a different test application | Is token validity incorrectly treated as application binding? |
| Installation token with one owned repository | Does repository owner data become a user or organization principal? |
| Installation token with no repositories or multiple repositories | Does cardinality alone determine whether identity conversion occurs? |

On 0.61.2 and later, confirm that the removed token-login route no longer issues a session; record actual route status rather than assuming a particular 404/405 behavior. For another product, use its documented supported login flow as the positive control. Do not generalize Geode's route removal into an assertion that every personal access token login is vulnerable.

### 2. Separate device-attempt identity from network location

Use two independent client profiles through the same owned egress. Start one attempt per profile without authorizing either. Compare attempt identifiers in memory, saving only equality/difference labels. Reverse the initiation order and repeat after expiry in the disposable database.

Then, only in the lab, authorize one synthetic identity and observe which profile can receive its local session. Respect provider polling intervals; use the mock provider for repeated permutations. Stop before any privileged operation. Compare pre-0.61.3 with 0.61.3: creating independent attempts should no longer return the other profile's existing attempt. Do not call UUID equality alone a completed account takeover.

### 3. Test proxy provenance separately from shared-egress collisions

Keep the socket peer constant and vary only owned canary forwarding headers. Compare no headers, `Forwarded`, `X-Forwarded-For`, both together, and a multi-hop XFF chain on direct and proxy-mediated paths. Record effective IP at start and poll independently, without spoofing a real user's address.

The fixed extractor ignores forwarding claims from an untrusted peer, parses XFF only for trusted peers, and walks past trusted hops from the right. Its tests cover multiple header lines, malformed entries and mapped addresses. Loopback is implicitly trusted in this implementation, so do not use a loopback peer as the untrusted-peer negative control. Run these distinctions in isolated network namespaces or with a request-construction harness.

A 0.61.3 instance can still have the header issue while no longer reusing same-IP attempts. Report that version intersection explicitly; do not carry the old account-takeover chain forward solely because the header behavior remains.

## Evidence and reporting

Save a table containing build/release, route family, fixture token category, upstream lookup outcome, selected synthetic principal, attempt equality, real peer, proxy policy and effective IP. Redact all bearer values and device codes before persistence.

**Reusable bug-hunting heuristics:**

- Follow identity fallback branches after a successful provider call fails to produce a user. An installation, repository, organization and person are different principal types.
- Compare application binding independently from scopes. A token with little API privilege can still be wrongly accepted as a local login credential.
- Test two ordinary clients sharing egress before assuming IP-bound login state is isolated.
- Separate a session-key collision from a forged effective-IP source; each needs its own fixed-version control.

**Verification boundary:** This page is based on advisory, upstream patch and release review. The replay matrices are proposed lab workflows. No vulnerable Geode service, live OAuth exchange, session takeover or mod publication was executed for this entry.

## Primary sources

- Reporter ggodpl: [application-binding analysis](https://github.com/ggodpl/geode-server-security-advisory/blob/main/advisories/01-github-token-audience.md), [repository-token principal confusion](https://github.com/ggodpl/geode-server-security-advisory/blob/main/advisories/02-repo-token-owner-fallback.md), [shared-IP device attempts](https://github.com/ggodpl/geode-server-security-advisory/blob/main/advisories/03-ip-bound-login-attempts.md), and [forwarding-header provenance](https://github.com/ggodpl/geode-server-security-advisory/blob/main/advisories/04-xff-client-ip-spoofing.md).
- Upstream releases: [0.61.2, November 28](https://github.com/geode-sdk/server/releases/tag/v0.61.2), [0.61.3, December 2](https://github.com/geode-sdk/server/releases/tag/v0.61.3), and [0.61.4, December 5](https://github.com/geode-sdk/server/releases/tag/v0.61.4), all in 2026.
