# Blackboard LMS wave (11 GHSAs): foreign-tenant IDs accepted without scope binding

**Wave in one line:** Five Blackboard LMS advisories show the same defect shape across five controllers (the foreign-tenant object ID is accepted without a scope check), plus an OAuth email-link takeover, an API-secret authentication bypass, a client-controlled safety flag, and local-daemon origin-validation misses in the same publication wave.

## Blackboard LMS multi-tenant authorization wave

Blackboard LMS 0.1.x had five authorization defects across five controllers, all fixed in the same release train (0.1.16). The shared root cause: the controller accepted a caller-supplied object ID and looked it up without verifying the object belongs to the caller's tenant.

| GHSA | Sink | Boundary crossed |
|---|---|---|
| GHSA-m9x9-4h58-x4g9 | `ReportsController#show` | Privileged user reads another tenant's report by supplying a foreign report ID |
| GHSA-ppqj-xvx3-h6xr | `TeamsController#all_users`, `UserSearchesController#load_users` | Learner lists another tenant's team members |
| GHSA-wcpq-vg6c-4qp8 | `MaterialsController#index` | User views course materials for a course ID outside their enrollment |
| GHSA-53xp-4h9h-r7gm | `Embeds::VideosController#show` | Token holder for course A fetches course B's videos by content ID |
| GHSA-p8x6-66jh-74xq | Chatwoot webhook endpoint | No authentication, CSRF, or signature check; numeric account ID is guessable, so forged conversation events can be POSTed |

**Operator rules:**

- Multi-tenant authorization checks must bind the *target object* to the caller's tenant, not just confirm the caller is authenticated. Test every detail/list/search endpoint with a foreign-tenant object ID from a low-tier account.
- Token-scoped access (SCORM/embeds) must bind the token to the specific object it was minted for, not just to the tenant. A valid token from one course fetching another course's content is a scope-confusion defect.
- Webhook endpoints with numeric IDs are enumerable: probe `/webhook/<id>` sequences on any unauthenticated integration route and diff behavior between IDs.

## InsForge: OAuth identity linking by unverified email

GHSA-c44q-p5pp-85gj (critical): `findOrCreateThirdPartyUser()` linked OAuth identities to existing accounts by matching the provider-reported email. An attacker could register a victim's email on Discord or GitHub (where email verification is optional) and inherit the victim's InsForge account.

**Operator rule:** on every OAuth login path, test whether identity linking uses an *unverified* claim. Register a throwaway provider account with a target email, then sign in through the app. If the provider does not enforce verified-email on registration, the link step is an account takeover primitive.

## Komodo: API-secret header accepted as identity

GHSA-6mj9-pmxq-v34j (critical): Komodo 2.0.0 to 2.4.0 accepted any `X-API-SECRET` value as proof of the key owner's identity, allowing `UpdatePassword` and `CreateApiKey` on `/auth/manage`. The secret value itself was the only credential, with no binding between the presented secret and the account it claimed.

**Operator rule:** when a service accepts a bare secret header, verify the secret is compared against a server-side record for the *claimed* account, not just checked for presence or length. A secret that authenticates "as whoever asks" is an impersonation primitive.

## tick-stock-panel: client-controlled safety flag

GHSA-p9q3-q7rc-wpf3 (critical): `POST /api/save-strategy` accepted a client-supplied `strict` flag and set it to `false` to bypass strategy code safety checks, allowing arbitrary Python execution.

**Operator rule:** any server-side safety/sandbox toggle that the requester can set is not a control. Diff the accepted parameter set against the server's safety configuration and try setting every boolean/level parameter to the weaker value.

## Teable: literal-string private-IP denylist

GHSA-3h9x-v59h-f4pq: `isPrivateIp()` in `DataDbPreflightService.validateNetwork()` blocked only the literal string `127.0.0.1`. Authenticated attackers could reach internal hosts through alternate loopback spellings.

**Operator rule:** SSRF guards that match literal IP strings are bypassable via `0.0.0.0`, `::1`, `0x7f000001`, decimal/hex/octal encodings, and `017700000001`. Run the full loopback-spelling battery against every `isPrivateIp`/denylist check.

## Presenton: nginx alias without trailing slash

GHSA-vg4r-h47r-f9gp: an nginx `/static` alias configured without a trailing slash allowed `/static../server.py` to escape the static root and read server files unauthenticated.

**Operator rule:** every nginx `location ... alias` and Apache `Alias`/`ScriptAlias` needs a trailing-slash parity check. `/static../<file>` against every static prefix is a five-second probe.

## Graphify: Fortran #include file read

GHSA-w654-x75v-3qvf: `_cpp_preprocess()` followed crafted Fortran `#include` directives with absolute or `../` paths, letting a supplied repository read victim files.

**Operator rule:** build-time preprocessors (Fortran, C, LaTeX) that resolve includes from untrusted source are file-read orphans. Test `#include`/`#include_path` handling on any tool that ingests code repositories.

## Local-daemon origin validation

- GHSA-2fhg-6vh5-vg8g (Mirage): a local daemon API lacked Host-header checks, CORS policy, and server-side authentication, allowing any malicious page to reach the daemon.
- GHSA-9q3m-qfr9-fhrj (Plannotator): a local plan-review server accepted `/api/approve` and `/api/deny` POSTs without origin or session checks.

**Operator rule:** every localhost-bound control plane must be tested from a browser context, not just curl. No `Origin`/`Host` check plus no session token equals drive-by command execution for any visited page.

## Validation boundary

Prove each leg in a lab with synthetic tenants, fake provider accounts, and owned callback listeners. Do not test authorization differentials against production tenants or real user accounts.

## Source

- [Blackboard LMS GHSA-m9x9-4h58-x4g9](https://github.com/advisories/GHSA-m9x9-4h58-x4g9)
- [Blackboard LMS GHSA-ppqj-xvx3-h6xr](https://github.com/advisories/GHSA-ppqj-xvx3-h6xr)
- [Blackboard LMS GHSA-wcpq-vg6c-4qp8](https://github.com/advisories/GHSA-wcpq-vg6c-4qp8)
- [Blackboard LMS GHSA-53xp-4h9h-r7gm](https://github.com/advisories/GHSA-53xp-4h9h-r7gm)
- [Blackboard LMS GHSA-p8x6-66jh-74xq](https://github.com/advisories/GHSA-p8x6-66jh-74xq)
- [InsForge GHSA-c44q-p5pp-85gj](https://github.com/advisories/GHSA-c44q-p5pp-85gj)
- [Komodo GHSA-6mj9-pmxq-v34j](https://github.com/advisories/GHSA-6mj9-pmxq-v34j)
- [tick-stock-panel GHSA-p9q3-q7rc-wpf3](https://github.com/advisories/GHSA-p9q3-q7rc-wpf3)
- [Teable GHSA-3h9x-v59h-f4pq](https://github.com/advisories/GHSA-3h9x-v59h-f4pq)
- [Presenton GHSA-vg4r-h47r-f9gp](https://github.com/advisories/GHSA-vg4r-h47r-f9gp)
- [Graphify GHSA-w654-x75v-3qvf](https://github.com/advisories/GHSA-w654-x75v-3qvf)
- [Mirage GHSA-2fhg-6vh5-vg8g](https://github.com/advisories/GHSA-2fhg-6vh5-vg8g)
- [Plannotator GHSA-9q3m-qfr9-fhrj](https://github.com/advisories/GHSA-9q3m-qfr9-fhrj)
