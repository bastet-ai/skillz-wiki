# rustguac wave (2 GHSAs): token minting escapes caller permissions

**Wave in one line:** restricted credentials can mint broader credentials, either by omitting token constraints or by selecting a more privileged token owner.

## Confirmed scope and sources

| Boundary | Global advisory | Upstream source | Affected versions |
| --- | --- | --- | --- |
| Self-service token constraints | [GHSA-q43x-ch78-8w68](https://github.com/advisories/GHSA-q43x-ch78-8w68) | [GHSA-mf47-q9jh-vrpw](https://github.com/sol1/rustguac/security/advisories/GHSA-mf47-q9jh-vrpw) | 0.2.0 through 1.15.4 |
| Delegated user administration | [GHSA-q4hw-f7qm-r2hq](https://github.com/advisories/GHSA-q4hw-f7qm-r2hq) | [GHSA-w68p-gcpw-5hmm](https://github.com/sol1/rustguac/security/advisories/GHSA-w68p-gcpw-5hmm) | 1.14.0 through 1.15.4 |

Both upstream advisories were published December 23, 2026; global entries arrived December 26. They describe two findings, not four independent bugs. Both identify 1.15.5 as patched. Research credit: Adam Palmer, CWA Security.

`create_my_token` validates `max_role` only when supplied. A capped token with `tokens.self` can omit the cap and expiry at `POST /api/me/tokens`, obtaining its owner's full privileges without an expiry. The child survives revocation of its parent. The patch refuses token-authenticated callers on both token-creation routes.

`admin_create_user_token` accepts `admin.users` without bounding the resulting credential to the caller's permissions. Selecting an administrator as owner yields administrative authority despite lacking `admin.roles`. Subsequent actions appear under that owner, but the token-creation audit retains the creator. The patch also checks effective permission containment.

## Prerequisites and inputs

Use an owned disposable instance with synthetic users and no real remote connections. Prepare an affected version and a separate 1.15.5 negative control. Record version, authentication type, role permissions, token cap, expiry and issuer using redacted labels only.

Create two independent fixtures:

- A synthetic administrator whose CI token is capped to a role containing `tokens.self`.
- A synthetic helpdesk role with `admin.users` but no `admin.roles`, plus a synthetic administrator target.

Do not import real gateway configuration, connect to production desktops, enumerate real users, or retain raw bearer values in terminal transcripts.

## Replay plan: constraint inheritance

This is a proposed lab decision table, not a reproduction executed for this page.

1. With the capped credential, read only its own permission projection at `/api/me`.
2. Submit token-creation variants at `/api/me/tokens`: an explicit permitted cap, an explicit excessive cap, and an omitted cap. Vary expiry separately rather than changing both fields at once.
3. Inspect only returned constraint metadata and the synthetic child identity's own permission projection. A successful status alone does not prove escalation.
4. Using the fixture administrator, revoke the parent credential. Compare parent and child access to `/api/me` without invoking any privileged operation.
5. Repeat on the patched instance and through the administrative token route. Distinguish authenticated sign-in, administrator API key and API token callers.

Command pattern for a read-only identity check, using a private curl header file containing the lab Authorization header:

```sh
curl --fail-with-body --silent --show-error \
  --header @"$LAB_AUTH_HEADERS" "$LAB_BASE/api/me" \
  | jq '{role, permissions}'
```

Keep the header file outside the repository with owner-only access. Do not disable certificate verification. Never print token-creation response bodies into shared logs.

## Replay plan: owner selection

1. Establish that the helpdesk fixture cannot directly assign an administrative role.
2. Compare token creation for itself, a peer and the synthetic administrator at `/api/admin/user-tokens`.
3. For any issued credential, inspect `/api/me` only. Stop once its effective permissions exceed the creator's; a role mutation is unnecessary.
4. Compare creator, selected owner and attributed actor in lab audit records. Do not describe this as audit invisibility.
5. Repeat with a sign-in credential on the patched version. Otherwise, the new ban on API-token callers can mask whether the independent target-permission check works.

## Evidence and reporting heuristic

Retain a sanitized matrix: caller authentication type, caller permissions, target role, cap supplied or omitted, expiry variant, status, resulting effective permissions, and post-revocation result. Redact token strings, cookies, account addresses and audit payloads.

Generalize the test to API-key consoles, deployment platforms and service-account impersonation: authorization to create a credential is not authorization to select any owner or authority. Test omitted fields and lifecycle transitions, not just explicit over-privileged values. Treat permission inheritance, lifetime inheritance and revocation lineage as separate assertions, then delete all fixture credentials and destroy the lab.
