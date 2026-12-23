# Apache Kafka OAUTHBEARER default validator accepts unsigned JWTs by config fallback

**Wave in one line:** A Kafka broker using SASL/OAUTHBEARER with the default validator silently degrades to a no-verification validator when the JWKS endpoint URL is unset, so the broker starts healthy while accepting any unsigned token. The defect is the residual of an earlier fix that only restored signature verification on one configuration path.

- Advisory: [GHSA-j27v-m9ww-p89m](https://github.com/advisories/GHSA-j27v-m9ww-p89m) / CVE-2026-110985, critical.
- Affected: Apache Kafka brokers using SASL/OAUTHBEARER with `sasl.oauthbearer.jwt.validator.class=DefaultJwtValidator` and no `sasl.oauthbearer.jwks.endpoint.url` and no verification key resolver.
- Fixed: see the advisory; pin the version before testing.

## The boundary

`DefaultJwtValidator` selects its implementation from configuration. With the JWKS endpoint URL set, it verifies the JWT signature. Without it (the default) and without a verification key resolver, it silently falls back to `ClientJwtValidator`, which does not verify the JWT signature, algorithm, or issuer. The broker starts with no warning or error. CVE-2026-33557's fix restored signature verification only on the JWKS-URL path, leaving the fallback path unpatched.

## Why this matters for operators

Config-dependent validator selection is a fail-open pattern: the security control exists in code but activates only under one configuration branch, and the inactive branch produces no startup signal. The same shape appears in PKCE exact-match gating and in security controls nested inside other toggles. A scanner that only reads code will miss it; the check must enumerate configuration states and test the enforcement behavior in each.

## Replayable validation

Use a disposable Kafka broker with a synthetic topic and a lab identity provider. No production broker, real credentials, or real tokens.

1. Start the broker with `sasl.oauthbearer.jwt.validator.class=DefaultJwtValidator` and **no** `sasl.oauthbearer.jwks.endpoint.url`. Record startup output: the absence of any warning is itself evidence of the silent fallback.
2. Present a lab-minted JWT with no valid signature (or a signature from an unrelated lab key) and attempt an authorized operation on the synthetic topic. Under the defect, the broker accepts it.
3. Present a JWT with a valid signature from the lab IdP as the positive control; it must also be accepted.
4. Set `sasl.oauthbearer.jwks.endpoint.url` to the lab IdP JWKS endpoint and repeat step 2. The unsigned token must now be rejected. This confirms the fix only covers the JWKS path, matching the CVE-2026-33557 residual claim.
5. Repeat the unsigned-token probe with the token's `iss` and `alg` changed to wrong values. Under the defect these are not verified either; record the decision table.

## Decision table to record

| Config state | Unsigned token | Wrong `iss` | Wrong `alg` | Startup warning |
|---|---|---|---|---|
| Default (no JWKS URL) | accepted (defect) | accepted (defect) | accepted (defect) | none (defect) |
| JWKS URL set | rejected | rejected | rejected | n/a |

## Reporting notes

- Do not claim the broker is exploitable from code reading alone; the config state is the precondition. Evidence must show the broker's actual validator selection.
- The residual-fix framing (earlier CVE fixed one branch) is the durable point: always test the sibling branch of a previously patched control.
- Redact any token material in reports; use short-lived lab tokens and report hashes or prefixes.

## References

- Primary: [GHSA-j27v-m9ww-p89m](https://github.com/advisories/GHSA-j27v-m9ww-p89m) / CVE-2026-110985.
- Predecessor fix tracked by the advisory: CVE-2026-33557.
