---
title: "Gravitee API Management SpEL plan selection rule expression injection (GHSA-m283-5862-xf62)"
---

# Gravitee API Management SpEL plan selection rule expression injection (GHSA-m283-5862-xf62)

Source: hourly offensive-security scan of GitHub Security Advisories, 2026-12-23 (GHSA-m283-5862-xf62 / CVE-2026-158335, published 2026-12-23T00:31:13Z).

**Wave in one line:** a stored SpEL selection rule written by an API OWNER is evaluated by the Gateway on every request, so a configuration field becomes a code-execution sink for a lower-privilege principal.

## Advisory

| Product | GHSA / CVE | Boundary |
| --- | --- | --- |
| Gravitee API Management `< 4.10.35`, `4.11.x < 4.11.32`, `4.12.x < 4.12.26`, `4.13.x < 4.13.2` | [GHSA-m283-5862-xf62](https://github.com/advisories/GHSA-m283-5862-xf62) / CVE-2026-158335 | Expression language injection in `PlanBasedAuthenticationHandler.canHandleSelectionRule()`: plan managers store SpEL selection rules invoking `T(java.lang.Runtime).getRuntime().exec()`, which the Gateway evaluates on any request, executing OS commands as the Gateway service account. |

## Operator rules

- **Stored-expression sinks:** any configuration field that a non-admin principal can write and that the platform evaluates at request time (SpEL, OGNL, MVEL, EL, template engines) is a code-execution boundary. Inventory writable expression fields before testing algorithm-level injection.
- **Write-time vs eval-time privilege split:** the principal who authors the expression is often weaker than the principal who evaluates it. Record both principals; the gap is the severity driver.
- **Evaluation trigger reachability:** confirm the expression evaluates on unauthenticated or low-privilege traffic (not only on the author's own requests) before claiming blast radius.
- **Canary proof:** use an inert command marker (file write to a disposable path or DNS callback) as the exec canary; never run arbitrary commands on a shared gateway.
- **Sibling sweep:** after confirming one expression field, grep the platform for other stored-expression fields (policies, routing rules, auth handlers) written by the same role.

## Scope note

Confirmed from the advisory text; no live Gravitee instance was tested during this scan. Fix version bands are stated in the advisory. The same stored-expression pattern applies to any gateway/config platform that evaluates user-authored expressions at runtime.
