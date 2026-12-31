# JSON::PP wave (1 GHSA): escaped zero changes object identity

## Signal

JSON::PP can decode an escaped digit zero differently from its literal equivalent, including inside object keys. For an authorized parser-differential assessment, inspect whether one component approves JSON bytes while a Perl consumer interprets a different object. A parser discrepancy is not itself proof of application authorization bypass.

## Confirmed scope and sources

- [GHSA-2942-rwj9-59h3](https://github.com/advisories/GHSA-2942-rwj9-59h3), CVE-2026-160812, reports versions 4.08 through releases before 4.19.
- The [exact upstream patch](https://github.com/makamaka/JSON-PP/commit/8aa3aa37c845da87a62d09bcaa016ae3441ce613) changes Unicode escape handling and adds regression coverage. A false-valued decoded `0` was dropped.
- [Upstream Changes](https://github.com/makamaka/JSON-PP/blob/master/Changes) dates 4.19 to December 7, 2026. The patch was authored December 2 and committed December 6; global advisory ingestion on December 31 is not the fix date.

## Prerequisites and inputs

Use an owned lab or an explicitly authorized application. Record the effective parser module path, version, wrapper options, and the bytes reaching each parsing stage. Dynamic Perl loading can select a different module than the system package inventory suggests.

Prepare two synthetic keys, `marker` and `marker0`, and distinct harmless values. Do not use real role, account, payment, or tenant identifiers. Keep downstream writes and privileged operations denied or replaced by recording stubs.

## Replay workflow

1. Identify all JSON consumers along the same request path: edge validation, application decode, queue ingestion, and later reparsing. Confirm JSON::PP is actually reached.
2. Establish a literal control containing both synthetic keys. Capture the complete decoded key set and values, not just the HTTP status.
3. Replace only the final zero in one key with its JSON Unicode escape. Keep the raw bytes fixed between stages; do not let a fixture generator normalize them first.
4. Compare literal and escaped values separately from keys. A key collision can overwrite another synthetic field even when no parse error occurs.
5. Repeat with the patched parser and an independent reference decoder. Require identical objects for semantically equivalent strings, and preserve two distinct keys in the collision case.
6. In a disposable application harness, record the object seen by the policy check and by the final consumer. Stop at the denied sink. Only claim an application boundary violation if the discrepancy survives the actual dataflow and changes the recorded decision.

## Local marker-only verification

The following were exercised against upstream parent `e665953b9f5ccffa442e83be2d9c5d25fa25235e` and patched commit `8aa3aa37c845da87a62d09bcaa016ae3441ce613`, loaded from separate scratch directories:

| Input class | Parent result | Patched result |
| --- | --- | --- |
| Literal value `10` | `10` | `10` |
| Value `1` followed by escaped zero | `1` | `10` |
| Literal `marker=A`, escaped-zero `marker0=B` | `marker=B`, no `marker0` | `marker=A`, `marker0=B` |
| Escaped zero alone as a value | Empty string | `0` |

Five assertions passed for each snapshot, including separate collision and distinct-key checks. Both snapshot modules identify as 4.18, so version text alone does not distinguish this individual patch. Example invocation pattern, after placing the reviewed module and marker harness under an owned scratch root:

```sh
perl -I"$SCRATCH/before" "$SCRATCH/canary.pl" before
perl -I"$SCRATCH/after" "$SCRATCH/canary.pl" after
```

This was local decoder execution only. No application, network request, account change, or authorization exploit was executed. The cross-component application workflow above is proposed validation, not a reproduced application finding.

## Reporting heuristic

Attach raw fixture bytes, loaded module paths, exact source revisions, decoded key/value tables, and the policy-versus-consumer decision trace. Distinguish escaped-character loss from ordinary duplicate-key handling. If an earlier stage reserializes JSON canonically, test the resulting bytes rather than assuming the original differential remains reachable.

## Safety boundary

Use marker objects only. Do not test production authorization fields, mutate retained records, or infer compromise from a dependency version. Do not extend this parser workflow into cryptographic signature or token-verification bypass testing.
