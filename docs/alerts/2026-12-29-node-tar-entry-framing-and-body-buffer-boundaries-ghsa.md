# node-tar wave (2 GHSAs): archive entry boundaries diverge across readers

**Wave in one line:** Archive inspection can approve a different member set from the extractor, while an entry-body convenience API can return a backing buffer larger than the intended file.

## Confirmed scope

| Boundary | Advisory | Affected npm `tar` | First patched version |
| --- | --- | --- | --- |
| Entry body versus backing memory | [GHSA-q6pp-gp3x-fc7h, CVE-2026-162092](https://github.com/isaacs/node-tar/security/advisories/GHSA-q6pp-gp3x-fc7h) | `>=8.0.0, <=8.1.3` | `8.1.4` |
| Inspection versus extraction framing | [GHSA-2h56-6pjq-xv8m, CVE-2026-162021](https://github.com/isaacs/node-tar/security/advisories/GHSA-2h56-6pjq-xv8m) | `<=8.1.5` per upstream metadata | `8.1.6` |

Upstream publication dates are December 6 and December 9, 2026 respectively. December 29 is the global advisory ingestion date, not the initial disclosure date. The broad checksum version range is upstream metadata, not a claim that every historical release was independently tested here.

## Prerequisites and inputs

Use an authorized local upload/import application or disposable reproduction project. Record the exact resolved npm package version, runtime, compression format, input chunk type, entry-body API, inspection tool, extractor options, and downstream storage or download handler.

Use only initialized synthetic bytes, harmless file names and an empty extraction root. Disable execution, package installation, lifecycle hooks, deployment and downstream document rendering. Do not test heap reuse on a shared service or attempt to recover another user's data.

## Body API workflow: measure the object that leaves the parser

The source-reviewed [8.1.3 helper](https://github.com/isaacs/node-tar/blob/v8.1.3/src/concat.ts) uses `.slice()` for a single part. The [8.1.4 helper](https://github.com/isaacs/node-tar/blob/v8.1.4/src/concat.ts) replaces that branch with an explicit `Uint8Array` copy. The [entry-body implementation](https://github.com/isaacs/node-tar/blob/v8.1.4/src/read-entry.ts) is a separate review target: distinguish a view's logical length and offset from its backing `ArrayBuffer`.

Recommended application replay:

1. Seed a fully initialized parent buffer with a fixed synthetic neighbor marker and a short, disjoint file-body marker. Never use uninitialized allocation.
2. Supply equivalent archive content through plain `Uint8Array`, Node `Buffer`, and compressed-stream inputs. Keep chunk partitioning in the evidence because a one-part fast path may behave differently from collection across multiple parts.
3. For each body API actually used by the application, record logical body length, byte offset, backing-buffer length, saved-object length and downloaded-object length.
4. Stop at a synthetic marker crossing the intended file boundary. Establish whether the application returns the backing store, a correctly bounded view, or an independent copy.
5. Repeat with the patched dependency and identical application wiring. A package-level size mismatch is not automatically a remotely observable application leak.

### Locally exercised, limited canary

An isolated Node expression model, not a vulnerable tar application, used a fully initialized 64-byte parent and a 3-byte body. The old single-part expression retained a 64-byte backing store containing the synthetic neighbor. The replacement produced an independent 3-byte backing store. Mutating the parent changed the old view but not the copy; a plain `Uint8Array` was the negative control.

Source assertions also checked the exact helper branches. No compressed archive, pooled allocation, other process memory, token, customer upload or vulnerable package was executed or inspected. This verifies copy semantics only; the application replay above remains proposed.

## Framing workflow: compare approved members with consumed members

The checksum advisory reports that an eight-byte field was read with a twelve-byte decoder, causing a valid header to be rejected and its body reconsidered as headers. Inspection with GNU tar, bsdtar or Python can therefore disagree with node-tar. Upstream states that entry path and link checks still apply: this finding alone is not an extraction-root escape. Strict mode turns the warning into an error.

The [8.1.6 header decoder](https://github.com/isaacs/node-tar/blob/v8.1.6/src/header.ts) bounds checksum parsing to eight bytes. Its [differential regression suite](https://github.com/isaacs/node-tar/blob/v8.1.6/test/differential.test.ts) provides a source-reviewed fixture family, including eight-digit checksums. These are archive-format checksums, not cryptographic protections.

Recommended lab replay:

1. Inventory every reader in the upload pipeline: gateway inspection, malware/content scanner, manifest generator, application listing and final extraction.
2. Use an inert upstream regression fixture, after reviewing it, and compare each reader's member-name list, entry type, declared size, warnings and exit status. Do not infer acceptance from exit status alone.
3. Compare default and strict node-tar handling. Keep warning-to-error behavior separate from the member-set comparison.
4. Extract only harmless text markers into a disposable root with execution disabled. Compare inspected members, extracted members and the application's final allowlist decision.
5. Require an application consequence before reporting a scanner bypass: for example, an unapproved marker member reaching storage despite a policy requiring approval of every member. Do not claim malware execution or path traversal from parser disagreement alone.

## Evidence and reporting

Preserve an environment manifest, synthetic fixture identifier, member decision table, body-size table, sanitized warning output, application readback and patched negative controls. Separate upstream reproduction claims, local expression-model results and proposed end-to-end tests.

The durable heuristic is to bind approval to the same bytes and member interpretation that the consumer uses. For body APIs, test the exported object's extent, not merely the displayed filename or the view's reported length.
