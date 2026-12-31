# rustypaste wave (1 GHSA): expiry naming escapes a previously validated upload path

**Finding:** an upload-path check can succeed while a later filename rewrite changes the destination. Audit sibling handlers and the final write, not only the shared containment helper.

## Confirmed scope and chronology

[GHSA-pjm8-p39g-qxvw](https://github.com/advisories/GHSA-pjm8-p39g-qxvw), CVE-2026-162919, describes an incomplete repair of CVE-2026-90774 affecting rustypaste before 0.18.2. The [reporter's advisory](https://vciy.com/advisories/vciy-2026-0001) identifies two remaining conditions: a containment helper accepted the base directory itself, and URL-paste expiry handling reused the original filename after validation.

The [exact patch](https://github.com/orhun/rustypaste/commit/e752139494ac6a840d5c19488f7afd9a2fa28f60) and [0.18.2 release](https://github.com/orhun/rustypaste/releases/tag/v0.18.2) date to November 8, 2026. The reporter page records November 12 publication and a December 30 disclosure update; GitHub's global advisory was ingested December 31 UTC. These are not four different fixes.

### Source-backed boundary

Comparison of [0.18.1 URL/file storage](https://github.com/orhun/rustypaste/blob/v0.18.1/src/paste.rs) and [0.18.2 storage](https://github.com/orhun/rustypaste/blob/v0.18.2/src/paste.rs) confirms:

- `store_file` already derived its effective filename from the validated path. `store_url` did not.
- URL expiry appended a timestamp through `set_file_name`, using the earlier name rather than the validated basename.
- The repair derives that basename first. The [fixed helper](https://github.com/orhun/rustypaste/blob/v0.18.2/src/util.rs) also requires a strict descendant, rejecting equality with the cleaned base.

Keep the impact bounded: URL-paste content is URL-parsed, and expiring names carry a timestamp suffix. This finding alone does not establish unrestricted file content, arbitrary extension overwrite, shell execution, or host compromise. Lexical containment is also not proof of symlink-safe filesystem resolution.

## Prerequisites and inputs

Use an owned, disposable instance or a denied-write harness around the exact deployed revision.

Record:

- Exact build, upload root, enabled paste types, and effective upload authentication.
- Whether caller-selected filenames reach URL and one-shot URL storage.
- Explicit expiry versus configured default expiry, including the final computed value.
- A unique marker name, an owned URL such as `https://example.invalid/rustypaste-canary`, and a scratch-only sibling directory.

Do not assume anonymous upload is enabled. Do not use credential files, service configuration, startup paths, existing pastes, or executable payloads.

## Replayable validation workflow

1. **Map every writer.** Trace multipart type dispatch to `store_file`, remote-file storage, `store_url`, and one-shot URL storage. Separate a stored URL string from a remote-file fetch. Do not treat their names as equivalent behavior.
2. **Build a decision table.** For each relevant handler, compare ordinary child names, names that normalize to the base, nested child names, and sibling-prefix controls. Cross these with absent/present expiry and absent/present filename overrides. Begin with a denied write sink, not network payload delivery.
3. **Capture representations in order.** Record the original filename, cleaned base, validated path, basename used for expiry, final destination, and attempted write operation. Preserve the raw request separately from decoded values.
4. **Prove the last boundary.** Require the final destination to remain a strict descendant of the correct paste-type directory after every transformation. A successful helper return or an upload response is not final-path evidence.
5. **Use a tiny canary only if needed.** In an approved lab, permit one URL-string marker write into the disposable tree. Compare expected and actual locations, then remove only the artifacts created for the test. Keep callbacks disabled; storing a URL is enough for this path check.
6. **Run fixed negative controls.** Repeat the same table against 0.18.2 or the deployed repaired artifact. Equality should be rejected, valid child uploads should still work, and expiry should operate on the validated basename. Investigate configuration or transport differences before calling any discrepancy a bypass.

## Evidence and reporting

Attach a compact table:

| Handler | Filename class | Effective expiry | Validated path | Final write path | Result |
| --- | --- | --- | --- | --- | --- |
| URL paste | ordinary child | present | scratch URL subtree | same subtree | positive control |
| URL paste | normalizes to base | present | record decision | denied sink only | boundary control |
| File paste | matching class | present | record decision | denied sink only | sibling comparison |

Include the exact revision, authentication prerequisite, timestamp suffix, content restrictions, and fixed-build comparison. Redact tokens and unrelated paths. Do not infer public retrieval, overwrite, persistence, or execution from an out-of-subdirectory destination alone.

**Local verification:** eight static assertions passed against the retrieved tagged sources. A separately compiled Rust standard-library model passed six synthetic path assertions, covering reflexive `starts_with`, strict-child checks, sibling-prefix rejection, and basename replacement. The model performed no filesystem access. No vulnerable rustypaste service, HTTP exploit, or application file write was executed; the replay above is a proposed lab workflow.

## Reusable heuristic

After a path fix, inventory sibling writers and every subsequent operation that changes a path. Ask two separate questions: must containment be strict, and is the final filename derived from the validated representation? A shared helper cannot protect a caller that reconstructs an untrusted path afterward. The [reporter's sibling-handler analysis](https://vciy.com/articles/sibling-handlers-incomplete-cve-fixes) provides additional context for this audit pattern.
