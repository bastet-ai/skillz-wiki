# Glob wave (1 GHSA): literal paths bypass subtree exclusions

A custom `IgnoreLike.childrenIgnored()` policy can block recursive discovery while a caller-supplied literal path still selects descendants of the excluded directory. This gives bug hunters a useful test for agent file selectors, repository packagers, and search wrappers: compare equivalent selections that reach a directory through different traversal branches. A filename result is not yet proof that an application reads or transmits its contents.

## Confirmed scope and chronology

- [GHSA-w4g8-mp59-hhc3 / CVE-2026-162268](https://github.com/isaacs/node-glob/security/advisories/GHSA-w4g8-mp59-hhc3) identifies npm `glob >=9.2.0, <15.0.14`, fixed in `15.0.14`. Upstream rates it low severity.
- The [exact upstream patch](https://github.com/isaacs/node-glob/commit/cfe7176472407aee0ea8f46c72a7f9617bbd62a8) and [15.0.14 release](https://github.com/isaacs/node-glob/releases/tag/v15.0.14) are from December 25, 2026. The upstream advisory was also published December 25; December 31 UTC global ingestion is not a fresh fix date.
- The important prerequisite is an application using the optional custom subtree hook as a boundary while accepting caller-influenced patterns. Do not infer exposure from a lockfile alone.
- With string ignore patterns, upstream reports directory enumeration despite exclusion, but returned names remain filtered. Do not report that case as equivalent content disclosure.

## Why equivalent selections differ

The old walker consulted the subtree predicate on its queued traversal target. The pattern processor could resolve literal components, an anchored root, or a globstar-parent transition without revisiting that gate. A match-level `ignored()` decision is separate from a children-only policy.

The patch passes the subtree predicate into `Processor.processPatterns()` and checks newly reached directories before matching children or adding subwalks. Its regression tests preserve an important distinction: the excluded directory itself can remain a valid match, although its descendants must not be returned. Leaving such a directory for an allowed sibling is also not automatically a violation.

## Authorized validation workflow

**Prerequisites:** a disposable repository, permission to exercise the application's file-selection feature, the resolved dependency version and import path, and a known fixed comparison build. No real credentials, customer files, or home-directory targets.

1. **Trace the actual selector.** Locate the call to `glob`, the source of the pattern, and the constructed ignore object. Record whether the wrapper uses sync, async, iterator, bundled, or raw entry points. Confirm any independent post-selection authorization.
2. **Seed synthetic fixtures.** Create `allowed/marker.txt`, `excluded/marker.txt`, and `excluded/nested/marker.txt`. Give every file a unique non-sensitive marker. Keep all fixtures inside one scratch root.
3. **Establish controls.** Use a broad recursive pattern and a custom subtree predicate denying `excluded`. Record selected relative names, predicate invocations, and any later file opens separately. A directory-name match alone is not a failure.
4. **Vary only the path shape.** Compare recursive discovery, a direct literal descendant, a literal prefix followed by a wildcard, and a configured root-anchored selection. Add parent-component variants only within the scratch tree. Keep the policy and principal unchanged.
5. **Separate selection from impact.** Instrument the application's read, attachment, packaging, and model-context sinks with a recorder or denial stub. Escalate from a selector defect to application disclosure only when the synthetic marker reaches the intended downstream sink. Do not read real excluded files.
6. **Repeat against the fixed build.** Require excluded descendants to disappear while allowed markers and legitimate directory matches remain. Use fresh selector/cache state for each case, then separately test reused state.

These are proposed lab steps, not a claim that a vulnerable application or exploit was executed for this page. Local verification reviewed upstream source and regression assertions only.

## Evidence and reporting

Retain the package/import identity, hook configuration, fixture tree, exact pattern, selected names, predicate trace, downstream sink decision, and fixed-build comparison. Report custom-hook descendant selection separately from string-ignore enumeration. Avoid claiming filesystem sandbox escape, outside-root access, or prompt-data exfiltration unless that additional boundary is independently demonstrated with owned canaries.

**Reusable heuristic:** a traversal shortcut must enforce the same subtree decision as ordinary recursive walking. Test the shortcut and the ordinary path, not just the policy callback in isolation.
