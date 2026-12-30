# Mage AI wave (2 GHSAs): role fallbacks and repeated decoding need sink-level proof

**Wave in one line:** Two December 30 reports connect authenticated API input to shell execution or outside-project files, but the retrieved upstream source differs from the reported vulnerable shapes. Fingerprint the deployed implementation before claiming either chain.

## Findings and evidence limits

- [GHSA-m4v4-r2m2-mrvc, CVE-2026-162369](https://github.com/advisories/GHSA-m4v4-r2m2-mrvc): [Tenable TRA-2026-79](https://www.tenable.com/security/research/tra-2026-79) describes an unconditional permission override plus command tokenization followed by shell reconstruction. These are independent authorization and execution boundaries.
- [GHSA-j744-3cgx-r5mx, CVE-2026-162368](https://github.com/advisories/GHSA-j744-3cgx-r5mx): [Tenable TRA-2026-78](https://www.tenable.com/security/research/tra-2026-78) describes repeated URL decoding plus a platform-mode containment exemption, allowing authenticated file access outside the project.

Both reporter advisories were initially released December 30, 2026 and state no known solution. That is the reporter's status, not proof that every currently retrievable revision implements the described defects.

At upstream snapshot `b60e69d3ab458802ec177511c70c0a961516970e`, dated December 11:

- [VersionControlFilePolicy](https://github.com/mage-ai/mage-ai/blob/b60e69d3ab458802ec177511c70c0a961516970e/mage_ai/api/policies/VersionControlFilePolicy.py) declares Editor-role conditions without the reported unconditional override.
- [Version-control models](https://github.com/mage-ai/mage-ai/blob/b60e69d3ab458802ec177511c70c0a961516970e/mage_ai/version_control/models.py) use `create_subprocess_exec()` in `BaseVersionControl.run_async()`, not the reported shell sink.
- [File containment](https://github.com/mage-ai/mage-ai/blob/b60e69d3ab458802ec177511c70c0a961516970e/mage_ai/data_preparation/models/file.py) compares absolute paths with `os.path.commonpath()`; the helper has no platform-mode early return.

The retrieved `0.9.81` tag files show the same distinctions. This review does not establish the affected release boundary, a fix commit, or that those negative controls make the entire application safe. Do not label the inspected snapshot exploitable from the advisory text alone.

## Prerequisites and inputs

Use an authorized disposable deployment or a source-level harness, two test roles below/at Editor, an isolated project and a synthetic sibling directory inside the same scratch parent. Record the installed wheel/container digest, source revision, authentication setting, effective policy registrations and platform-mode state. Keep cloud credentials, production Git remotes, notebooks and customer files out of the fixture.

## Workflow 1: separate role enforcement from command interpretation

1. Trace the version-control resource's update dispatch to its effective action and writable-field policies. Evaluate both primary and fallback predicates, including dynamically registered rules. An Editor check visible in one declaration is not the final authorization decision.
2. Install a denied process recorder before invoking the handler. It must capture the chosen process API, argument boundaries, working directory and role, then abort without starting Git or a shell.
3. Compare a harmless version-query request from the lower role against the Editor control. Separate HTTP rejection, resource dispatch and recorder reachability. No-login behavior is a separate control, not evidence of a low-role bypass.
4. Feed an inert quoted marker containing spaces through the command preparation stage. Compare the resulting argument list with the object passed to the recorder. Tokenization followed by string joining must not be mistaken for preserved argument boundaries.
5. If the installed implementation differs from the reporter, report that mismatch and stop short of an RCE claim. An executable argument vector alone does not prove complete Git option safety either; evaluate that separately within scope.

## Workflow 2: measure decoding at the final file boundary

1. Create only an in-project marker and a sibling marker under a disposable parent. Record expected bytes before testing.
2. Compare ordinary, once-encoded and twice-encoded selectors with platform mode off and on. Derive the real route and identifier shape from the deployed handler; do not assume a universal request URL.
3. Record values at ingress, request filtering, resource lookup, project-root selection and final file-open authorization. The [request filter](https://github.com/mage-ai/mage-ai/blob/b60e69d3ab458802ec177511c70c0a961516970e/mage_ai/server/api/base.py) and [file resource](https://github.com/mage-ai/mage-ai/blob/b60e69d3ab458802ec177511c70c0a961516970e/mage_ai/api/resources/FileContentResource.py) contain distinct decode sites; their mere existence does not establish an escape when a later containment check rejects it.
4. Begin with denied file-open/write recorders. Only an explicitly approved scratch-only replay may return or modify the synthetic sibling marker. Confirm read and write independently; a successful read does not establish a write path.
5. Preserve rejection and unchanged-marker controls. Never substitute credential, environment, source-secret or production configuration paths for canaries.

## Report and handoff

Attach a role-by-operation table, mode-by-selector table, raw-to-final value trace, source/artifact identifiers and redacted recorder output. Distinguish reporter claims, reviewed implementation, synthetic tests and an actual application replay.

**Verified for this entry:** primary advisories and pinned upstream source reviewed; static source assertions executed. No Mage AI service, vulnerable handler, shell command, Git operation or outside-project file access was executed. The replay workflows above are proposed validation procedures, not claimed exploit results.

Related: [Mage AI event-handler authentication parity](2026-09-21-auth-method-precedence-http-verb-allowlists-and-acl-tiebreak-drift-ghsa.md#december-23-follow-up-mage-ai-event-handlers-skip-auth-despite-require_user_authentication-ghsa-m6vh-4g3p-pq38). Missing login checks, permissive role fallbacks and filesystem containment are distinct hypotheses, even on one product.
