# MikoPBX wave (1 GHSA): playback rewrites invalidate file-path checks

**Wave in one line:** A path can pass a preview endpoint's checks and become a different filesystem selector when a later string replacement or internal redirect changes it.

## Signal and source confidence

[CVE-2026-160790 / GHSA-qq67-5hh9-95qr](https://github.com/advisories/GHSA-qq67-5hh9-95qr) describes unauthenticated file disclosure in MikoPBX through 2026.11.1. The affected CDR v2 playback handler validates `view`, then removes document-root text from the validated value. That transformation can recreate forbidden path components or file extensions. This is an incomplete-fix case, not evidence that every media-preview route is vulnerable.

[VulnCheck's December 28 advisory](https://www.vulncheck.com/advisories/mikopbx-2026.11.1-unauthenticated-path-traversal-via-cdr-v2-playback-endpoint) reports exploitation evidence first observed on December 19. This is the reporter's observation, not a wiki reproduction or a CISA KEV designation. GitHub ingested this entry on December 29 UTC, which was still December 28 in US Pacific time.

The [upstream December 23 change](https://github.com/mikopbx/Core/commit/8ff1d52a1d2933dcf8b398dde0bebe9899b910fe) and its parent configuration were reviewed directly. The reporter identifies a develop-branch fix; a numbered fixed release was not independently established here. Do not convert a commit date into an invented release boundary.

## Recon value: follow the value after the guard

**Inference for authorized reviews:** inventory preview, download and internal file-serving routes whose handlers transform a caller-selected path after an authorization or containment decision. Treat those later operations as fresh boundary crossings.

The source shows this sequence:

1. URI-decode the request's path selector.
2. Check path content, a permitted media prefix and forbidden extensions.
3. Remove document-root text globally, rather than remove only the verified leading prefix.
4. Use the result to select an internal file-serving route.

The fixed configuration takes a relative suffix from the approved prefix, constrains its structure and media extension, preserves literal percent characters across internal URI decoding, narrows the file-serving alias to the media directory, and enables symlink restrictions. These are source-level observations, not a claim that all neighboring routing or link cases have been exercised.

## Prerequisites and inputs

- An explicitly authorized disposable MikoPBX lab or a program-provided equivalent.
- Exact build and generated nginx configuration, including any local overrides.
- A harmless audio marker in the allowed media tree and a different synthetic marker in a disposable sibling directory. No configuration databases or real recordings.
- A denied file-open recorder, or an instrumented lab that logs selected paths without returning file contents.
- A fixed-commit negative control with equivalent fixtures.

Record the request selector, value at the guard, value after each transformation, internal URI and final filesystem target. Keep these distinct instead of logging a single ambiguous “path.”

## Proposed canary-only validation workflow

These steps are a proposed replay, not an executed appliance exploit.

| Control | Question | Evidence to retain |
| --- | --- | --- |
| Ordinary allowed media | Does the intended preview work? | Fixture identifier and expected marker |
| Synthetic disallowed suffix | Does validation reject the initial selector? | Guard decision only |
| Repeated removable text | Can deletion change a previously checked component or suffix? | Before/after strings from a denied sink |
| Literal percent in a fixture name | Does internal URI handling preserve the checked filename? | Decoded-selector versus final-target comparison |
| Direct internal-route request | Is the file-serving location externally inaccessible? | Status and route name, no file body |
| Disposable media symlink | Is the resolved target still confined? | Denied-open target within scratch fixtures only |
| Patched negative control | Does the same candidate stop before the sink? | Matching fixture and decision table |

Start offline with the exact deployed configuration. A harmless illustration of the deletion problem is a name ending in `.caREMOVEnary`: removing `REMOVE` creates `.canary` after an earlier suffix check. This illustrates transformation order only; it is not a MikoPBX request or exploit payload.

If network replay is authorized, use only the fixture selectors and owned lab endpoint. Keep response content disabled for denied cases. Stop once a synthetic outside-media target reaches the recorder. Do not substitute appliance databases, credentials, call recordings or operating-system files for canaries.

## Reporting heuristic

Describe the mismatch as **validated representation versus served representation**, with each intermediate value and the exact operation that invalidates the decision. Separately identify authentication state, route reachability, permitted media behavior, filesystem confinement and fixed-version behavior. An endpoint name containing `cdr` is not proof of access to recordings, and a string-level mismatch alone is not proof of a readable file.

Local verification for this entry checked the exact parent/fixed configuration and ran the neutral substring-deletion illustration. No nginx/Lua runtime, vulnerable appliance, arbitrary file read or exploit chain was executed.
