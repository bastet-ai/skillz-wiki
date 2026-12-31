# Froala wave (1 GHSA): URL decoding after sanitization restores executable schemes

Froala Editor 5.6.1's attempted iframe URL fix can be bypassed because `html.set()` changes the URL after the sanitizer has approved it. The useful operator lesson is to compare the input, sanitizer output, final assigned string, and browser DOM, rather than treating an installed sanitizer or disabled script option as proof of containment.

## Source and confidence

- [GHSA-q9fh-q6px-qjmq / CVE-2026-162746](https://github.com/advisories/GHSA-q9fh-q6px-qjmq), globally published December 31, 2026.
- [Researcher's side-by-side report](https://serial.experiments.network/security/froala-5.6.1-encoded-colon-bypass/), credited to Lucas Andreatta.
- [Research repository and per-entry matrix](https://github.com/Andoreatta/CVE-2026-162746-froala-5.6.1-encoded-colon-bypass), including negative controls and offline evidence.

The researcher specifically demonstrates 5.6.1. The GitHub summary says through 5.6.1, but this follow-up must not be conflated with the original literal-colon issue, CVE-2026-162745. No fixed successor version was established in this review. The behavior below is researcher-reported and source-reviewed, not a locally executed exploit claim.

## Boundary and prerequisites

Use a disposable, authorized application that passes user-influenced HTML to Froala. Required inputs are the exact editor version/build, ingestion method, sanitizer configuration, browser version, and a fresh page with no real accounts or data.

The reported sequence is:

1. `hasScriptScheme()` and the iframe/embed post-filter inspect a literal scheme delimiter. A percent-encoded uppercase colon is not recognized as that delimiter.
2. `sanitizeURL()` preserves the existing escape. In the reported integration, DOMPurify receives `ALLOW_UNKNOWN_PROTOCOLS: true` and leaves the encoded value intact.
3. After sanitization, `html.set()` restores `%3A//` to `://` and assigns the result through `innerHTML`.
4. The final browser-facing value is therefore not the value the earlier guards approved.

This is an application integration and mutation-order finding, not evidence that DOMPurify's default standalone behavior is vulnerable. Likewise, `htmlExecuteScripts: false` does not establish that URL-driven execution is blocked.

## Canary-only validation workflow

1. **Inventory call sites.** Locate `html.set()`, `html.insert()`, textarea initialization, and Code View handoff. Record the actual bundled editor version, not only the package manifest.
2. **Create an isolated fixture.** Use a fresh browser context, synthetic HTML and a unique local marker such as `window.__skillzFroalaCanary`. Block non-local requests after dependency setup. Do not load the public demonstration in a privileged application session.
3. **Compare equivalent URL representations.** In the researcher's marker-only fixture, compare literal colon, uppercase `%3A`, lowercase `%3a`, and double-encoded `%253A`. Use only local marker assignments, with no cookie, storage, file or network access.
4. **Capture every stage.** Retain submitted text, the value leaving the sanitizer, the string immediately before DOM assignment, resulting iframe `src`, and marker state. Missing attributes and removed nodes are distinct outcomes.
5. **Repeat by ingestion path.** Run the same cases through set, insert, textarea initialization, and Code View. Keep DOMPurify absent, global, and explicitly supplied configurations separate.
6. **Add controls.** Include harmless HTTPS content and the original literal-colon case. Test the exact deployed successor build when one is available; do not label 5.6.1 a fixed negative control.
7. **Stop at the marker.** Clear the editor and discard the profile. Do not persist content for other users or test real message, CRM, admin, or customer records.

### Researcher-reported controls, not local results

| Comparison | Reported 5.6.1 outcome | What it distinguishes |
|---|---|---|
| Original literal-colon iframe case | `src` removed | Attempted fix is present |
| Uppercase encoded-colon case via `html.set()` | Local marker executes | Post-filter mutation reaches a browser sink |
| Lowercase `%3a` or double encoding | No execution | Restoration is representation-specific |
| Same case via `html.insert()` | No execution | API-path coverage is not uniform |
| Packaged versus core build | Both affected | Not confined to one bundle |
| DOMPurify off, global, or explicit | Bypass reported | Integration order matters |
| `htmlExecuteScripts: false` | Bypass reported | Script-tag option is not a URL policy |

A non-executing case is not automatically sanitized: inspect retained attributes and the final DOM. Browser policy, iframe sandboxing, or CSP may prevent execution independently of the editor's guard.

## Evidence and reporting

Record build identity, browser, configuration, input path, before/after strings, final DOM and a local-marker result. Explain whether the application merely permits an editor self-test or actually accepts attacker-influenced content into another user's render path. Report stored cross-user XSS only after demonstrating that additional lifecycle in an owned two-user lab.

**Reusable hunt rule:** once sanitization has run, search every later replacement, decoding step, serializer and template wrapper that can change syntax. Compare sibling APIs independently; a safe insert path does not prove a safe set or initialization path.

Related: [SVG sanitizer and reserialization testing](../methodology/svg-sanitizer-bypass-testing.md) and [DOMPurify parse-context testing](2026-05-07-dompurify-mxss-and-ivanti-epmm-kev-boundary-guidance.md).
