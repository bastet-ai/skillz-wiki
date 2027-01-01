# webbrowser wave (2 GHSAs): URL whitespace becomes browser options

A browser opener is a process-authority boundary even when it never invokes a shell. Audit whether caller-controlled URL text stays inside one argument after template expansion, not merely whether the executable is allowlisted.

## Confirmed scope and source dates

The upstream [GHSA-2ph8-5cr8-hr33](https://github.com/amodm/webbrowser-rs/security/advisories/GHSA-2ph8-5cr8-hr33) describes Unix `webbrowser` 1.2.1 substituting URL text into a `%s`-bearing `BROWSER` template before whitespace splitting. Non-HTTP(S) URLs retaining spaces can become extra browser arguments. The reporter observed Chromium debugging and proxy options taking effect; this page does not reproduce those browser impacts.

The [exact patch](https://github.com/amodm/webbrowser-rs/commit/31d1b924885551c0e553909d27c738ca6958a0f3) and [v1.2.2 release](https://github.com/amodm/webbrowser-rs/releases/tag/v1.2.2) are dated July 29, 2026. The upstream advisory was published that day. [GHSA-gwv2-c368-f5c3 / CVE-2026-163734](https://github.com/advisories/GHSA-gwv2-c368-f5c3) entered the global feed on January 1, 2027 UTC, December 31 PST. These are two advisory records describing the same boundary, not two demonstrated vulnerabilities. The global summary says `1.22`; use the upstream patched version **1.2.2**, not a silently normalized global value.

## Prerequisites and inputs

- Written authorization and a disposable checkout or build artifact.
- Unix implementation using `src/unix.rs`, not an assumed Windows or macOS equivalent.
- Caller-controlled input reaching the opener and the actual effective `BROWSER` template containing `%s`.
- Exact crate version, lockfile entry, source revision and selected launch branch.
- A denied process sink or an argv-only recorder. Do not launch the operator's real browser/profile.

Capture both the input string and the value after URL parsing. A space typed into a request is not proof that the parsed representation preserves it. Record this separately for each accepted scheme.

## Replay workflow

1. Trace the application entry point to `webbrowser::open` or its equivalent. Establish who controls the URL, who controls the environment, and whether an application-level scheme gate runs first.
2. Record which opener branch executes. Compare environment-template dispatch with the XDG path; do not generalize a result from one into all browser launches.
3. Replace the final launch sink with an argv recorder in a disposable harness. Preserve executable selection and argument construction, but deny actual execution.
4. Run the table below against the affected artifact and the fixed artifact. Keep one template and URL variable per case.
5. Compare the final argv vector, not a shell-formatted log line. A standalone marker option proves argument-boundary loss; a marker embedded in the same URL argument does not.
6. For an application finding, add evidence that the real URL parser and chosen branch reach that vector. Stop there unless downstream browser behavior is explicitly within the approved lab scope.

| Template | Input marker | Question |
| --- | --- | --- |
| `marker-browser %s` | `about:blank` | Does the plain baseline preserve the intended vector? |
| `marker-browser %s` | `about:blank --skillz-canary=ONE` | Does one URL become a separate marker option? |
| `marker-browser --app=%s` | Same space-bearing marker | Does embedding the placeholder inside an option preserve its boundary? |
| `marker-browser %s` | A tab-bearing marker at the construction layer | Does the splitter treat other ASCII whitespace as separators? |
| `marker-browser` | Same space-bearing marker | Does the no-placeholder append branch differ? |

The tab case is a construction-layer control. Do not claim end-to-end reachability if URL parsing removes or transforms the tab.

## Local evidence and its limits

This publication compiled an isolated Rust harness containing the old tagged construction expression and the exact fixed helper. Five cases passed ten boundary assertions. In the space-bearing `%s` case:

```text
before: ["marker-browser", "about:blank", "--skillz-canary=ONE"]
fixed helper: ["marker-browser", "about:blank --skillz-canary=ONE"]
```

Seven static source assertions also passed. The fixed tag's Unix source matches the reviewed patch snapshot. No vulnerable package, full opener, URL parser, browser, network listener, proxy or debugging endpoint was executed. These checks establish the string-to-argv transformation, not an application exploit.

**Keep caller and helper evidence separate:** in the reviewed fixed source, both the helper and caller append the URL when `%s` is absent. The isolated helper result does not certify full-call argument cardinality for that branch. Treat that as a separate compatibility observation, not a demonstrated security bypass.

## Reporting and output handling

Retain the source revision, parsed input, effective template, selected branch, JSON-escaped argv vectors and patched comparison. Use synthetic URLs and marker flags only. Do not include browser cookies, real browsing history, credentials, debugging sockets or proxy captures.

Report argument injection first. Browser-specific effects need independent evidence; neither extra argv entries nor the absence of a shell alone proves arbitrary command execution. The reusable review rule is to locate every split, quote, expansion and option parser between trusted executable selection and the final process call.

## Sources

- [Upstream advisory](https://github.com/amodm/webbrowser-rs/security/advisories/GHSA-2ph8-5cr8-hr33)
- [Global advisory and ingestion record](https://github.com/advisories/GHSA-gwv2-c368-f5c3)
- [Exact patch and added tests](https://github.com/amodm/webbrowser-rs/commit/31d1b924885551c0e553909d27c738ca6958a0f3)
- [Affected v1.2.1 Unix implementation](https://github.com/amodm/webbrowser-rs/blob/v1.2.1/src/unix.rs)
- [Fixed v1.2.2 Unix implementation](https://github.com/amodm/webbrowser-rs/blob/v1.2.2/src/unix.rs)
- [v1.2.2 release](https://github.com/amodm/webbrowser-rs/releases/tag/v1.2.2)
