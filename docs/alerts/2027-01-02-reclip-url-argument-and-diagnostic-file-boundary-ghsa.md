# ReClip wave (1 GHSA): URL arguments become downloader file-read options

**Wave in one line:** An input passed as one subprocess argument can still select a downloader option, and a returned diagnostic can turn that option into a file-content disclosure channel.

## Signal and source boundary

[GHSA-977x-77vp-3pcr / CVE-2026-163803](https://github.com/advisories/GHSA-977x-77vp-3pcr) identifies ReClip through commit `1d161d15a4fe93d9b3371377f0a421dc3e965b10`. The [upstream report](https://github.com/averygan/reclip/issues/78) describes unauthenticated file-content disclosure through three downloader call sites. It was filed September 16, 2026; January 2, 2027 is the global advisory ingestion date, not the discovery or fix date.

The [proposed repair](https://github.com/averygan/reclip/pull/79) remains open and unmerged at this review. Its branch is an experimental negative control, not evidence of an available fixed release.

Review of the [affected source](https://github.com/averygan/reclip/blob/1d161d15a4fe93d9b3371377f0a421dc3e965b10/app.py) and [proposal snapshot](https://github.com/carfeii/reclip/blob/85d687ed9a4767d7659998ff5272c11bf4f24884/app.py) establishes:

- `/api/info`, `/api/playlist`, and the download worker append the supplied `url` without an option terminator. The source checks non-emptiness, not URL semantics.
- Both metadata handlers return the last stderr line on failure. The worker stores that line for `/api/status/<job_id>`.
- The proposal inserts `--` before the input at all three call sites.
- The inspected application defaults to loopback binding. Remote reachability depends on deployment exposure or a forwarding layer; it is not implied by installing ReClip.

Twelve isolated cases exercised these exact extracted functions with ordinary URL and harmless option-shaped inputs across both snapshots. A recorder replaced subprocess execution and supplied a synthetic error. Argument construction and error propagation passed; no downloader, Flask server, local-file disclosure, or exploit was executed. The report's real file-read behavior remains attributed to the reporter, not reproduced here.

## Inputs and prerequisites

Use an expressly authorized disposable deployment or an isolated source harness. Prepare:

- Immutable application and downloader revisions, listener/proxy configuration, and caller authentication evidence.
- A denied process-launch recorder plus synthetic stderr lines.
- For a separately authorized end-to-end replay, a dedicated synthetic text file containing only unique markers, including a distinct final line.
- A proposal-patched comparison with the same downloader and deployment settings. Label it unmerged.

Never select environment files, credentials, keys, customer downloads, application configuration, or another user's files. Do not test executable downloader options, command hooks, output overwrites, or post-processing execution.

## Bounded validation workflow

### 1. Establish the complete input-to-process path

Inspect each route and the worker separately. Record the request field, whitespace handling, validation decision, final argument array, subprocess shell setting, and response or job-status sink. A shell-free launch is a control against shell interpretation, not against the child program's option grammar.

With real process execution denied, compare an ordinary owned URL and a harmless option-shaped marker such as `--help`. Confirm whether the marker reaches option position or follows a literal `--`. Do not equate capturing an argument with demonstrating downloader behavior.

### 2. Separate immediate and asynchronous disclosure channels

Have the recorder return a fixed two-line diagnostic. Check which line reaches each metadata response and which reaches the stored job status. Use only the job created by the test. Record initial job acceptance separately from terminal worker state and status retrieval.

A generic HTTP error is not a negative control if its body contains the marker. Conversely, a submitted job identifier alone does not prove a file read.

### 3. If needed, prove only the synthetic file boundary

In an approved offline lab, constrain all filesystem access to the disposable fixture root and deny outbound network access. Use the downloader's local input-list feature solely against the prepared marker file, stopping when a marker appears in the expected error/status channel. Capture only marker bytes and the selected synthetic path.

Repeat with the proposal-patched build. Establish that the same input is treated as a positional value rather than a file-reading option. Distinguish URL rejection, option termination, network denial, and missing fixture errors. Do not claim a released fix from this comparison.

## Reporting and reusable hunting heuristic

Report **request-controlled URL field -> child option parser -> synthetic local input -> diagnostic -> caller response/status**. State actual reachability, application identity, route coverage, returned marker extent, and proposal status. Do not inflate a last-line diagnostic into full binary-file retrieval or shell execution.

For other CLI-backed web tools, inspect semantic argument boundaries even when every input occupies one array element. Review synchronous errors and asynchronous job histories as independent output channels. Sweep sibling metadata, playlist, preview, download, and conversion paths rather than assuming one repaired wrapper covers them all.

Related: [downloader artifact and integration boundaries](2026-07-24-downloader-artifact-integration-boundaries-ghsa.md).
