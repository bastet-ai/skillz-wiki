# OpenStack Glance wave (2 GHSAs): async imports separate URL checks from fetches

**Wave in one line:** an accepted import URL is not evidence that the eventual worker connection reaches an approved destination, and image download can expose the fetched response.

## Source-confirmed scope

[OpenStack OSSA-2026-038](https://security.openstack.org/ossa/OSSA-2026-038.html), dated September 3, 2026, covers Glance `>=16.0.0 <30.2.1`, `>=31.0.0 <31.1.1`, and `>=32.0.0 <32.0.1`. December 26 GitHub ingestion is not a new vendor disclosure. The advisory also covers HTTP image locations, so do not assume an import-only test covers every fetch route.

- [CVE-2026-71196 / GHSA-cx8w-9cr3-5m9h](https://github.com/advisories/GHSA-cx8w-9cr3-5m9h): default web-download host filtering permits authenticated users to select internal destinations. Returned content can be retained as downloadable image data.
- [CVE-2026-71197 / GHSA-jw9h-whv9-65jj](https://github.com/advisories/GHSA-jw9h-whv9-65jj): hostname filters omit DNS resolution, and request validation precedes the asynchronous worker fetch, creating a second destination-selection boundary.

The vendor lists interdependent branch-specific fixes. Use a fully patched branch as the negative control, not a single cherry-picked commit. No vulnerable Glance deployment or exploit was executed for this page.

## Prerequisites and inputs

Use only an owned OpenStack lab or an explicitly approved test tenant:

- A disposable user, project, image, and quota sufficient for one tiny marker object.
- Confirmed enabled import methods and effective host-filter configuration from the operator. A version string alone is insufficient.
- Two owned HTTP responders returning distinct, non-sensitive marker bodies. For a private-destination comparison, use an isolated lab canary service explicitly provided for this test, never a real internal application.
- An owned DNS zone or deterministic resolver stub with recorded answers, plus API and worker timestamps.
- A matching patched environment, the same role and feature configuration, and a cleanup plan for test images.

Do not query cloud metadata, retrieve credentials, enumerate internal services, or import production URLs.

## Proposed canary workflow

### 1. Establish the allowed fetch and read-back controls

Using the deployment's documented image-import client, create a disposable image and submit an owned public marker URL through `web-download`. Record the image ID, job state transitions, callback timestamp, and worker identity if available. Download only that synthetic image and compare its body with the responder's marker.

Keep three observations distinct: API acceptance, worker connection, and marker read-back. An accepted job that later fails does not establish response disclosure. A callback without downloadable marker data establishes an outbound request, not full-read impact.

### 2. Compare a literal destination with an equivalent hostname

In the lab configuration, place the isolated canary destination in the deny list. Compare the literal canary address with an owned hostname resolving to the same address. Keep scheme, port, response, identity, and import method constant.

Record the address the worker actually connected to. If the literal is rejected but the equivalent hostname reaches the canary, report a hostname-to-address policy mismatch. Do not infer a rebinding result from this static comparison.

### 3. Separate validation time from connection time

Prefer a deterministic resolver/worker harness before changing DNS. Supply a permitted owned answer during validation and the isolated canary answer during the queued worker step. Capture each resolver call and the final socket destination through a denied network sink or isolated responder.

Compare stable permitted DNS, stable denied DNS, and changed-between-phases DNS. Keep retries and DNS caching visible. A changed authoritative record alone is not proof that a worker consumed the changed answer.

Repeat the same decision table on the patched control. Stop if a request could leave the isolated fixture network or reach non-canary content.

### 4. Check alternate image-fetch routes independently

If the operator confirms HTTP image locations are enabled and in scope, inventory that route separately. Reuse only the same owned marker URLs and read-back controls. Do not transfer a web-download result to another API by assumption, and do not change production store configuration merely to expose the route.

## Output and reporting heuristic

Preserve a compact table:

| Case | API decision | Validation answer | Worker destination | Marker downloadable | Patched control |
| --- | --- | --- | --- | --- | --- |
| Owned permitted URL | Record | Record | Record | Yes/no | Record |
| Denied literal lab canary | Record | Not applicable | Record or no connection | Yes/no | Record |
| Hostname for same lab canary | Record | Record | Record or no connection | Yes/no | Record |
| Answer changes between phases | Record | First answer | Actual final peer | Yes/no | Record |

The reusable review question is whether a destination decision survives every later resolver, queue, retry, redirect, and storage stage. Treat those additional stages as hypotheses to test, not as independently confirmed Glance defects. Report the lowest privilege required, exact feature/configuration preconditions, and whether proof stops at callback, retained bytes, or synthetic download. Remove disposable images afterward.
