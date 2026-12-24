---
title: "Lookyloo capture pipeline wave (2 GHSAs): window.open skips route interception to read local files"
---

# Lookyloo capture pipeline wave (2 GHSAs): window.open skips route interception to read local files

**Wave in one line:** Lookyloo/PlaywrightCapture registered Playwright route handlers on the page instead of the browser context, so any `window.open()` created an unintercepted page that could read `file://` paths and internal services; and the cross-instance pull allow-list compared `urlsplit().hostname` while the HTTP client split authority at a backslash, plus `urljoin` preserved network-path references in the capture UUID.

**Sources:** [GHSA-jv89-8x9r-hh7g](https://github.com/advisories/GHSA-jv89-8x9r-hh7g) (critical), [GHSA-wj38-x86r-m78h](https://github.com/advisories/GHSA-wj38-x86r-m78h) (medium), [GHSA-m887-w6r8-487g](https://github.com/advisories/GHSA-m887-w6r8-487g) (medium, availability note).

## What this gives the operator

Two independent bypasses of the same class of control: an outbound-access allow-list applied at a different layer than the mechanism that actually opens the connection. Both are unauthenticated against deployments that accept anonymous submissions, and both read back through the capture/HAR export, so proof is a canary file or internal response inside the exported archive.

## Leg 1: page-level route interception does not cover new windows

PlaywrightCapture blocked `file://` URLs and local-network resources during page capture, but registered handlers with `page.route()` instead of `page.context.route()`. A submitted document that calls `window.open()` gets a separate page that never inherits the interception. Consequences in the published advisory:

- New windows read local files such as `/etc/passwd` or config files containing credentials in plain text.
- New windows reach web services on the internal network.
- Captured content lands in the HAR archive, downloadable by the submitting user via the export endpoint.

### Validation

1. Confirm the deployment accepts anonymous document submissions and exports HAR archives.
2. Submit a harmless canary document that opens a new window targeting a `file://` path you control (a synthetic marker file on the capture host) or an owned internal canary service.
3. Diff the exported HAR: the marker file contents or the canary response should appear in the new-window entry.
4. Negative control: the same request in the original page must be intercepted/blocked.

## Leg 2: pull allow-list compares one authority parse and fetches another

The anonymous "pull from another instance" feature (`__get_remote_capture`) restricted outbound requests to a configured `pull_allow_list` of hostnames. The check used `urlsplit(root_url).hostname`, but the underlying client (`requests`/`urllib3`) terminates the authority component at a backslash:

- `http://INTERNAL:***@ALLOWED/` passes the hostname comparison yet sends HEAD/GET to `INTERNAL:PORT`.
- The `pull_capture_uuid` parameter was used unsanitised in `urljoin`; a value such as `//INTERNAL:PORT/x` is preserved as a network-path reference, steering status and export GETs to an attacker-chosen host and path regardless of the allow-listed domain.

Preconditions: `pull_allow_list` non-empty; the attacker knows at least one allowed hostname; for the second variant the allowed host must answer `HEAD /` with success. Redirects on GET are followed.

### Validation

1. Enumerate the allow-list behaviour with an allowed-hostname baseline request and record which host receives the status/export GETs.
2. Replay with the backslash-`@` form and with a `//host/path` UUID, and confirm the sink (canary listener) receives the request.
3. Read-back test: point the internal target at a canary that returns a Lookyloo-format export and confirm it is imported as a new capture.
4. Timing/error oracle: distinguish open, closed, and unresolvable internal ports from response timing and error text.

## Secondary note (availability only)

GHSA-m887-w6r8-487g: unauthenticated investigator endpoints (`POST /tables/<table_name>/<value>`) run unbounded Redis `zscan_iter` scans and synchronously rebuild HAR trees, saturating gunicorn workers. No confidentiality or integrity impact; treat as a limit-check note, not a primary finding.

## Scope and safety

- Only test on Lookyloo deployments you own or are authorised to assess.
- Use synthetic canary files and canary internal services; never enumerate real credential files or production internal ports beyond what the engagement authorises.
- Record the exact Playwright registration call (`page.route` vs `context.route`) and the URL-parsing library pair in the report, since both bypasses are code-level, not configuration.
