# Pandora wave (2 GHSAs): preview inputs cross worker network and file boundaries

**Wave in one line:** Test the analysis worker, not just the upload endpoint: document conversion can invoke network-capable services, while archive extraction can carry links into filesystem writes and later processing.

## Scope and confirmed evidence

GitHub ingested these entries on December 26, 2026. The upstream changes are earlier: archive handling on December 24 and preview networking on December 25. No release-level affected range is established by the supplied entries; compare exact commits and deployed worker code rather than inventing a fixed version.

| Boundary | Advisory | What the upstream patch establishes |
| --- | --- | --- |
| Uploaded document to conversion-worker network | [GHSA-9mm4-7wrf-29mq / CVE-2026-160384](https://github.com/advisories/GHSA-9mm4-7wrf-29mq) | The launcher previously removed database drivers only. The change also removes WebDAV, CMIS and GIO content providers and enables `BlockUntrustedRefererLinks` before conversion. |
| Uploaded 7z to extraction and downstream file inventory | [GHSA-fv28-9m8m-53cf / CVE-2026-160385](https://github.com/advisories/GHSA-fv28-9m8m-53cf) | The extractor now rejects any archive with symlink or junction members before `extractall()` and excludes symlinks from the resulting file list. |

Primary sources: [preview launcher change](https://github.com/pandora-analysis/pandora/commit/3d1ca6e1c3d79d28c5e26c371d4e0459a139ea79), [7z extractor change](https://github.com/pandora-analysis/pandora/commit/f3099a0f0973b3967a19a83c002b9bfab92882e9).

These patches establish reachable functionality and changed validation points, not a reproduced exploit here. Authentication requirements, deployment exposure, successful sensitive reads, arbitrary code execution and exact release bands remain unproven. The following is a proposed authorized lab workflow.

## Prerequisites and inputs

- A disposable Pandora deployment with submission permission and access to worker logs.
- Exact application revision, extractor dependency versions, LibreOffice build, installed providers and launcher configuration.
- One owned HTTP callback service returning a fixed non-sensitive marker, with per-test paths and bounded request logging.
- Separate temporary extraction and sibling-canary directories, both owned by the tester, inside a throwaway worker/container.
- A clean document, a copy containing only an owned external-reference canary, a plain 7z control and an approved link-member fixture. Do not use malicious documents from public exploit collections.
- A patched comparison worker with the same dependencies and network policy.

Do not submit fixtures to shared public analysis services. Do not reference metadata endpoints, real internal services, credentials, home directories, executable paths or production files. Stop after a callback or synthetic filesystem marker proves the boundary.

## 1. Map the worker before exercising inputs

Inspect the checkout, not a production service:

```bash
git rev-parse HEAD
git log -1 --format='%H %cI' -- bin/unoserver_launcher.py pandora/workers/extractor.py
rg -n 'DISABLED_SERVICES|harden_libreoffice|disable_databases|BlockUntrustedRefererLinks' bin/unoserver_launcher.py
rg -n 'def _extract_7z|is_symlink|is_junction|extractall' pandora/workers/extractor.py
```

Record which worker consumes each upload and whether previewing happens immediately, on queue execution or only after a UI request. Separate application admission, job scheduling, converter startup and final artifact generation in the evidence timeline.

**Operator heuristic:** A headless converter still has a service registry. Inventory installed functionality and the actual startup wrapper independently; a minimal-looking UI is not proof of a minimal worker.

## 2. Validate document-originated network access

1. Submit the clean document and wait for conversion to finish. Confirm that normal previews work and the callback listener sees no test marker.
2. Give the external-reference fixture a fresh callback path. Its only external target must be the owned listener; omit macros, embedded programs, credentials and sensitive local references.
3. Submit it through the same path. Correlate the submission/job identifier, converter start time and listener request. Record only method, test path, timing and lab worker identity, not response contents or session headers.
4. Repeat on the patched worker with an otherwise identical environment. A useful negative control has successful ordinary conversion but no callback, plus startup evidence that the intended provider/link restrictions were applied.
5. If no callback occurs, distinguish unsupported document/reference type, unopened preview, blocked egress and application rejection. Silence alone does not establish that the parser enforces a boundary.

A callback demonstrates worker-origin network reachability for that fixture. It does not establish private-network access, credential forwarding, data disclosure or every provider's behavior. Compare provider families only when corresponding inert fixtures are available and explicitly authorized.

## 3. Validate archive admission and downstream inventory separately

1. Submit the plain archive containing one marker file. Record the member list, extraction root and downstream task inventory.
2. Inspect the link fixture without extracting it. Limit every link destination and ordinary member to the disposable extraction/sibling-canary directories. Reject any fixture with unrelated paths, special devices, executable content or unbounded expansion.
3. First test the patched extractor using a denied/recording extraction sink in an isolated harness. Expected evidence: link-member classification causes rejection before the extraction function is called.
4. If approved to compare a pre-change worker, run only in the throwaway filesystem. Observe whether a link member is admitted and whether the resolved target or returned file inventory crosses the assigned root. Any outside-root target must be a tester-created marker in the sibling-canary directory.
5. Capture both extraction-time decisions and post-extraction inventory. A safe write decision does not imply that later file enumeration avoids following an existing link.
6. Repeat ordinary-file controls on both revisions. Record the OS and archive-library version; do not assume Windows junction and Unix symlink behavior are interchangeable.

The patch's refusal of link-bearing archives is a source-confirmed expectation. A successful outside-root effect requires separate lab observation; do not report it from archive acceptance alone.

## Evidence and reporting

Use one row per stage and fixture:

| Fixture | Worker revision | Admission | Sink decision | Observed callback/file effect | Downstream inventory |
| --- | --- | --- | --- | --- | --- |
| Clean control | Exact SHA | Record | Record | Record | Record |
| Owned-reference document | Exact SHA | Record | Record | Record or not observed | Record |
| Link-member archive | Exact SHA | Record | Record | Synthetic marker only | Record |
| Patched negative control | Exact SHA | Record | Record | Record or not observed | Record |

Attach redacted logs, marker-only fixtures, dependency versions and fixed-version comparisons. Keep three claims distinct: source review predicts a reachable capability; a lab canary demonstrates a boundary crossing; application impact requires the next authorized sink. Neither preview generation nor malware-analysis branding is an isolation guarantee.

## Adjacent entries, not additional impact claims

The [database-driver removal](https://github.com/pandora-analysis/pandora/commit/69b3c3d6341195995df321d0ecde97a87410b1df) supports checking converter component inventory, not claiming database access. The [seed URL change](https://github.com/pandora-analysis/pandora/commit/07b8b5f95239bbaaa35dad2b9e115e6ff0bed27f) adds server-side character validation and client-side encoding; no authorization bypass is established by that change alone. Keep these as source-review leads rather than inflating the two demonstrated validation boundaries.
