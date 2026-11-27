# JupyterLab Git, NLP model, container runtime, backend API, and archive boundary checks

Source: hourly offensive-security scan, 2026-06-19. Primary entries: GitHub advisories [GHSA-f962-v9hr-pfg5](https://github.com/advisories/GHSA-f962-v9hr-pfg5), [GHSA-436q-jwfr-rm2h](https://github.com/advisories/GHSA-436q-jwfr-rm2h), [GHSA-v5jw-96jm-7h2c](https://github.com/advisories/GHSA-v5jw-96jm-7h2c), [GHSA-xhf5-7wjv-pqxp](https://github.com/advisories/GHSA-xhf5-7wjv-pqxp), [GHSA-33vj-92qq-66hc](https://github.com/advisories/GHSA-33vj-92qq-66hc), [GHSA-rgh6-rfwx-v388](https://github.com/advisories/GHSA-rgh6-rfwx-v388), [GHSA-cvxm-645q-p574](https://github.com/advisories/GHSA-cvxm-645q-p574), [GHSA-p84r-h6rx-f2xr](https://github.com/advisories/GHSA-p84r-h6rx-f2xr), [GHSA-wmwx-jr2p-4j4r](https://github.com/advisories/GHSA-wmwx-jr2p-4j4r), [GHSA-75v4-m273-5j49](https://github.com/advisories/GHSA-75v4-m273-5j49), [GHSA-v8x7-r927-cc93](https://github.com/advisories/GHSA-v8x7-r927-cc93), [GHSA-7wqv-xjf3-x35v](https://github.com/advisories/GHSA-7wqv-xjf3-x35v), [GHSA-4m4j-hmqq-3gxm](https://github.com/advisories/GHSA-4m4j-hmqq-3gxm), [GHSA-34w5-c283-j9fg](https://github.com/advisories/GHSA-34w5-c283-j9fg), [GHSA-38x5-rcv4-xf7x](https://github.com/advisories/GHSA-38x5-rcv4-xf7x), [GHSA-946h-jp5c-8fvh](https://github.com/advisories/GHSA-946h-jp5c-8fvh), and [GHSA-q6rc-2cgv-63h7](https://github.com/advisories/GHSA-q6rc-2cgv-63h7).

This batch is durable because each item exposes a repeatable trust-boundary test rather than a one-off product alert: shared Git repository metadata crossing into a privileged notebook UI, case-insensitive filesystem aliases bypassing Jupyter path exclusions, NLP model checkpoints falling back from safe deserialization to unsafe pickle, Kubernetes node restore paths trusting checkpoint or image metadata, Parse Server API route and relation controls diverging from operator assumptions, Symfony UX browser-state signatures and AJAX gates missing context, autocomplete endpoints becoming SQL `LIKE` oracles, and 7z symlink chains writing outside an extraction root.

## What changed

| Advisory | Component | Boundary | Operator value |
| --- | --- | --- | --- |
| GHSA-f962-v9hr-pfg5 | `jupyterlab-git` diff history | repository-controlled renamed filenames were inserted into Git diff UI HTML and could drive browser-session actions in JupyterLab | Treat shared repositories as active UI input for notebook environments; validate filename rendering with harmless DOM markers and never run untrusted repos with real notebook tokens or terminals. |
| GHSA-436q-jwfr-rm2h | `jupyterlab-git` `excluded_paths` | admin path exclusions used case-sensitive matching while macOS/Windows filesystems resolve case variants to the same directory | On case-insensitive hosts, test path security controls with canonical and case-varied forms; prove only with synthetic excluded directories. |
| GHSA-v5jw-96jm-7h2c | Stanza model loaders | a safe `torch.load(..., weights_only=True)` failure caused the same model file to be reloaded through unsafe pickle deserialization | Review AI/NLP model-loading code for safe-load fallbacks; keep proof to inert checkpoint canaries in disposable model caches. |
| GHSA-xhf5-7wjv-pqxp | containerd CRI labels and restart monitor | image `LABEL` metadata reached host-side plugin consumers such as restart-monitor `binary://` loggers | In Kubernetes/runtime reviews, trace image metadata from pull time into node-local executors; use local lab clusters and inert host markers only. |
| GHSA-33vj-92qq-66hc | containerd checkpoint restore CDI annotations | checkpoint image metadata preserved CDI annotations and could request host CDI device edits during restore | Validate checkpoint restore as a node privilege boundary, especially where CDI is enabled; do not request real GPUs, devices, or host mounts outside a lab. |
| GHSA-rgh6-rfwx-v388 | containerd checkpoint restore logs | checkpoint `container.log` restoration followed symlinks, making `kubectl logs` a host-file read sink | Use disposable host canaries to test checkpoint-to-log boundaries; never read kubelet credentials, pod logs, or production node files. |
| GHSA-cvxm-645q-p574 | containerd checkpoint import image refs | checkpoint import could poison local image tags, influencing later pods using cached tags and weak pull policies | Check whether restore/import paths can mutate node-local image identity; prove with throwaway tags and lab namespaces only. |
| GHSA-p84r-h6rx-f2xr | Parse Server `/batch` | outer-route `routeAllowList` checks were not re-applied to batch sub-requests | Treat batch/multiplex endpoints as alternate routers; compare direct route denial with equivalent batch sub-request handling. |
| GHSA-wmwx-jr2p-4j4r | Parse Server `$relatedTo` | relation queries exposed membership even when the relation field or owning object was hidden by ACL/`protectedFields` | Add relation-membership oracles to Parse/API tests where private groups, block lists, or account-resource links are modeled as relations. |
| GHSA-75v4-m273-5j49 | Parse Server `/login` and `/verifyPassword` | denied controlled re-fetches fell back to raw user rows and could disclose MFA or protected fields | Test authentication endpoints as data-return surfaces, not only login gates; evidence should be redacted field presence with disposable users. |
| GHSA-v8x7-r927-cc93 and GHSA-7wqv-xjf3-x35v | Parse Server file uploads | blocklist extension parsing missed dangerous content types for non-standard, compound, or trailing-dot filenames on content-type-preserving storage adapters | Pair filename extension checks with served `Content-Type` evidence on owned storage; use harmless SVG/HTML markers and an isolated upload origin. |
| GHSA-4m4j-hmqq-3gxm | Symfony UX LiveComponent | `Accept` was treated as CSRF protection even though browsers can set it as a CORS-safelisted header | Test AJAX-only gates with browser-fetch constraints, SameSite cookie settings, and cross-origin preflight behavior rather than header presence alone. |
| GHSA-34w5-c283-j9fg | Symfony UX LiveComponent hydrator | HMACs covered prop values but not component name or slot context, allowing signed state replay across compatible components | For signed browser state, verify that signatures bind identity, slot, route, and intent, not just sorted values. |
| GHSA-38x5-rcv4-xf7x | Symfony UX child components | client-controlled child component tags reached HTML output during LiveComponent re-rendering | Treat re-render JSON as template input; prove with non-executing tag/attribute markers unless a separate same-origin path is in scope. |
| GHSA-946h-jp5c-8fvh | Symfony UX Autocomplete | unescaped SQL `LIKE` wildcards let public autocomplete endpoints become broad matchers or blind entity-column oracles | Add `%`, `_`, and escape-character probes to autocomplete/entity search testing; capture row-count or boolean differences with seeded canaries. |
| GHSA-q6rc-2cgv-63h7 | `py7zr` extraction | symlink chains inside 7z archives could cause later extracted files to write outside the destination directory | Include archive symlink-resolution tests in upload/import pipelines; extract only into disposable roots with outside canary directories. |

## Operator triage

1. **Find the alternate input path.** The vulnerable surface is often not the primary route: Git history diff rendering, batch sub-requests, relation operators, checkpoint restore/import, LiveComponent re-render JSON, autocomplete search, or archive extraction.
2. **Record the privilege boundary.** State exactly what crosses the boundary: repo filename to notebook browser, checkpoint metadata to node restore, image label to host plugin, signed prop blob to another component, relation query to hidden membership, or symlink entry to outside destination.
3. **Use synthetic canaries.** Seed disposable files, users, relations, repos, model files, images, archives, and Kubernetes namespaces. Do not collect notebook tokens, model secrets, kubelet credentials, production logs, MFA secrets, customer records, or real host files.
4. **Separate browser, direct-client, and same-origin pivots.** Symfony and Parse findings depend on specific CORS, cookie, storage, and API-client assumptions. Capture those preconditions before claiming broad impact.
5. **Do not generalize memory-safety-only items.** Several adjacent Oj advisories in the same wave are parser memory-safety bugs; skip them unless a target-specific exploit chain or fuzzing workflow is authorized.

## Replayable validation boundaries

### Shared Git repository to JupyterLab UI

- Build a lab JupyterLab instance with `jupyterlab-git`, a disposable token, and a repository that contains only marker files.
- For UI rendering, create commits with renamed files whose names include harmless text markers that would visibly break escaping if rendered as HTML. Use screenshot/DOM evidence only; do not open terminals or execute commands as proof.
- For path exclusions, configure `excluded_paths` for a synthetic directory and compare exact-case and case-varied Git API/UI requests on a case-insensitive host.
- Negative controls: patched `jupyterlab-git`, a case-sensitive filesystem, escaped filename rendering, and canonical path matching that rejects every case variant.

### Model-loader safe-fallback checks

- Inventory model-loading calls that claim to use safe deserialization, especially wrappers around PyTorch `weights_only=True`, safetensors, model hub downloads, and shared cache paths.
- Create a disposable model/cache directory with an inert checkpoint canary that triggers the safe-loader rejection path without executing real payloads.
- Positive evidence is code-path proof or a marker-only harness showing that the loader catches a safe-load exception and retries with unsafe pickle against the same untrusted file.
- Never place malicious model files in shared production caches, notebook homes, CI artifacts, or inference workers with credentials.

### Kubernetes checkpoint and image metadata boundaries

- Use a local lab cluster or single-node sandbox with no production credentials, no sensitive CDI specs, and no real workload namespaces.
- For checkpoint restore, inspect whether checkpoint metadata can influence CDI annotations, restored log paths, or imported image references. Use synthetic CDI names, fake image tags, and outside canary files.
- For image-label flows, trace labels from image config into container annotations, runtime plugin inputs, log-driver/restart-monitor settings, or node-local command wrappers. Proof should be an inert marker, not a real host command.
- Negative controls: patched containerd, CDI disabled or no matching host CDI spec, checkpoint restore unavailable to the tested role, and pull policies/tags that cannot be poisoned by local cache state.

### Parse Server API control drift

- Map every route firewall or allowlist decision twice: the direct REST path and any batch/multiplex wrapper that can dispatch to the same internal route.
- Seed a lab Parse app with disposable users, private relation objects, protected fields, and MFA-like canary fields. Test anonymous, authenticated, and expected privileged clients.
- For upload checks, test filename extension, trailing dot, compound extension, supplied `Content-Type`, storage adapter behavior, and final response headers from the served file URL.
- Keep evidence to route status deltas, relation membership canaries, redacted field names, and harmless rendered upload markers.

### Symfony UX browser-state and query oracles

- For LiveComponent, capture the exact browser headers, SameSite/cookie settings, CORS policy, signed prop blobs, component names, child slots, and re-render JSON accepted by the endpoint.
- Attempt cross-component or cross-slot replay only with lab values that change visible marker text or a harmless boolean flag.
- For autocomplete, seed entities with known marker fields and test literal search terms against `%`, `_`, and escape-character variants. Record row-count or match/no-match deltas.
- Do not treat wildcard broad matching as SQL injection; report it as an autocomplete/query-oracle boundary unless arbitrary SQL construction is independently proven.

### Archive symlink extraction

- Extract only in a disposable directory with one outside canary directory specifically created for the test.
- Include archive entries that create symlinks and then later regular files below those symlinks; inspect resolved paths before and after extraction.
- Positive evidence is a marker file written outside the extraction root. Do not target shell startup files, SSH keys, application config, package caches, or service directories.
- Negative controls: patched `py7zr`, extraction code that rejects symlinks, extraction code that resolves every path after symlink creation, and callers that unpack in an isolated container or mount namespace.

## Reporting notes

- Name the crossed boundary precisely: **repository filename to notebook UI execution**, **case-insensitive path alias to excluded Git directory read**, **safe model load fallback to unsafe pickle**, **checkpoint metadata to node device/log/image state**, **image label to host-side runtime plugin**, **batch sub-request to route firewall bypass**, **relation operator to hidden membership oracle**, **authentication endpoint to raw protected fields**, **upload filename/content-type mismatch to active stored content**, **CORS-safelisted header to CSRF gate**, **unbound HMAC to cross-component state replay**, **client child tag to trusted HTML**, **SQL wildcard to autocomplete oracle**, or **archive symlink chain to outside write**.
- Include version, filesystem, storage adapter, browser cookie/CORS state, Kubernetes/containerd configuration, and patch-level evidence because these findings are precondition-heavy.
- Keep exploit validation scoped to authorized lab targets and synthetic data; the useful operator artifact is the decision table and trust-boundary proof, not live secret access.

## July 22 JupyterLab image and extension-policy follow-up

Four JupyterLab advisories add browser-render and package/plugin policy checks. The fixes are `jupyterlab` 4.5.10 and 4.6.2. Do not infer reachability from the package version alone: identify the image viewer, PyPI Extension Manager, plugin locks, or a downstream direct caller first.

| Advisory | Boundary to validate |
| --- | --- |
| [GHSA-gx64-gj6p-pc4c](https://github.com/advisories/GHSA-gx64-gj6p-pc4c) | A crafted image opened in the image viewer and then in a new browser tab could become active content in the JupyterLab origin. The advisory describes server-side code execution as a possible post-XSS impact, but the safe proof stops at an inert DOM marker. |
| [GHSA-89vp-jrxv-24w8](https://github.com/advisories/GHSA-89vp-jrxv-24w8) | Extension blocklist comparison used weaker normalization than PyPI, so equivalent names using dots, hyphens, underscores, or case changes could resolve to a blocked package. |
| [GHSA-h5v5-8746-g7mm](https://github.com/advisories/GHSA-h5v5-8746-g7mm) | Direct `/lab/api/plugins` requests could bypass administrator locks for child plugins or an extension-wide “lock all” rule. |
| [GHSA-whvh-wf3x-g77j](https://github.com/advisories/GHSA-whvh-wf3x-g77j) | A missing `await` skipped allowlist/blocklist enforcement for custom integrations calling `PyPIExtensionManager.install()` directly; stock HTTP handling performs a separate awaited check. |

For the image path, use a disposable JupyterLab profile with no real notebooks, tokens, terminals, or cloud credentials. Upload only a synthetic image fixture, open it through the normal viewer, then use the exact “open in new tab” action. Capture response headers, resulting origin, parsed DOM, and a harmless marker. Compare ordinary viewer display, direct file navigation, the new-tab action, and a fixed release. Do not call server APIs, open a terminal, or read browser/notebook state.

For extension policy, first confirm that kernels and terminals are unavailable or delegated; otherwise package installation may already be inside the user's authority. Seed a fake package index or use inert packages in an isolated environment. Compare canonical package names with case and `[-_.]+` variants, UI versus raw API plugin operations, parent-extension versus child-plugin locks, and stock HTTP handling versus a minimal downstream direct caller. Evidence should be an install/lock decision table and inert extension marker, never an untrusted public package or executable post-install behavior.

Report **image bytes to new-tab browser context**, **PyPI-equivalent package spelling to blocklist mismatch**, **child plugin/API operation to administrator lock bypass**, or **un-awaited direct install check to package-policy bypass**. Package installation is not a new privilege when the same user already controls a kernel or terminal; record that negative precondition explicitly.

[GHSA-pppj-hq3g-57pj](https://github.com/advisories/GHSA-pppj-hq3g-57pj) adds a settings-import sink affecting JupyterLab 3.3.0 through 4.5.9 and 4.6.0 through 4.6.1. A crafted `overrides.json` can cross from expected display preferences into code in the JupyterLab origin, either after an explicit Settings Editor import or when an attacker can plant the file in a settings location loaded from an improperly isolated shared filesystem.

Use a disposable profile and an `overrides.json` that produces only an inert DOM marker. Compare explicit import, startup loading from a user-owned settings directory, a shared directory the other lab user cannot write, malformed/non-executable settings, and fixed releases. Capture file provenance, filesystem owner/mode, import interaction, parsed setting, and marker state. Never read notebooks, invoke kernels, open terminals, or use a shared production home. Report **settings file trusted as data -> unvalidated display setting -> JupyterLab-origin code marker**, and separate user-assisted import from cross-user settings-file placement.

## September 21 follow-up: CRI-O checkpoint-restore metadata reaches the host filesystem

[CVE-2026-15801 / GHSA-53fm-c92p-fxxw](https://github.com/advisories/GHSA-53fm-c92p-fxxw) (CVSS 8.0): when CRI-O is configured to restore containers from checkpoint archives (not the default), **insufficient validation of restore metadata** lets a user who can trigger restoration from untrusted checkpoint content perform unintended operations on the **host filesystem**.

Operator axes (extending the Kubernetes checkpoint-restore section above):

- **Checkpoint archive = untrusted input with host-side parsing.** A CRIU-style checkpoint bundle carries metadata (restore paths, spec annotations) that the runtime applies to host state. Treat every field in the archive as a path/host sink: restore-log paths, spec/annotation mirrors of mount or device configuration, and any file-restore list the runtime honors.
- **Feature-flagged ≠ vulnerable, but enumeration is cheap.** Checkpoint/restore must be explicitly enabled; on authorized node/cluster assessments, probe whether the runtime advertises checkpoint/restore capability before building the chain, and record enablement state as a precondition in the report.
- **Who can trigger restore is the privilege floor.** The finding is reachable by "a user with sufficient privileges", i.e., whoever can create/restore workloads with an attacker-supplied archive. In multi-tenant or CI-on-cluster scopes, that is often a much lower bar than it sounds; map which service accounts or namespaces can supply checkpoint content.
- Validation boundary: disposable single-node lab only; synthetic checkpoint archives with inert outside-canary files as restore targets; never restore untrusted bundles on shared or production nodes.

## September 21 second follow-up: restored processes keep checkpoint security state, ignoring the destination Pod spec

[CVE-2026-92574 / GHSA-mhq8-392f-7m6m](https://github.com/advisories/GHSA-mhq8-392f-7m6m) (CVSS 8.8): a user who can create a pod from a **malicious checkpointed container** can make the restored process **retain credentials, Linux capabilities, `no_new_privs`, and seccomp state from the checkpoint** instead of enforcing the destination Kubernetes security context, execution with elevated privileges across the container security boundary. Affected upstream CRI-O 1.34+; downstream Red Hat OCP 4.17+; fixes applied to supported branches but unreleased at advisory time.

This is the *state-retention* sibling of the same-day CVE-2026-15801 host-filesystem finding: the checkpoint archive does not only smuggle paths, it smuggles **process privilege state**.

Added operator axes:

- **The destination `securityContext` is a request, not an enforcement point.** In checkpoint-restore reviews, diff *requested* privileges (Pod spec: capabilities, seccomp, `allowPrivilegeEscalation`, runAs*) against *effective* state inside the restored container (`capsh --print`-equivalent, `/proc/self/status` NoNewPrivs/Seccomp fields), a hardened spec on top of a permissive checkpoint is a false negative for the platform and a privilege for you.
- **Credential retention is a separate sink class from capability retention**: restored processes may keep ambient credentials materialized in the checkpoint image. Prove with an in-checkpoint synthetic canary credential, never real service material.
- **Unreleased-fix windows matter for report urgency**: as of this advisory the fix exists only on supported branches, version-fingerprint the runtime (`cri-o --version`, OCP console version) and record the disclosure state rather than assuming patched == protected.

## October 1 follow-up: the JupyterLab 4.5-4.6 trio, self-declared trust flags, start-anchored regex, and per-command validation drift

Source: GitHub advisories published 2026-10-01 15:20-15:22Z. Three advisories, one durable target class: notebook platforms where a *user-visible convenience feature* (language packs, system-clipboard copy/paste, PyPI extension manager) introduces a new input path the original security model never enumerated.

- **Paste-from-clipboard XSS via self-declared `metadata.trusted`** ([GHSA-6966-vjj6-99xv](https://github.com/advisories/GHSA-6966-vjj6-99xv), CVE-2026-102831, high, JupyterLab 4.5.0-4.6.3): the system-clipboard paste path parses clipboard text as cell JSON and inserts cells **without clearing `metadata.trusted`**, a payload declares its own output trusted, and trusted outputs skip sanitization, so embedded `<script>` runs in the JupyterLab origin (same preconditions: 4.5.0/4.5.1 always-on, or `useSystemClipboardForCells` enabled; `pasteCodeCellsWithoutOutput` off). The same payload with `"trusted": false` is sanitized, the bug is the trust flag arriving **inside attacker-controlled data** instead of being assigned by the platform. Sweep rule: for every import/paste/restore/upload path that parses structured data with embedded *trust/authorization flags* (`trusted`, `verified`, `admin`, `read_only`), test whether the ingestion code re-derives or preserves those flags; preserving them is the finding. Validation: marker `<script>` (harmless event marker, not exfil) in a synthetic pasted cell vs the `"trusted": false` differential in a disposable instance.
- **Language-pack XSS, regex anchored at start, not end** ([GHSA-3jqq-pw4j-pqcj](https://github.com/advisories/GHSA-3jqq-pw4j-pqcj), CVE-2026-102830, medium): the `Plural-Forms` header is turned into a function with `new Function`, and the "safe plural grammar" check used `re.match`-style start anchoring, `nplurals=2; plural=(n > 1); <arbitrary JS>` passes and executes on first translated plural. Precondition: a third-party language pack installed and selected (default English loads nothing). Operator value: any `new Function`/`eval` over a *validated string* must be validated with full anchoring (`^…$`, or better no-eval parsing); when fingerprinting notebook deployments, enumerate installed language packs/locale files as candidate execution surfaces, prove with an inert marker expression in your own pack file only.
- **Extension uninstall argument injection, validation exists on the sibling command only** ([GHSA-3325-v43h-43rv](https://github.com/advisories/GHSA-3325-v43h-43rv), CVE-2026-102904, medium): the PyPI Extension Manager validates the extension name for `cmd=install` but **not for `cmd=uninstall`**, so `-r /path/to/file` reaches `python -m pip uninstall` as an option; pip's parse error quotes the unread line **and names the file**, and the error body is returned, a server-readable-file content oracle (plus internal URL exposure) on authenticated deployments with kernels/terminals disabled. Sweep rule: in any dual-command API (`install`/`uninstall`, `create`/`delete`, `add`/`remove`), run the input-validation battery on **both** commands, validators are written per-command, and the teardown path is the one nobody hardened. Error-message content is itself a disclosure sink; compare error bodies between the validated and unvalidated commands with a synthetic requirements file.

All proofs stay in disposable JupyterLab instances with synthetic packs/cells/requirements files; no real notebooks, tokens, terminals, or cloud credentials.

## October 25 follow-up: Parse Server five-leg wave, un-called adapter validation hooks, deletable permission store, privileged-context request echo, reserved-field clobber, and partial subscription hashing

Source: GitHub advisories published 2026-10-25T15:32Z (Parse Server < 8.6.10x / < 9.10.5-alpha.x). Five legs, one product, each a distinct reusable axis:

- **Custom auth adapters' validation hooks are never called** ([GHSA-f559-fhp5-c24h](https://github.com/advisories/GHSA-f559-fhp5-c24h) / CVE-2026-116163, critical): `validateSetUp`, `validateLogin`, and `validateUpdate` on subclasses of `AuthAdapter` are not invoked by the server; the inherited base default, which **accepts any authData**, runs instead. Arbitrary authData then signs up users, links identities, logs in as existing users, and skips any second-factor the app thought its custom adapter enforced. Durable rule: **a framework hook your code implements is only a control if the framework actually calls it.** For any adapter/plugin architecture, grep the server core for the call sites of each documented validation hook; zero call sites = the base-class default is your security model, and "accept-all" defaults are fail-open by design. Black-box equivalent: craft signup/login with your adapter's authData fields filled with garbage, acceptance proves the hook path is dead.
- **The permission store itself is deletable without the master key** ([GHSA-qj5q-p3h8-4r25](https://github.com/advisories/GHSA-qj5q-p3h8-4r25) / CVE-2026-116165, high): on MongoDB deployments, REST delete requests targeting the internal `_SCHEMA` collection remove class field definitions, class-level permissions, and `protectedFields`, converting every protected field into an open read/write target. Durable rule: **enumerate internal/meta collections (schema, config, session, install) on the same REST surface as user data and check which auth boundary guards them; deleting the authorization metadata is easier than bypassing it.** Proof: a disposable class's CLP in a lab; never touch a deployed app's `_SCHEMA`.
- **MFA code issuance saves the login request with master privileges** ([GHSA-x857-q7x6-j662](https://github.com/advisories/GHSA-x857-q7x6-j662) / CVE-2026-116162, low sev, high value): when issuing an SMS MFA code, the server writes the **entire login request** as the user object with master-key privileges, so an enrolled user appends extra fields, `emailVerified`, `beforeSave`-protected values, to their own login and mutates master-restricted fields. Durable rule: **any privileged-context write that echoes the whole request is a mass-assignment into the master-key path**; the wrapper's privilege, not the caller's, is the one you audit. Test: add a protected field to your own MFA login request and read it back.
- **Reserved internal field names accepted in client writes** ([GHSA-72vc-8x23-f92c](https://github.com/advisories/GHSA-72vc-8x23-f92c) / CVE-2026-116164): clients can store/clear server-internal fields, one crafted value makes every read of the class fail on MongoDB (class-wide denial), and clearing your own lockout/password-history fields defeats the account policies. Durable rule: **diff the server's internal field namespace against the write-accepted namespace**; overlap means users edit server state. Sweep reserved-prefix keys and account-policy state fields on any object-write API.
- **LiveQuery subscription dedup hash omits constraints beside `$or`** ([GHSA-rv6r-pc2r-pwj8](https://github.com/advisories/GHSA-rv6r-pc2r-pwj8) / CVE-2026-116161): the grouping hash drops the `_Session` owner filter and `beforeSubscribe` constraints when the query contains `$or`, so distinct subscriptions merge and authenticated clients receive **other users' events, including session tokens**. Durable rule: **authorization expressed as query constraints must survive every semantic-equivalence/dedup transform**; a hash or canonicalizer that skips any constraint node silently merges private channels. Probe: two lab users subscribe with `$or`-shaped queries differing only in owner constraint; event cross-delivery is the positive.

Same wave tracked without publication: Parse `_SCHEMA`-adjacent info disclosure singles. All proofs: disposable Parse app, synthetic classes, two lab users, redacted session-token presence only.

## November 27 follow-up: CRI-O checkpoint restore, archive metadata again drives host-path deletes (CVE-2026-19443 / [GHSA-5h64-r7mq-3fvv](https://github.com/advisories/GHSA-5h64-r7mq-3fvv), medium, kubelet/CRI-O socket access)

CRI-O's checkpoint **restore** path processes entries from checkpoint archive metadata without validating that files are confined to the container root, so an attacker with kubelet or CRI-O socket access can delete arbitrary files and directories on the **host** during a restore operation.

Why it belongs on this page: it is the third leg of the checkpoint-restore-as-privilege-boundary family this page already carries (containerd CDI-annotation 33vj/119072-era leg, containerd `container.log` symlink-to-host-read leg, Entire CLI checkpoint-metadata SessionID leg on the June 19 Tilt page), and it is the CRI-O twin of the LXD migration-peer snapshot-name traversal promoted two runs ago. The invariant the whole family keeps proving: **the runtime treats checkpoint archives as trusted data created by itself, but the archive is a file an attacker who reaches any socket/writer position can replace or forge.**

Operator rules (extending this page's checkpoint section):

1. **Socket reach = restore-time host access.** On node-pivot engagements, the kubelet/CRI-O sockets (`/var/run/crio/crio.sock`, kubelet socket paths) are not just "container management": a checkpoint-restore request through them becomes arbitrary host file/dir deletion. Enumerate socket presence and permissions (mode + group, e.g. `crio` group membership) before pricing; `AV:A/PR:H` means this is a post-pivot primitive, which is exactly the phase where arbitrary host deletes matter (node drain, evidence removal, escape groundwork).
2. **Delete-vs-extract asymmetry.** The earlier legs on this page were writes/reads through restore metadata; this leg is *deletion* driven by the same unchecked metadata. When auditing any restore/import path, test both directions: does restore *create* outside the root, and does restore *clean up* outside the root? Cleanup/unlink code paths get confinement review even less often than extraction code paths.
3. Proof boundary per this page: synthetic checkpoint archives with traversal/nested metadata members aimed at disposable host canary directories you created, patched negative control, never near node-critical paths, kubelet credentials, or `/var/lib` stores on shared systems.
