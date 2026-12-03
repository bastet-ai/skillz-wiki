# NASA AIT, Gradio, Diffusers, Fickling, and identity boundary batch

Source: GitHub Security Advisories REST API, published/updated 2026-06-05. Updated 2026-07-13 with an adjacent Diffusers time-of-check/time-of-use custom-code gate bypass, and 2026-10-10 with the pdf2zh Gradio-GUI SSRF follow-up.

This batch is durable because the advisories map to reusable offensive testing patterns: **unauthenticated telemetry capture APIs writing outside a log root**, **ML/web UI file-boundary and token-leak checks**, **model-loader `trust_remote_code` gate bypasses**, **pickle scanner bypass canaries**, **telco service-token scope confusion**, and **ASGI header canonicalization mismatches**. Use these workflows only in authorized labs or explicitly scoped assessments.

## What changed

- **NASA AMMOS AIT-Core Binary Stream Capture path traversal / arbitrary append**, [GHSA-p462-prxw-mjx4](https://github.com/advisories/GHSA-p462-prxw-mjx4) / CVE-2026-47731: `ait-bsc` exposes an unauthenticated HTTP API for creating capture handlers. Path-related form fields can escape the configured log root and append attacker-controlled bytes as the `ait-bsc` process. The advisory also documents browser-to-local-network triggering when a victim on the network opens attacker-controlled JavaScript.
- **Gradio file-boundary and mocked-OAuth token leaks**, [GHSA-rhm9-gp5p-5248](https://github.com/advisories/GHSA-rhm9-gp5p-5248) / CVE-2024-51751, [GHSA-j2jg-fq62-7c3h](https://github.com/advisories/GHSA-j2jg-fq62-7c3h) / CVE-2025-23042, [GHSA-8jw3-6x8j-v96g](https://github.com/advisories/GHSA-8jw3-6x8j-v96g) / CVE-2025-48889, and [GHSA-h3h8-3v2v-rg7m](https://github.com/advisories/GHSA-h3h8-3v2v-rg7m) / CVE-2026-27167: File/UploadButton and flagging flows have allowed caller-controlled path handling, case-insensitive `blocked_paths` bypass on Windows/macOS, server-side file copies into flagged directories, and mocked OAuth routes that can place the server owner's Hugging Face token in a visitor session when OAuth components are used outside Spaces.
- **Hugging Face Diffusers `trust_remote_code` bypasses**, [GHSA-j7w6-vpvq-j3gm](https://github.com/advisories/GHSA-j7w6-vpvq-j3gm) / CVE-2026-44827, [GHSA-98h9-4798-4q5v](https://github.com/advisories/GHSA-98h9-4798-4q5v) / CVE-2026-44513, and [GHSA-7wx4-6vff-v64p](https://github.com/advisories/GHSA-7wx4-6vff-v64p) / CVE-2026-45804: `DiffusionPipeline.from_pretrained()` could execute custom pipeline or component Python code despite `trust_remote_code=False` or without any explicit `trust_remote_code` / `custom_pipeline` kwargs when code loading occurred through cross-repo `custom_pipeline`, local snapshots, cached paths, custom component references in `model_index.json`, or a time-of-check/time-of-use race between the first `model_index.json` fetch and the later full snapshot download.
- **Trail of Bits Fickling pickle-analysis bypass**, [GHSA-r7v6-mfhq-g3m2](https://github.com/advisories/GHSA-r7v6-mfhq-g3m2) / CVE-2025-67748: crafted pickle payloads using `pty.spawn()` and stack-shape tricks could be classified as `LIKELY_SAFE`, making this useful as a scanner-coverage canary for model/artifact ingestion pipelines that rely on Fickling output.
- **free5GC NRF targetNF scope-validation bypass**, [GHSA-q7c8-gfjh-8v4p](https://github.com/advisories/GHSA-q7c8-gfjh-8v4p) / CVE-2025-66719: a crafted `targetNF` value can bypass access-token scope validation and obtain arbitrary scopes in affected Network Repository Function deployments.
- **JupyterHub LTI13 JWT signature validation gap**, [GHSA-mcgx-2gcr-p3hp](https://github.com/advisories/GHSA-mcgx-2gcr-p3hp) / CVE-2023-25574: `jupyterhub-ltiauthenticator` 1.3.0 `LTI13Authenticator` did not validate JWT signatures, enabling forged LTI launch requests in deployments using that authenticator.
- **Django ASGI underscore/hyphen header spoofing**, [GHSA-mvfq-ggxm-9mc5](https://github.com/advisories/GHSA-mvfq-ggxm-9mc5) / CVE-2026-3902: `ASGIRequest` could conflate hyphenated and underscored headers, letting an attacker influence which logical header value application code sees.

## Operator triage

1. Search for AIT-Core / `ait-bsc` deployments in mission, telemetry, lab, or test networks. Prioritize unauthenticated BSC ports, default Bottle service exposure, and hosts where the process can write into project, script, or service directories.
2. Search for public or partner-accessible Gradio apps, especially ML demos with File/UploadButton inputs, flagging enabled, custom `blocked_paths`, OAuth UI components, or host-level `HF_TOKEN` / `huggingface-cli login` credentials.
3. Search Python ML pipelines for `diffusers<0.38.0` and any `DiffusionPipeline.from_pretrained()` call that accepts user-selected repos, unpinned Hub branches, local snapshots, cached model paths, `custom_pipeline=`, or unreviewed `model_index.json` component declarations.
4. Search artifact-ingestion services for Fickling-based pickle triage. Prioritize systems that treat `LIKELY_SAFE` as an allow decision before unpickling, model conversion, or batch analysis.
5. In telecom labs, search for free5GC NRF 1.4.0 or `github.com/free5gc/nrf<1.4.1`, then identify who can send access-token requests and whether target NF values are attacker-controlled.
6. Search learning-platform JupyterHub deployments for `jupyterhub-ltiauthenticator==1.3.0` and `LTI13Authenticator` configuration.
7. For Django ASGI apps, identify auth, proxy, tenant, or webhook code that trusts request headers where both `X-Foo-Bar` and `X_Foo_Bar` could be supplied upstream.

## Replayable validation boundaries

### AIT-Core BSC path-append canary

Use a disposable AIT-Core lab instance. Do not write to service units, shell profiles, source files, cron paths, SSH material, or production telemetry logs.

1. Start an affected `ait-bsc` version with a known `bsc.yaml` log root and a scratch directory outside that root.
2. Baseline a normal handler creation request to `/<name>/start` and confirm captures stay inside the configured log root.
3. Repeat with path-related form fields resolving to a harmless marker file under the scratch directory.
4. Vulnerable result: the marker file is created or appended outside the configured log root as the `ait-bsc` process user.
5. Capture the version, endpoint, sanitized form-field names, configured log root, resolved marker path, file owner, and network exposure. Do not publish payloads that target executable files.
6. For browser-to-local-network exposure, prove only that a same-network browser can trigger the lab marker request; do not test against real operator workstations.

### Gradio file and token-boundary canaries

Keep proofs marker-only and prefer isolated Gradio apps with no real Hugging Face token.

1. Inventory app version, exposed route prefix, enabled components, flagging state, `blocked_paths`, operating system, and OAuth components.
2. For File/UploadButton flows, submit a controlled request with a path to a lab marker file that should not have been uploaded by the session. Vulnerable result: the app returns, copies, or processes the marker content/path instead of rejecting it.
3. For `blocked_paths`, on a case-insensitive filesystem, configure a blocked marker path and retry with path-case variants. Vulnerable result: a case variant bypasses the block.
4. For flagging, use a harmless readable marker or bounded-size file and confirm whether the server copies it into the flagged directory. Do not use `/dev/urandom`, secrets, or large files.
5. For mocked OAuth, use a fake scoped HF token in the environment and visit only the lab `/login/huggingface` / callback flow. Vulnerable result: the visitor session contains the fake server token and can be decoded or replayed because the mocked-session signing secret is predictable.
6. Capture sanitized route, component type, session isolation, OS/filesystem, observed marker, and version. Redact real tokens and file contents.

### Diffusers custom-code gate proof

Use local inert modules that write only a marker under a temp directory.

1. Build two toy Hub-style repositories or local snapshots: a benign model repo and a controlled custom-pipeline/component repo containing a Python module with a marker-only import side effect.
2. Call `DiffusionPipeline.from_pretrained()` with `trust_remote_code=False` or omitted across the relevant branches: cross-repo `custom_pipeline`, local snapshot plus remote `custom_pipeline`, cached snapshot, and custom component references in `model_index.json`.
3. Vulnerable result: the marker side effect runs even though the call should have rejected remote/custom code.
4. Capture exact package version, call shape, local-vs-Hub branch, marker evidence, and exception/no-exception behavior. Do not load untrusted public model code during assessment.

For the TOCTOU variant, keep the proof in an owned Hugging Face test repository or a mocked Hub-compatible fixture:

1. Pin a clean commit A where `model_index.json` names a built-in class and contains no custom Python file.
2. Start an unpinned `DiffusionPipeline.from_pretrained("owned/repo")` call with no `trust_remote_code` or `custom_pipeline` kwargs and instrument only the gap between the initial `hf_hub_download()` config fetch and the later `snapshot_download()`.
3. During that controlled gap, advance the same branch to commit B where `model_index.json` references a custom pipeline list and the added Python module writes only a temp-directory marker on import.
4. Vulnerable result: the call passes the initial trust check on commit A, downloads commit B, imports the custom module, and produces the marker while returning a functional pipeline.
5. Negative controls: repeat with `revision` pinned to commit A or B, repeat from a fully cached snapshot, and repeat on a patched version. The pinned and patched paths should not cross commits or silently import custom code.
6. Evidence should be commit hashes, package versions, sanitized call shape, marker path, and cache state. Do not race or toggle popular public model repositories, and do not import third-party model code in production.

### Fickling pickle scanner-coverage canary

Do not unpickle the canary in production; test the scanner decision only.

1. Generate or reuse an inert pickle canary that exercises the advisory's unsafe module path (`pty.spawn`) but points to a harmless command such as `true` in a disposable lab.
2. Feed it through the same Fickling invocation, policy wrapper, and artifact-ingestion path used by the target.
3. Vulnerable result: the system classifies the canary as `LIKELY_SAFE` or otherwise allows it through a gate that is supposed to block executable pickle behavior.
4. Capture Fickling version, policy thresholds, output JSON, downstream allow/deny decision, and whether any later stage would unpickle automatically. Do not provide weaponized pickle files in reports.

### free5GC NRF scope-boundary proof

Run only in a telecom lab or explicitly scoped private 5G environment.

1. Stand up an affected NRF with test NF identities and a non-production token audience.
2. Request a baseline access token for a scope that the test NF should not receive and confirm denial.
3. Repeat with a crafted `targetNF` value matching the advisory condition.
4. Vulnerable result: the NRF issues a token containing the otherwise-denied scope.
5. Capture request metadata, target NF value shape, issued token claims, denied baseline, version, and network role. Do not use production subscriber, core-network, or lawful-intercept data.

### JupyterHub LTI13 JWT proof

1. In a lab JupyterHub configured with `LTI13Authenticator` 1.3.0, create a fake LTI launch JWT with a valid-looking issuer/client/deployment shape but an invalid or attacker-controlled signature.
2. Send the launch through the same LTI endpoint used by the integration.
3. Vulnerable result: JupyterHub accepts the forged launch and maps it to an existing or new user identity.
4. Capture authenticator version, LTI configuration shape, sanitized claims, signature-validation evidence, resulting identity, and session creation. Do not test against real classrooms or learner accounts.

### Django ASGI header canonicalization proof

1. Place the Django ASGI app behind the same proxy path used in scope.
2. Identify an endpoint whose authorization, tenant, callback, or webhook logic reads a security-relevant header.
3. Send paired requests containing both hyphenated and underscored variants, such as `X-Scope-User` and `X_Scope_User`, with distinct benign marker values.
4. Vulnerable result: application code sees the attacker-controlled variant or disagrees with the proxy/logged header value.
5. Capture raw request, proxy behavior, Django-observed header map, application decision, and version. Do not target real impersonation headers without written scope.

## October 10 follow-up: pdf2zh Gradio GUI, URL-link input crosses to an unguarded fetcher with response relay (GHSA-685q-m24h-8x9g / CVE-2026-108554, through 1.9.11)

This page's Gradio canaries covered the library's file/token boundaries; this one is the **application built on Gradio** failing the same way. PDFMathTranslate's web GUI accepts a `Link` URL, and `translate_file` passes it straight to `download_with_limit` with no scheme or address validation, an unauthenticated visitor makes the server fetch arbitrary URLs, reaches internal services and cloud metadata endpoints, and **reads the result back because the fetched PDF is translated and rendered as the job output**. That last part is what separates it from a blind SSRF: the pipeline itself is the response relay.

Operator notes:

1. Fingerprint: pdf2zh deployments exposed as Gradio apps (Hugging Face Spaces demos, self-hosted docker GUIs on 7860/8501-style ports). Sweep any public Gradio/Streamlit ML demo for URL/Link/`file://`-style input components and trace the handler to its fetch call, the handler name is in the app source, which Gradio serves alongside the UI.
2. Proof boundary: owned redirector or owned canary listener first; cloud metadata only against the deployment's own IAM role on customer-owned cloud hosts, and report the role/credentials read-back redacted. Do not crawl adjacent internal ranges to find a reachable service, record the deployment's route precondition honestly.
3. Decision-table evidence: `http://` external control (fetches), `http://127.0.0.1:<owned listener>` (fetches → no address filter), `file://` and non-http schemes (probe for scheme filter absence), DNS-rebind alternation of an owned zone if initial direct-IP is filtered (the fetcher has no IP pinning either).
4. Class anchor: same read-primitive-with-relay shape as the September 16 Open WebUI Playwright loader leg on the [May 16 Open WebUI RAG SSRF page](2026-05-16-open-webui-rag-ssrf-and-knowledge-boundary-batch-ghsa.md) and the Kortix Suna connector leg on the [April 30 address-spelling page](2026-04-30-n8n-mcp-ipv4-mapped-ipv6-ssrf-ghsa-56c3-vfp2-5qqj.md), but with zero validation layer, which is the default state of ML demo GUIs. Treat every public AI-tool web GUI URL field as an unauthenticated SSRF candidate until a validation layer is demonstrated.

## Reporting heuristics

- Frame AIT findings as **unauthenticated handler-creation crossing a log-root boundary**. Strong evidence is a normal capture inside the root versus a marker append outside the root.
- Frame Gradio findings by trust boundary: user-selected file metadata, case-insensitive ACL bypass, flagging copy sink, or mocked OAuth server-token disclosure. Redacted fake tokens and marker files are enough.
- Frame Diffusers findings as **code-load chokepoint bypass**, not merely vulnerable dependency presence. Show that `trust_remote_code=False` failed on the specific branch the target uses, or that an unpinned branch crossed from a clean config commit to a custom-code snapshot between Hub fetches.
- Frame Fickling findings as **scanner coverage failure before unsafe deserialization**, especially when `LIKELY_SAFE` becomes a deployment or ingestion allow decision.
- Frame free5GC and JupyterHub findings as **token/identity assertion validation failures**. Include denied baseline and accepted forged/scope-expanded path.
- Frame Django findings as **header canonicalization disagreement**. Show which layer saw which header and why the mismatch affects a security decision.

## Sources

- GitHub Advisory Database: [GHSA-p462-prxw-mjx4 / CVE-2026-47731](https://github.com/advisories/GHSA-p462-prxw-mjx4)
- GitHub Advisory Database: [GHSA-rhm9-gp5p-5248 / CVE-2024-51751](https://github.com/advisories/GHSA-rhm9-gp5p-5248)
- GitHub Advisory Database: [GHSA-j2jg-fq62-7c3h / CVE-2025-23042](https://github.com/advisories/GHSA-j2jg-fq62-7c3h)
- GitHub Advisory Database: [GHSA-8jw3-6x8j-v96g / CVE-2025-48889](https://github.com/advisories/GHSA-8jw3-6x8j-v96g)
- GitHub Advisory Database: [GHSA-h3h8-3v2v-rg7m / CVE-2026-27167](https://github.com/advisories/GHSA-h3h8-3v2v-rg7m)
- GitHub Advisory Database: [GHSA-j7w6-vpvq-j3gm / CVE-2026-44827](https://github.com/advisories/GHSA-j7w6-vpvq-j3gm)
- GitHub Advisory Database: [GHSA-98h9-4798-4q5v / CVE-2026-44513](https://github.com/advisories/GHSA-98h9-4798-4q5v)
- GitHub Advisory Database: [GHSA-7wx4-6vff-v64p / CVE-2026-45804](https://github.com/advisories/GHSA-7wx4-6vff-v64p)
- GitHub Advisory Database: [GHSA-r7v6-mfhq-g3m2 / CVE-2025-67748](https://github.com/advisories/GHSA-r7v6-mfhq-g3m2)
- GitHub Advisory Database: [GHSA-q7c8-gfjh-8v4p / CVE-2025-66719](https://github.com/advisories/GHSA-q7c8-gfjh-8v4p)
- GitHub Advisory Database: [GHSA-mcgx-2gcr-p3hp / CVE-2023-25574](https://github.com/advisories/GHSA-mcgx-2gcr-p3hp)
- GitHub Advisory Database: [GHSA-mvfq-ggxm-9mc5 / CVE-2026-3902](https://github.com/advisories/GHSA-mvfq-ggxm-9mc5)
- NASA AMMOS AIT-Core advisories/source: <https://github.com/NASA-AMMOS/AIT-Core/security/advisories> and <https://github.com/NASA-AMMOS/AIT-Core>
- Gradio advisories/source: <https://github.com/gradio-app/gradio/security/advisories> and <https://github.com/gradio-app/gradio>
- GitHub Advisory Database: [GHSA-685q-m24h-8x9g / CVE-2026-108554](https://github.com/advisories/GHSA-685q-m24h-8x9g) (pdf2zh SSRF via Gradio GUI Link input)
- Hugging Face Diffusers advisories/source: <https://github.com/huggingface/diffusers/security/advisories> and <https://github.com/huggingface/diffusers>
- Trail of Bits Fickling advisories/source: <https://github.com/trailofbits/fickling/security/advisories> and <https://github.com/trailofbits/fickling>
- free5GC NRF source: <https://github.com/free5gc/nrf>
- JupyterHub LTI Authenticator advisories/source: <https://github.com/jupyterhub/ltiauthenticator/security/advisories> and <https://github.com/jupyterhub/ltiauthenticator>
- Django security releases: <https://docs.djangoproject.com/en/dev/releases/security/>

## December 3 follow-up: Fickling `_posixsubprocess`, `site`, and `atexit` missing from `UNSAFE_IMPORTS` (GHSA-m6fh-58r7-x697 / CVE-2026-14534, high, 0.1.10)

Trail of Bits Fickling's `check_safety()` returns `LIKELY_SAFE` with zero findings on payloads that call `_posixsubprocess.fork_exec`, `site.execsitecustomize`, or `atexit._run_exitfuncs`. The fix adds the three modules to the denylist (commit e8408615b63adf034f891f653692ab9b51f0f5af). Same root cause as CVE-2026-22607 / GHSA-5cxw-w2xg-2m8h: a stdlib module that is not in `UNSAFE_IMPORTS` and not in `likely_safe_imports` is invisible to the check.

Operator rules:

1. **The denylist is the attack surface.** Any Fickling-based pickle triage that treats `LIKELY_SAFE` as an allow decision is missing every stdlib module not in `UNSAFE_IMPORTS`. Enumerate the modules the target's policy wrapper allows, then check each against the stdlib's script-bearing entry points (`fork_exec`, `execsitecustomize`, `_run_exitfuncs`, `eval`, `exec`, `subprocess`, `os.system`).
2. **`_posixsubprocess.fork_exec` is the sharpest leg.** It is a C-level process spawner; a pickle that calls it spawns an arbitrary child process. `site.execsitecustomize` executes arbitrary site customization code at interpreter startup. `atexit._run_exitfuncs` triggers all registered atexit callbacks. All three return `LIKELY_SAFE` with 0 findings on 0.1.10.
3. **Fingerprint the Fickling version.** The fix is in the commit above; the vulnerable version is 0.1.10. State the version and the denylist size in the report.
4. **Sibling genealogy:** this page's original Fickling canary (GHSA-r7v6-mfhq-g3m2 / CVE-2025-67748), the CVE-2026-22607 / GHSA-5cxw-w2xg-2m8h leg, and the December 2 HyperText Mischief methodology page. The sentence stays: a scanner that classifies a pickle as safe is only as safe as its denylist is complete.

## December 3 follow-up: Fickling `MLAllowlist` analysis misses non-allowlisted imports when run after another pass (GHSA-cffv-grgg-g429 / CVE-2026-14535, high)

The `MLAllowlist` analysis pass in Fickling fails to flag non-allowlisted imports when it is run **after** another pass within the same analysis context. `UnsafeImportsML.analyze()` unconditionally calls `context.shorten_code(node)` on every import, even ones it doesn't flag. `MLAllowlist.analyze()` then sees `already_reported=True` and skips its allowlist check entirely. `MLAllowlist` is dead code for all imports for the shared-context/pass-order qualification; but a fresh independent pass can report the import.

Durable axis for this page's Fickling family: **the analyzer pass order is a trust boundary.** The fix (commit 41ce7cb01edd97072994039574a2301ebb3f463d) makes `MLAllowlist` functional again, and opt-in as originally intended. Audit rule: on any Fickling-based pickle triage that runs multiple analyzer passes in the same context, check whether `MLAllowlist` is the first pass or a later pass. If later, the allowlist check is skipped for all imports. The decision table is: `MLAllowlist` first pass = allowlist check runs (correct); `MLAllowlist` after another pass = allowlist check skipped (vulnerable).

Validation boundary: lab Fickling app, synthetic pickle; never scan production pickles.
