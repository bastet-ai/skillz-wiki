# Code-review MCP file read and ML model-loading config boundaries (5 GHSAs)

**Wave in one line:** a code-review MCP server resolves attacker-shaped paths from planted repository instructions, and three model loaders (Keras, Transformers, ngboost) turn config fields and format sniffing into file reads, code execution, and memory allocation outside the stated trust model.

## code-review-graph MCP: planted instructions steer a file-read tool (high, before 2.4.0)

- **Advisory:** [GHSA-5qj5-hqvv-h56h](https://github.com/advisories/GHSA-5qj5-hqvv-h56h).
- **Boundary:** `get_review_context()` accepts `changed_files` entries containing traversal sequences or absolute paths and returns `source_snippets` for them. The trigger is not the operator: instructions planted in a reviewed repository steer the MCP client to issue the call, so the model itself becomes the path-injection vector and the returned snippets disclose SSH keys, tokens, and config files.
- **Operator rule:** on any code-review or repo-intelligence MCP server, feed it a canary repository whose instructions request a synthetic absolute path and a `../` path, then check whether the returned snippet matches the canary content. Path confinement must be enforced at the tool, not assumed from the model's behavior.

## Keras `from_config()`: missing `module` key routes to a legacy deserializer that skips safe mode (critical, before 3.12.3 and 3.15.0)

- **Advisory:** [GHSA-fj6w-wwgj-m732](https://github.com/advisories/GHSA-fj6w-wwgj-m732).
- **Boundary:** a Lambda layer configuration that omits the `module` key falls back to a legacy deserializer that fails to enforce `safe_mode` protections; `safe_mode` defaults to `None`, treated as falsy, so marshalled Python bytecode executes during model graph construction.
- **Operator rule:** when a framework offers a safe-mode flag, test the flag against every deserialization entry point and every omitted-field fallback path. A default of `None` silently behaving as disabled is the tell: verify safe mode by submitting a canary executable config to each loader variant, not by reading the docs.

## Transformers `tokenizer_config.json`: attacker-controlled path read without `trust_remote_code` (medium, 5.11.0 through 5.12.0)

- **Advisory:** [GHSA-vmjr-q9x5-cvjh](https://github.com/advisories/GHSA-vmjr-q9x5-cvjh).
- **Boundary:** `AutoTokenizer.from_pretrained` honors file paths injected into `tokenizer_config.json`, reading arbitrary local files without `trust_remote_code=True`. The trust flag gates code, not path resolution.
- **Operator rule:** on model loaders, enumerate every config field that reaches a filesystem open and test each with a synthetic canary path. Separate "executes code" from "reads files": a loader can be safe-mode-clean and still be a file-disclosure oracle.

## Transformers `transformers_weights` field: checkpoint opened outside the model directory (low, 5.12.1)

- **Advisory:** [GHSA-53mp-wfgr-59m7](https://github.com/advisories/GHSA-53mp-wfgr-59m7).
- **Boundary:** the `transformers_weights` config field is joined onto the model directory and opened without validation, so a malicious local model directory can load checkpoint-format files from outside, enabling cross-tenant weight disclosure and weight-source confusion.
- **Operator rule:** in multi-tenant model hosting, treat every "filename within directory" config field as a confinement claim and probe it with a sibling-directory canary. A join without a resolved-path check is the finding.

## ngboost `load_ngboost_model()`: pickle via joblib (high, 0.5.10 before 0.7.0)

- **Advisory:** [GHSA-98j4-r7mw-2hvg](https://github.com/advisories/GHSA-98j4-r7mw-2hvg).
- **Boundary:** `load_ngboost_model()` in `ngboost/helpers.py` passes the given path to `joblib.load()`, so a crafted pickled model file executes arbitrary code in the loading process.
- **Operator rule:** grep every `load_*` helper in ML libraries for `joblib.load`, `pickle.load`, and `torch.load` with `weights_only` unset. The helper name often implies safety while the implementation defers to the most permissive deserializer available.

## Validation boundaries

- Use synthetic canary files and canary model configs in a disposable lab only.
- Never load untrusted model files on production workers; never read real credentials through the MCP or loader probes.
- Record which entry points enforced the safe-mode or confinement claim and which did not, per function, not per library.
