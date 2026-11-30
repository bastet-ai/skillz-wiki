# PyTorch and DeepSpeed wave (13 GHSAs): the checkpoint loader is the RCE

Source: GitHub Security Advisories published 2026-11-24T21:31Z, a coordinated ZDI-style engagement (ZDI-CAN-28091 through ZDI-CAN-33055) against PyTorch Foundation PyTorch and Microsoft DeepSpeed checkpoint/model loading. All thirteen legs are rated high and all are "open a malicious file / interact with the library" to code execution.

**Wave in one line:** thirteen advisories on the two most-used ML training stacks, every one of them the same sentence: loading a model checkpoint parses attacker bytes, and the parsers for `torch.load`-family paths, DCP format conversion, PT2 archives, AOTInductor packages, and DeepSpeed optimizer states treat model files as trusted code.

| GHSA | CVE | Loader sink | Shape |
| --- | --- | --- | --- |
| [3rc2](https://github.com/advisories/GHSA-3rc2-9x43-cg72) | CVE-2026-136433 | `torch_save_to_dcp` checkpoint format conversion | Deserialization of untrusted data |
| [gm9v](https://github.com/advisories/GHSA-gm9v-m47m-rw2m) | CVE-2026-136432 | `FileSystemReader` (DCP reader) | Deserialization of untrusted data |
| [m6wf](https://github.com/advisories/GHSA-m6wf-3m4q-fm89) | CVE-2026-136431 | `load_state_dict_from_url` | Deserialization of untrusted data |
| [qxg3](https://github.com/advisories/GHSA-qxg3-cqcm-fvww) | CVE-2026-136428 | `load_compiled_function` | Deserialization of untrusted data |
| [qx8f](https://github.com/advisories/GHSA-qx8f-9563-vr9w) | CVE-2026-136429 | PT2 archive parsing | Exposed dangerous function reachable from file |
| [9hqx](https://github.com/advisories/GHSA-9hqx-6m26-fqj3) | CVE-2026-136426 | PT2 file parsing | Code injection from parsed string |
| [fpqm](https://github.com/advisories/GHSA-fpqm-mrrj-5v97) | CVE-2026-136430 | `AOTIModelPackageLoader` | Directory traversal in package extraction |
| [3rwm](https://github.com/advisories/GHSA-3rwm-vcqc-hww8) | CVE-2026-136427 | `AOTIModelPackageLoader` | Command injection via unvalidated string into a system call |
| [6w35](https://github.com/advisories/GHSA-6w35-23c8-vghf) | CVE-2026-136436 | DeepSpeed `torch_checkpoint_engine` | Checkpoint data deserialization |
| [hf46](https://github.com/advisories/GHSA-hf46-g3r9-gxrv) | CVE-2026-136437 | DeepSpeed `parse_optim_states` | Checkpoint data deserialization |
| [8gj7](https://github.com/advisories/GHSA-8gj7-wpcq-235c) | CVE-2026-136439 | DeepSpeed `_get_zero_stage` | Checkpoint data deserialization |
| [95rc](https://github.com/advisories/GHSA-95rc-6gm7-mv3h) | CVE-2026-136438 | DeepSpeed `build_engine_from_ds_checkpoint` | Model-config data deserialization |
| [6vpm](https://github.com/advisories/GHSA-6vpm-c79c-96qv) | CVE-2026-136435 | DeepSpeed `InferenceEngine` | Checkpoint data deserialization |

!!! warning "Authorized validation only"
    Build inert checkpoints and model packages you authored yourself, run loaders inside a disposable venv or container you own, and use marker files rather than reverse shells. Never load third-party or production model weights on a workstation holding credentials. This page deliberately contains no payload shapes.

## Why this is an operator page

Model-sharing culture makes checkpoint files the most-trusted untrusted artifact in AI infrastructure. A pentester or bounty hunter rarely gets to "submit a model," but the same loader sinks are reached indirectly through any workflow that ingests a third-party artifact: HuggingFace-style model hubs, fine-tune services that accept uploaded adapters, inference platforms with user-supplied checkpoint paths, MLOps pipelines pulling unvetted revisions, and collaboration tools that let a user "import a trained model." This wave is the authoritative inventory of which function names to grep for when a target runs PyTorch or DeepSpeed anywhere in the pipeline.

## Operator rules

1. **Model file = code; enumerate loader sinks by name.** For any AI/ML target, grep the dependency tree for load/parse/read entry points: `torch.load`, `load_state_dict_from_url`, `torch.distributed.checkpoint` readers (`FileSystemReader`), `save_to_dcp`-family converters, `load_compiled_function`, PT2/`AOTIModelPackageLoader`, and DeepSpeed `parse_optim_states` / `build_engine_from_ds_checkpoint` / `_get_zero_stage` / `torch_checkpoint_engine` / `InferenceEngine`. Every name on that list is a documented code-execution sink in current or recent versions; anything you find that is *not* on the list is your fuzzing queue.
2. **Format converters are the underrated leg.** `torch_save_to_dcp` (format conversion utility) deserializes on a *conversion* path, not a training path. Conversion/import endpoints in MLOps UIs are attacker-reachable file parsers that security reviews tend to miss because "it just re-saves the file." Test conversion routes with lab-built malformed artifacts separately from load routes.
3. **Compiled-model packages combine archive and shell.** The AOTInductor loader got *both* a directory traversal (extraction writes outside the package root) and a command injection (package-supplied string reaches a system call). Compiled-model formats run compiler/build tooling at load time; treat their metadata fields as argv material. Validation shape: a model package you build yourself with synthetic traversal members and an inert marker-file command, loaded in a disposable container.
4. **Deserialization "user interaction required" is a bounty-grade precondition, not a dismissal.** Every ZDI leg here needs the victim to open a file, exactly like office-document bugs. In AI workflows the "user" is often a service (auto-sync from a hub, queued import job), which removes the human from the precondition entirely. Map whose account opens your artifact before writing the report severity.
5. **Wave fingerprint predicts sibling gaps.** Thirteen advisories published in the same minute from one research engagement means the auditors enumerated loader functions systematically. The useful move after such a wave: diff the patched functions against the library's remaining unpicked loaders (new `torch.export`/`torch.package` paths, additional DeepSpeed engine constructors), fuzz the unpicked set with the same malformed-input shapes, and check whether the fixes were per-function or at a shared deserialization choke point (per-function fixes predict bypasses via unpicked functions).

## Cross-references

- [June 30 model-parser deserialization and identity boundaries](2026-06-30-model-parser-deserialization-identity-boundaries-ghsa.md)
- [Sept 4 AI/ML ingestion SSRF, deserialization, and config authorization](2026-09-04-ai-ml-ingestion-ssrf-deserialization-and-config-authorization-ghsa.md)
- [Nov 23 MCP and parser tooling wave](2026-11-23-mcp-parser-wave-leading-dash-flag-injection-and-compiled-option-code-execution-ghsa.md) (caller strings compiled into privileged sinks, same "trusted-input-at-compile-time" family as the AOTI leg)
- [May 6 archive and file extraction boundary batch](2026-05-06-archive-and-file-extraction-boundary-batch-ghsa.md) (the AOTI traversal is the same tar/zip containment class)

## Sources

- GitHub Advisory Database, published 2026-11-24T21:31Z: the thirteen GHSAs linked in the table.
- ZDI-CAN-28091, 29214, 29241-29243, 32262, 32600-32603, 32653, 32834, 33055 as cited per advisory.

## November 30 00:3xZ follow-up: CHGNet `from_file()` calls `torch.load()` with `weights_only=False`, and the model file is a pickle gadget (CVE-2026-138444 / [GHSA-fxhh-6q57-mr22](https://github.com/advisories/GHSA-fxhh-6q57-mr22), high, through 0.4.2)

CHGNet's `CHGNet.from_file()` calls `torch.load()` with `weights_only=False` (the default in older PyTorch), so a crafted `.pth.tar` model file containing a pickle `__reduce__` gadget executes code with the privileges of the user loading it. The fix commit (5403c44c) and the model.py line 686 are the reference points.

Operator rules extending this page's loader-sink family:

1. **`weights_only=False` is a standing RCE primitive.** Any `torch.load()` call that does not explicitly pass `weights_only=True` (or `weights_only=False` with a known-safe gadget set) is a pickle-deserialization sink. Grep the dependency tree for `torch.load(` and check every call site for the `weights_only` argument; the absence of the argument is the bug, not the presence of a gadget.
2. **`from_file()`-style convenience constructors are the underrated sink.** The advisory's primitive is a convenience constructor that wraps `torch.load`; the same pattern appears in every ML library that exposes `from_file()`/`load_model()`/`load_checkpoint()`. Enumerate every such constructor in the target's dependency tree and fuzz the file argument with a crafted pickle gadget.
3. **The `.pth.tar` shape is the carrier.** The advisory names `.pth.tar` as the file shape; the same tar-wrapped-pickle pattern is used by PyTorch checkpoints, DeepSpeed optimizer states, and HuggingFace-style model archives. A `.pth.tar` is a tar archive containing a pickle; the tar-slip and pickle-gadget batteries from this page both apply.
4. Validation: your own CHGNet instance or a disposable venv, a synthetic `.pth.tar` you build with an inert marker gadget, loaded in a disposable container. Never load third-party or production model weights on a workstation holding credentials.
