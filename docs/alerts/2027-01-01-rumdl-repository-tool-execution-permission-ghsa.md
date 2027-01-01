# rumdl wave (1 GHSA): repository settings become local process authority

**Wave in one line:** A Markdown lint or editor operation can launch repository-selected external tools without a caller-owned execution grant; test configuration discovery, command launch, and approval lifetime separately.

## Scope and source confidence

- **Record:** GHSA-7w76-prm7-5853 / CVE-2026-163957. The global advisory reports rumdl 0.1.12 to before 0.5.0. Its package-version array is empty, so do not infer a package-manager constraint from that field.
- **Reviewed cohorts:** tagged 0.4.5 configuration and executor, exact permission patch `3ed4fa4773fb27a72c110acdfee2b7402d6cc924`, and the 0.5.0 release. This is source review, not an executed vulnerable-rumdl reproduction.
- **Dates:** patch authored December 30 and committed December 31, 2026; release published December 31 at 12:41 UTC; global advisory ingested January 1, 2027 at 18:30 UTC. Ingestion is not the fix date.

## Boundary worth testing

The older configuration has an `enabled` switch, language mappings and custom tool definitions with a `command` vector. The executor resolves the first element as a binary and appends configured arguments using `Command::new` and `cmd.args`. It does not need shell metacharacters: the untrusted configuration already selects a process. A default-disabled feature is not caller consent if the checked-out repository can enable it.

The patch introduces runtime-owned permission checked before external tool execution and at process launch. The 0.5.0 release also covers version probes, watch-state changes, editor folder approvals and direct library use. These are useful adjacent validation surfaces, not independent confirmed vulnerabilities in the fixed version.

## Prerequisites and inputs

Use an owned disposable repository and a disposable OS account or container with no credentials, remote mounts or outbound network. Required inputs:

- Exact rumdl build/tag and invocation channel: CLI, CI wrapper, editor/LSP or library.
- Actual configuration path and inheritance chain, including nested projects.
- One Markdown file with a matching fenced language and one without a matching fence.
- An inert local helper that records a fixed marker only inside the scratch root; alternatively a denied process-launch recorder.

Do not reuse a downloaded repository's executable configuration. Build the canary configuration from the schema of the specific version under test.

## Proposed authorized replay

1. **Inventory without launch.** Read `.rumdl.toml`, wrapper arguments, tool definitions, binary lookup settings and configured version probes. Record which principal controls each input.
2. **Select one inert command.** Point one custom tool at the local marker helper. Do not use shells, package installers, real linters with plugins, network tools or secret-reading commands.
3. **Compare entry points.** In the disposable lab, compare the same fixture through `rumdl check`, format mode and editor initialization. Capture argv, effective config, launch attempts, exit status and marker state. A successful lint exit is not process evidence.
4. **Use fixed negative controls.** On 0.5.0, compare no grant, `--no-code-block-tools`, and an explicit `--allow-code-block-tools` grant for this trusted fixture. Without permission, the release documents exit 2 before batch writes when active external commands are requested. Check document bytes as well as the denied launch.
5. **Separate enablement from approval.** Compare enabled/disabled config and granted/ungranted invocation. The flag alone must not turn disabled tools on. Include a no-matching-fence fixture to distinguish preflight rejection from execution reachability.
6. **Check approval lifetime.** With watch/editor mode, vary a new file, changed tool settings and a nested folder independently. Record rejected launches and retained Markdown diagnostics. Do not assume a parent approval covers different nested settings.

## Evidence and reporting

Keep a compact table: build, channel, config owner, effective tool, grant, selected document, launch decision, file-write decision and marker. Distinguish configured capability from observed launch, and process execution from any downstream impact. Explicit approval is not a sandbox: a granted tool still has the invoking account's permissions.

No vulnerable binary, editor session or process-execution exploit was run for this page. The workflow above is a proposed lab procedure; local publication checks do not substitute for application reproduction.

## Sources

- [Global advisory and reported affected range](https://github.com/advisories/GHSA-7w76-prm7-5853).
- [0.4.5 configuration schema](https://github.com/rvben/rumdl/blob/v0.4.5/src/code_block_tools/config.rs) and [executor](https://github.com/rvben/rumdl/blob/v0.4.5/src/code_block_tools/executor.rs).
- [Exact permission and lifecycle patch](https://github.com/rvben/rumdl/commit/3ed4fa4773fb27a72c110acdfee2b7402d6cc924).
- [0.5.0 release and migration behavior](https://github.com/rvben/rumdl/releases/tag/v0.5.0).
