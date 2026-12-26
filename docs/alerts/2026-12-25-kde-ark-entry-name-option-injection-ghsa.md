# KDE Ark wave (1 GHSAs): archive names become extraction options

An archive entry can be a command-line option even when it contains no traversal segment. CVE-2026-131961 concerns Ark versions before 26.08.3: selected entry names reach external archive utilities as arguments, where an option-shaped name can override the extraction destination. The reusable bug-hunting target is the file-name-to-option boundary, not shell metacharacters.

## Confirmed evidence and limits

- [GHSA-xrrf-ghv9-5mqc](https://github.com/advisories/GHSA-xrrf-ghv9-5mqc) describes writes outside the chosen extraction directory, limited by the extracting user's filesystem permissions. User extraction is a prerequisite; this is not a demonstrated unauthenticated server compromise.
- The [upstream fix](https://invent.kde.org/utilities/ark/-/commit/3e830124cde46d41666849def989547f485a3f91) introduces `argumentDelimiterSwitch` and an `appendFileArgs` helper. Add, delete and extract argument builders use the helper; move adds the delimiter separately.
- Plugin configuration enables `--` for the 7z, ARJ, RAR, Unarchiver and ZIP CLI adapters. Updated tests assert its position between the archive operand and selected file operands. These changes are an audit map, not proof that every backend/version accepts the same injected option.
- This page is a source-reviewed validation workflow. No vulnerable Ark instance or malicious archive was executed during publication. Backend-specific exploit syntax and code execution are not established here.

## Prerequisites and inputs

Use an authorized disposable desktop or containerized test environment with no personal home-directory mount. Record Ark version, selected CLI plugin, external utility version, operation and explicit extraction destination. Prepare a scratch root containing separate `chosen/` and `canary/` directories, plus synthetic archive members only.

Inventory installed plugins before choosing a test. A fixed GUI version alone is not enough to understand another archive wrapper's behavior, and a direct library extractor is a different implementation from a CLI-backed adapter.

## Validation workflow

1. **Start at the argument builder.** Trace archive member names from listing and GUI selection into the process argument vector. Capture argument boundaries with a test double that logs argv and exits without running an extractor. Do not substitute a shell-string log for the actual argv array.
2. **Use a name-shape battery.** Compare an ordinary marker name, a leading-hyphen marker and the backend's documented option-shaped file operand in a unit harness. Keep destination values inside the scratch root. Include single selection, multiple selection, full extraction and flat extraction as separate cases; do not assume each operation passes member names identically.
3. **Check option termination.** In the patched implementation, confirm that a supported option terminator precedes every untrusted member operand and follows the intended trusted options. Verify the external utility's interpretation too: delimiter placement is meaningful only when that utility honors it in that command mode.
4. **Broaden to sibling verbs without side effects.** Compare add, delete, extract and move argument construction using denied process sinks. A fix to extraction does not demonstrate coverage of another builder. Never test delete or move against retained archives.
5. **Only then consider a filesystem canary.** If explicitly authorized, repeat with synthetic archive contents and an output path under `canary/`. Stop after one marker file proves the mismatch with `chosen/`; preserve the process log and directory diff. Do not target startup files, executable search paths, configuration, credentials or other users' files.
6. **Run the negative control.** Repeat the identical operation and backend on a fixed build. A rejected operand, literal filename handling or writes confined to `chosen/` is evidence; a changed selection mode or missing backend is not a valid comparison.

## Evidence and reporting

Retain a table with Ark/backend versions, operation, selected member count, argv boundary positions, intended output directory, actual marker location and patched result. Redact usernames and host paths outside the synthetic fixture.

Describe the finding as argument injection causing an extraction-root escape. Do not label it Zip Slip unless path traversal is independently demonstrated, or shell injection unless a shell parser is actually involved. An argv list prevents shell parsing but does not prevent the child utility from interpreting attacker-shaped operands as options.

## Transferable hunt

Apply the same review to document converters, backup frontends, media organizers and scanner wrappers that pass remote filenames to external tools. Separate three questions: whether arguments remain distinct, whether the child distinguishes options from operands, and whether the final filesystem target stays inside the approved root. Passing one check does not prove the others.
