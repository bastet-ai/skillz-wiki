# MooX::Cmd wave (2 GHSAs): argument reparsing suppresses later flags

**Wave in one line:** Shell-free process creation is not sufficient when a downstream CLI framework converts the argument vector into text and parses it again. MooX::Cmd has separate historical whitespace-splitting and empty-value-loss findings, with different affected version bands.

## Signal and source boundaries

- [GHSA-25wg-2rm4-jgr3 / CVE-2026-160350](https://github.com/advisories/GHSA-25wg-2rm4-jgr3) describes whitespace argument injection before **0.009**. The [upstream 2014 patch](https://github.com/Getty/p5-moox-cmd/commit/0abd26c7a29d6b2d9b225af320891f224194996a.patch) replaces the earlier record parser with `shellwords(join ' ', map { quotemeta } @ARGV)`.
- [GHSA-jr5f-9pgc-h748 / CVE-2026-160349](https://github.com/advisories/GHSA-jr5f-9pgc-h748) describes empty argument loss before **1.002**. The [upstream December 23, 2026 patch](https://github.com/Getty/p5-moox-cmd/commit/b58702dbaa08f06d9694a8517031de42b8861ec1.patch) replaces that round trip with `my @args = @ARGV` and adds argument-preservation tests.
- Global GitHub entries were published December 27 UTC, December 26 in Pacific time. They do not establish that the older whitespace fix is a new patch. GitHub's structured package/version fields are empty; use the descriptions and upstream changes, not an assumed ecosystem range.

These are argument/option boundary findings, not demonstrated shell execution. Whether an application exposes a sensitive flag or subcommand is an application-specific prerequisite.

## Preconditions and recon inputs

Use an authorized source checkout or disposable CLI application. Required inputs:

1. Exact MooX::Cmd version and dependency lock evidence.
2. The caller's process API and argument list, with fake values only.
3. A trace point before `_initialize_from_cmd`, at command construction, and at `execute`.
4. A harmless command that records its options instead of sending mail, changing accounts, writing reports, or invoking a shell.

Search the scoped checkout for `new_with_cmd`, `_initialize_from_cmd`, `shellwords`, `quotemeta`, and joined `@ARGV`. Trace web jobs, automation wrappers and privileged helper calls into the CLI. Distinguish shell splitting in the caller from reparsing inside the callee.

## Replay workflow

### 1. Preserve the caller's vector

Record arguments as a JSON array so an empty element remains visible. Do not use a space-joined log line as evidence. Start with a normal marker value and a trailing harmless Boolean flag in the lab command.

### 2. Compare whitespace and empty inputs separately

| Input class | Evidence to collect | Question |
| --- | --- | --- |
| Ordinary marker | Input and final option object | Does the control preserve meaning? |
| One argument containing spaces | Argument count at every stage | Does one value become multiple tokens? |
| Empty string | Empty-element presence and next option | Does the following flag become a value? |
| One space, padded string, tab | Exact string and position | Are whitespace-only values distinct from absent values? |
| Quotes and backslashes | Original versus forwarded vector | Does a supposed escaping layer alter literal data? |
| Marker before/after a command word | Selected command and its vector | Does framework dispatch introduce another conversion? |

Keep all flags inert. For example, a test-only `--label` and `--canary` pair can show that the latter was consumed as a value without changing real permissions. Do not attempt to suppress a production dry-run, confirmation, access-control, or safety flag.

### 3. Exercise the isolated transformation

This core-Perl probe isolates the intermediate implementation shown in the patch. It is not a full MooX::Cmd exploit or an application-impact proof:

```sh
perl -MText::ParseWords=shellwords -MData::Dumper -e '
  my @input = ("--label", "", "--canary");
  my @roundtrip = shellwords(join " ", map { quotemeta } @input);
  my @direct = @input;
  print Data::Dumper->Dump([\@input, \@roundtrip, \@direct],
                         [qw(input roundtrip direct)]);
'
```

Expected distinction: the round-trip array omits the empty element; direct copying retains it. A real command parser must still be observed before claiming that any particular option is disabled or selected.

### 4. Require a fixed-version negative control

Repeat the same vectors against a disposable application using 1.002 or a verified equivalent fix. Check both constructor-time and execution-time arguments. For the older whitespace issue, compare the relevant pre-0.009 behavior separately; do not treat the two fixes as interchangeable.

The latest patch's tests cover empty values, whitespace, quotes, slashes, Unicode, newlines, and arguments around a subcommand. Use that as regression-test inventory, not as proof that every embedding application is exploitable.

## Evidence and reporting

Record the caller vector, intermediate vector, selected command, parsed option object, dependency version and exact control result. Report the first stage where argument identity changes. Redact environment values and actual job parameters.

**Durable heuristic:** Audit every argument-vector-to-string-to-vector conversion, including those hidden inside a framework. A list-form process call closes one boundary, not every later parser. Empty strings are data and must remain distinct from missing arguments.

**Validation status:** Primary advisories and both patch diffs reviewed. The isolated core-Perl transformation was executed locally: the round trip produced two elements and direct copying retained all three, including the empty value. Assertions passed without installing the vulnerable framework. Full embedding-application replay remains a scoped lab task; no production impact is inferred.
