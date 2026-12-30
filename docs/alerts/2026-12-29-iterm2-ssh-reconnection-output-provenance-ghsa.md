# iTerm2 wave (1 GHSA): terminal output becomes local reconnection authority

SSH Integration metadata is not merely display text. In CVE-2026-160199, attacker-controlled terminal output can supply connection arguments that iTerm2 later reuses on the operator's Mac when Split Pane, Duplicate Session, or Clone Session is selected. The durable testing pattern is a delayed trust transition: trace remote output into retained session identity, then inspect every local action that consumes that identity.

## Confirmed scope and dates

- [GHSA-62vx-7p4p-c5j9](https://github.com/advisories/GHSA-62vx-7p4p-c5j9) describes affected versions from **3.5.0beta6 before 3.7.11**, with fixes in **3.7.11 and 3.7.11beta2**. This is an unreviewed global advisory with no ecosystem package range; use its narrative and upstream evidence rather than interpreting empty package fields as unaffected.
- Both referenced upstream fixes were committed on **December 25, 2026**. The [3.7.11 changelog](https://iterm2.com/downloads/stable/iTerm2-3_7_11.changelog) identifies a **December 26 build**. GitHub global ingestion was **December 30 UTC**, still December 29 in Pacific time. These dates are not interchangeable.
- The attacker needs text printed in the terminal or control of an SSH server, and the advisory's local reconnection chain requires a later user action. Do not describe this as a remotely reachable listening service or unconditional execution merely from opening a terminal.
- The release notes separately identify **CVE-2026-160198** for typing into a shell. The shared patch covers multiple control-sequence boundaries; this page's single GHSA and headline concern the reconnection chain, not a claim that both CVEs are identical.

## Why this yields an operator workflow

The [upstream fix](https://github.com/gnachman/iTerm2/commit/254b69486c8a84869b6ce165700996e5709519f3) separates knowing a returned token from proving the associated SSH arguments originated locally. It binds arguments before SSH runs, retains binding authority on a separate local socket, and distinguishes a claimed token from a claim with matching bound arguments. Hook acceptance also compares the entire expected field sequence, not just a nonce.

The same patch quotes SSH identity words, introduces an option terminator before the destination, and escapes command strings for the application's interpolation layer. Therefore three questions must be tested independently:

1. **Provenance:** may remote output define a locally reusable connection?
2. **Binding and lifecycle:** does accepted state remain tied to the expected argument set, session, and one-use event?
3. **Grammar:** do shell quoting, option parsing, and application interpolation each preserve literal data?

A valid SSH connection does not, by itself, authorize a server to choose commands on its client. Correct quoting alone also does not make an attacker-selected connection destination trustworthy.

## Prerequisites and inputs

Use a disposable macOS account or VM, an owned SSH test peer, a synthetic destination alias, and separate affected/fixed snapshots. Record the installed iTerm2 version, bundled versus older `it2ssh`, profile settings, local versus nested connection topology, and whether state was restored from an earlier version.

Instrument the test build's final reconnect/process-launch sink with a **deny-and-record stub**. It must capture the proposed executable, argument vector, interpolation input, origin classification, and triggering UI action, then refuse execution. Do not substitute an ordinary interactive shell or rely on a production user's PATH.

## Canary-only replay plan

This is a proposed application replay, not a claim that the macOS GUI exploit was executed during publication.

1. **Baseline the trusted path.** Establish an owned connection through the locally initiated helper. Ask the recorder to observe Split Pane, Duplicate Session, and Clone Session separately. Keep only synthetic host/user/argument markers.
2. **Separate output from authority.** In the instrumented harness, supply synthetic remote connection metadata through the integration parser. Use inert destination/user markers, not executable command strings. Record whether metadata reaches retained identity and whether any later action proposes a local reconnect.
3. **Change one binding field.** Keep the expected event identifier but alter only the synthetic SSH arguments. Compare unchanged, changed, absent, replayed, and cross-session cases. The fixed hook code consumes a known nonce even when accompanying fields differ; test a rejected change followed by an unchanged retry as a separate lifecycle case.
4. **Inspect each grammar boundary without executing it.** Compare ordinary markers, spaces, quotes, a leading-hyphen destination, and inert interpolation-looking text. Capture the raw field, rendered command text, and final argv. Do not equate a visibly escaped UI string with safe downstream parsing.
5. **Exercise retained and nested state.** Compare fresh versus pre-upgrade session/workgroup state, and local versus nested connections. The release notes describe confirmation before reusing earlier or nested SSH arguments. Record prompt, refusal, and recorder decisions separately; user approval is an explicit precondition, not an authentication bypass.
6. **Apply negative controls.** Repeat on fixed 3.7.11 with the matching helper, plain text lacking integration metadata, and the same synthetic markers on a normal locally configured connection. Require no unexpected local launch and no changed-argument acceptance.

Do not publish live escape-sequence payloads, remote-command options, tokens, local socket contents, real SSH aliases, usernames, identity-file paths, or customer hostnames. Stop at recorded launch intent. Never use this workflow to open a real operator shell, collect SSH material, or reconnect to an unrelated host.

## Evidence and reporting

Use one row per lifecycle/action combination:

```text
version | helper version | topology | state age | input origin
expected marker | received marker | origin classification
UI action | confirmation decision | recorded argv | launch denied
```

Report the precise edge established: metadata accepted, retained identity changed, or local launch proposed. Do not claim actual command execution from an argument mismatch alone. Keep a fixed-version negative control and distinguish source evidence from runtime observations.

**Publication verification:** reviewed both exact upstream patches and the release notes; source assertions checked the argument-binding states, consume-before-compare hook lifecycle, identity quoting/option terminator, interpolation escaping, and upstream regression coverage. No macOS GUI, vulnerable terminal, SSH connection, control-sequence exploit, or local execution was run.

## Primary sources

- [Global advisory and version narrative](https://github.com/advisories/GHSA-62vx-7p4p-c5j9)
- [First upstream hardening commit, including source and regression tests](https://github.com/gnachman/iTerm2/commit/254b69486c8a84869b6ce165700996e5709519f3)
- [Companion upstream hardening commit](https://github.com/gnachman/iTerm2/commit/361f941a0d55ee2510e8a87c676ed02ea74b8bdc)
- [Vendor 3.7.11 changelog, including nested and restored-session behavior](https://iterm2.com/downloads/stable/iTerm2-3_7_11.changelog)
