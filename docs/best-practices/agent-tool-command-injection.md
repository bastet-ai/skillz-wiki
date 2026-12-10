# Agent tool command injection (argument injection via `shell=True`)

## Why this matters
Agent frameworks often expose “tools” that wrap OS commands (e.g., `find`, `grep`, `curl`, `git`). If a tool constructs a shell command using **untrusted input** (LLM output, web content, ticket text, PR comments, etc.) and executes it with a shell (e.g., Python `subprocess.Popen(..., shell=True)`), attackers can **inject flags or new commands** and obtain code execution.

This is especially dangerous in agentic systems because the injection can be triggered indirectly ("prompt injection") by:
- HTML comments / hidden text in a webpage the agent fetches
- issues/PRs the agent reads
- documentation the agent summarizes

## Example: argument injection via `find`
### CVE-2026-25130 (CAI framework)
A reviewed GitHub Security Advisory describes an argument injection vulnerability in CAI’s `find_file()` tool (CVE-2026-25130): user-controlled `args` is interpolated into a `find` command, which is executed via a shell. Attackers can pass `-exec ...` to run arbitrary commands.

### Claude Code: bypassing user approval prompts via `find`
GitHub also published an advisory for **@anthropic-ai/claude-code** describing a command injection issue where untrusted input could bypass the confirmation prompt and trigger execution through the `find` command.

### WebdriverIO BrowserStack service: branch-name command injection
CVE-2026-25244 / GHSA-5c46-x3qw-q7j7 describes `@wdio/browserstack-service <=9.23.2` interpolating git branch metadata into shell commands during BrowserStack test orchestration. A malicious repository or branch name can execute commands on CI or developer hosts unless metadata is passed as structured argv and the job is sandboxed.

Even if your system “asks the user first”, treat this as a reminder that **prompt gates are not a security boundary** unless the tool interface is strictly structured/validated and the executor is sandboxed.

**Core anti-pattern:**
- string interpolation into a shell command
- `shell=True`
- passing LLM-, repository-, or web-controlled strings into “safe” tools without a human confirmation boundary

## Defensive guidance (durable)
### 1) Never concatenate command strings with untrusted input
- Prefer `subprocess.run(["find", file_path, ...], shell=False, check=True)`
- Use strict typing: pass structured arguments, not free-form strings.

### 2) Design tools with *allowlisted* parameters
Instead of an `args: str` escape hatch, expose:
- `max_depth: int`
- `name_glob: str` (validated)
- `file_type: enum {"f","d"}`
- `case_insensitive: bool`

Reject anything else.

### 3) If you must accept “extra args”, parse and validate
- Parse with a real argument parser (not `split()`)
- Allowlist safe flags only
- Explicitly **block dangerous flags** and metacharacters:
  - `-exec`, `-ok`, `-delete`, `-printf` (context-dependent), `--checkpoint-action` (tar), etc.
  - `; | & $ ( ) < > \n` and backticks

### 4) Run tools in a sandbox with least privilege
- No secrets in environment by default
- No SSH keys, cloud creds, or CI tokens unless required
- Read-only filesystem when possible
- Network egress restrictions for tools that don’t need the internet

### 5) Treat retrieved content as untrusted
Assume any content fetched from the web or repos can contain attacker instructions.
- Separate **instruction** channels from **data** channels
- Require explicit policy checks / approvals before executing tools
- Log tool invocations with parameters for audit and incident response

## Quick checklist
- [ ] `shell=True` is forbidden in tool implementations
- [ ] Tools accept structured, validated inputs (no “args string”)
- [ ] Dangerous flags and metacharacters are blocked
- [ ] Tool execution is sandboxed and least-privileged
- [ ] Human approval boundary exists for risky actions

## References
- GitHub Advisory (CAI framework, `find` argument injection): https://github.com/advisories/GHSA-jfpc-wj3m-qw2m
- GitHub Advisory (Claude Code, `find` command injection / approval bypass): https://github.com/advisories/GHSA-qgqw-h4xq-7w8w
- GitHub Advisory (WebdriverIO BrowserStack service branch-name command injection): https://github.com/advisories/GHSA-5c46-x3qw-q7j7

## December 10 follow-up: slash-command gates are not a security boundary (GHSA-8hwc-9vw4-p6q9 / CVE-2026-133286)

Hermes Agent's messaging gateway accepted `/goal gate add <command>` from any chat user allowed to talk to the agent (no admin entry, no approval). The command was stored on the goal as a quality gate and the goal loop later ran it with `subprocess.run(command, shell=True, ...)` in the gateway process itself, outside the configured terminal backend (docker, ssh, modal, singularity). The terminal backend was not consulted. Fixed in 0.21.1 (v2026.9.7): on messaging platforms, `/goal gate add` now requires a sender listed in `allow_admin_from` (DMs) or `group_allow_admin_from` (groups) and is refused otherwise, including when no admin list is configured.

Operator notes:

1. Any slash command that stores a string and later executes it is a shell-injection sink, regardless of whether the sender is an admin. The gate is a UI affordance, not a security boundary.
2. The terminal backend is a separate confinement layer. A command that runs in the gateway process (not the sandboxed backend) escapes that confinement. Grep for `subprocess.run(..., shell=True)` in the gateway/agent process, not just in the sandboxed tool layer.
3. The fix pattern is an explicit allowlist of senders for the mutating command, not a confirmation prompt. Confirmation prompts are bypassable by the same prompt-injection class that bypasses tool approvals.
4. Validate with a low-privilege allowed sender (not the operator), an inert marker command (e.g., `echo marker > /tmp/marker`), and a denied-sink recorder. Confirm the command runs in the gateway process, not the sandboxed backend, and that the sender is not required to be an admin.

## December 10 follow-up: tmuxinator, captured tmux pane paths are untrusted input (GHSA-p7h8-8q22-ggx2 / GHSA-8m7g-6vr4-xpwh / GHSA-w8gq-rvvv-77qh / GHSA-3rmp-8v7c-wjq8, CVE-2026-149555 / CVE-2026-149553 / CVE-2026-149554 / CVE-2026-149552, high, tmuxinator 0.10.0-3.4.2)

Four distinct injection legs in `tmuxinator new`/`new_project_with_session` (`lib/tmuxinator/cli.rb`), all triggered by an attacker-controlled directory name or tmux window name in a cloned repository:

1. **Control-character command injection** (CVE-2026-149555): captured pane paths are copied without rejecting control characters; a directory name with an embedded newline injects commands that `tmux send-keys` types into the shell.
2. **ERB template injection** (CVE-2026-149553): captured session values are written without neutralizing ERB tags; a directory name or window name embedding `<%= ... %>` executes Ruby code as the victim when the project loads.
3. **tmux format-sequence command injection** (CVE-2026-149554): unsanitized tmux format sequences; a directory or window name embedding `#(...)` is executed as a shell command by tmux when the project starts.
4. **Shell metacharacter injection** (CVE-2026-149552): unescaped `pane_current_path` values are written into `cd` commands; a directory name embedding `;` or `$(...)` runs commands as the victim.

Operator rules:

- **Captured path/window metadata is untrusted input.** Any tool that reads `pane_current_path`, `window_name`, or directory names from a tmux session and writes them into a generated command (`cd`, `send-keys`, ERB template, tmux format string) is a shell-injection sink. Grep for `pane_current_path`, `window_name`, `Dir.pwd`, and `File.basename` in the tool's source.
- **Newline injection is a distinct class.** A single `\n` in a captured path can terminate a line and start a new command; `;` and `$(...)` are the classic metacharacters. Test with a directory name like `foo;echo marker` and `foo\necho marker`.
- **ERB and tmux format sequences are separate sinks.** `<%= %>` in a template file and `#(...)` in a tmux format string are both executable; a tool that sanitizes one but not the other has a bypass.
- **The fix pattern is structured argv + escaping, not a confirmation prompt.** tmuxinator 3.4.3 rejects control characters and escapes values. Confirmation prompts are bypassable by the same prompt-injection class that bypasses tool approvals.
