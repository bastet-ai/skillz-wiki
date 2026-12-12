# Project templates/scaffolding: prevent symlink-based file read/write escapes

Project scaffolding tools (template generators) can be a **supply-chain boundary**:

- cookiecutter / copier / yeoman-style generators
- “create-*” CLIs
- framework skeleton downloaders
- internal bootstrap scripts

If you run templates from untrusted sources (or templates are modifiable by attackers), you must treat them like **archives** and **code generation input**: they may try to read secrets or write outside the intended output directory.

## Threat model

Attackers aim to:

- **Read arbitrary files** from the developer/CI host (e.g., `~/.ssh`, cloud credentials, CI tokens)
- **Write arbitrary files** outside the project directory (e.g., overwrite dotfiles, inject config, drop hooks)
- Persist by writing into build directories that later execute (e.g., `.git/hooks`, CI scripts, package postinstall)

A common primitive is **symlink abuse**:

- A template contains a symlink that points outside the destination directory
- The generator either (a) follows the symlink while copying, or (b) preserves directory symlinks and then writes through them

## Defensive guidance

### 1) Treat templates as untrusted artifacts

- Prefer **pinned, reviewed templates** (internal registry, signed releases, or vetted repos).
- Avoid executing template “hooks” on untrusted input.

### 2) Apply “safe extraction” rules to template rendering

When copying files from a template into a destination directory, enforce the same rules you would for tar/zip extraction:

- Reject absolute paths and `..` traversal after normalization
- Ensure every output path stays under the destination root
- Handle symlinks explicitly (don’t rely on default filesystem behavior)

### 3) Symlink policy: default deny

Safest default:

- **Do not create symlinks** from templates.
- If a template contains symlinks, fail closed (or require an explicit allowlist).

If symlinks are required:

- Validate both:
  - the *symlink path* is within the destination root
  - the *symlink target* resolves within the destination root
- On write operations, prevent writing through symlinks (use `O_NOFOLLOW` / `openat` patterns where available).

### 4) Run scaffolding in a sandboxed environment

Especially in CI or when evaluating third-party templates:

- run as an unprivileged user
- use a clean working directory (no secrets mounted)
- restrict network egress where possible
- consider running in a container/VM with a throwaway filesystem

### 5) Operational rule: no secrets on the same host for untrusted templates

If you must run third-party templates locally:

- use a separate profile/container with **no SSH keys**, **no cloud credentials**, and **no repo tokens**

## Quick regression tests

Your generator should prevent both of these:

- A symlink like `output/subdir/escape -> ../../..` followed by a write to `output/subdir/escape/evil`
- A symlink like `output/secret -> ~/.ssh/id_rsa` followed by a read/copy step that dereferences it

## References

- GitHub Advisory (Copier): arbitrary filesystem read via symlinks when symlink preservation is disabled (GHSA-xjhm-gp88-8pfx)
- GitHub Advisory (Copier): arbitrary filesystem write via directory symlinks when symlink preservation is enabled (GHSA-4fqp-r85r-hxqh)

## December 12 follow-up: d9 Mail Service template-name path traversal (GHSA-mf59-3w52-vvfv)

The Mail Service's `renderTemplate` resolves a user-influenced template name with `path.resolve`/`path.join` and never checks the result stays inside the templates directory. A `../` value or an absolute path renders a `.liquid` file outside the templates root into the email body. The template value is controlled by any user who can configure a Flow "Send Email" operation.

The defect: `path.resolve(env['EXTENSIONS_PATH'], 'templates', template + '.liquid')` collapses `../` segments, so a relative `template` such as `../../uploads/evil` resolves outside the templates root. No check rejects a resolved path that escaped the intended directory. The `template` value reaches this function from the Flow mail operation option (`api/src/operations/mail/index.ts`, `name: template || 'base'`).

Operator rules:

1. **Template-name resolution is a path-containment surface.** Grep the template resolver for `path.resolve`/`path.join` calls on a user-influenced name. If the result is not checked against the intended root, a `../` traversal escapes.
2. **The `.liquid` suffix is a containment oracle.** The routine appends `.liquid`, so the traversal lands on a file named `<path>.liquid`. Grep for the suffix-append pattern; it is the tell that the template name is a path component, not a sandboxed identifier.
3. **The placement primitive is the impact.** Full host-file disclosure is not possible because only files ending in `.liquid` can be rendered from outside the templates root. Abuse requires placing a `.liquid` file with attacker content at a known path. On local storage, a file uploaded through `/files` with a `.liquid` name is stored as `<id>.liquid` in the storage root, so any user allowed to upload files can place one.
4. **The flow trigger can be the caller.** If the "Send Email" operation takes its template name from the trigger data (for example `{{$trigger.query.t}}` in a webhook flow), the caller of that flow chooses the name, unauthenticated included. Grep the flow operation for trigger-data-derived template names.
