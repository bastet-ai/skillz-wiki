# PDM wheel and project-local file-write boundaries

Source: hourly offensive-security scan, 2026-06-10. Primary entries: GitHub advisories [GHSA-78v8-vpjp-cjqh](https://github.com/advisories/GHSA-78v8-vpjp-cjqh) / CVE-2026-47764 for PDM wheel installation path traversal through `InstallDestination.write_to_fs()`, and [GHSA-ghq2-5c67-fprm](https://github.com/advisories/GHSA-ghq2-5c67-fprm) / CVE-2026-47763 for project-local state and config writes following symlinks.

This batch is durable for operators because it gives a reusable Python package-manager testing pattern: **attacker-controlled package or repository content crossing from the project tree into arbitrary filesystem writes by the invoking user**.

## Why it matters for assessments

PDM is often run by developers, CI jobs, release workers, and automation that trust repository-local metadata. The two advisories expose adjacent file-boundary primitives:

- a malicious wheel can include traversal entries that are joined into the install destination without the base installer's resolved-path containment check;
- a malicious repository can place project-local PDM state files as symlinks so later `pdm` operations overwrite the symlink target.

Neither proof requires leaking real secrets. Good evidence shows that a controlled canary file outside the project or install root was created or modified by a normal package-manager action.

## What to map

1. Find projects, CI workflows, devcontainer images, release scripts, or build agents that run `pdm install`, `pdm sync`, `pdm add`, `pdm config -l`, or `pdm use` against contributor-controlled branches or dependencies.
2. Record the PDM version and interpreter path. The wheel traversal advisory affects PDM `<= 2.22.4`; the symlink-write advisory affects PDM `< 2.27.0`.
3. Identify whether the actor can influence wheel contents, direct URL dependencies, package indexes, lockfile entries, or checked-out repository files.
4. Map the privilege context: local developer shell, CI runner, release builder, container root, package-publishing job, or shared workstation.
5. Pick the lowest-impact writable canary target outside the project or install root. Do not target shell startup files, SSH material, package credentials, service units, or production config.

## Wheel traversal validation boundary

Use a lab package or an explicitly approved dependency-confusion/supply-chain test. Do not publish a malicious wheel to a public package name or replace a real dependency.

Safe proof shape:

1. Build a disposable wheel containing only a traversal-path canary entry that writes a marker such as `skillz-pdm-wheel-canary` to a temporary directory outside the intended install root.
2. Install it with the same PDM path and options used by the target workflow, preferably in a temporary virtual environment or disposable CI job.
3. Confirm whether the marker lands outside the expected installation destination.
4. Capture redacted evidence: PDM version, command, wheel source under tester control, expected destination, actual canary path, and file metadata.
5. Stop at canary write proof. Do not overwrite executable startup paths or sensitive files.

A strong finding demonstrates both attacker control over the wheel source and execution of a normal PDM install path in a context whose filesystem privileges matter.

## Project-local symlink write validation boundary

Use a temporary clone or approved lab repository. The advisory notes `pdm.toml` as a stable sink, with related sinks including `.pdm-python` and `.python-version`.

Minimal canary flow:

```bash
# Use the same interpreter/PDM entrypoint as the tested workflow.
PDM_PY=/path/to/python-with-pdm
lab=$(mktemp -d)
target="$lab/outside-target.toml"

cat > "$target" <<'EOF'
[seed]
value = 1
EOF

mkdir "$lab/repo"
ln -s "$target" "$lab/repo/pdm.toml"
cat > "$lab/repo/pyproject.toml" <<'EOF'
[project]
name = "skillz-pdm-symlink-canary"
version = "0.0.1"
EOF

(
  cd "$lab/repo" &&
  "$PDM_PY" -m pdm config -l venv.in_project false
)

printf '\n--- canary target ---\n'
cat "$target"
```

Expected vulnerable signal: the TOML file outside the repository gains a `[venv]` section or other PDM-written configuration. If `pdm.toml` does not parse as TOML, this specific sink may fail before the write path; use a parseable canary target for this proof.

## Reporting heuristics

- Lead with the boundary: **untrusted package or repository content caused PDM to write outside the intended project/install root as the invoking user**.
- Include PDM version, affected command, attacker-controlled input source, expected containment root, actual canary target, and the runner/user privilege context.
- For CI impact, show whether the job also has release tokens, package-publishing rights, repository write tokens, cache directories, or artifact-signing access; do not print token values.
- Keep proof narrow and reversible. Use temporary canary files, not real dotfiles, credentials, deployment manifests, or shell profiles.
- Avoid claiming code execution unless you separately prove that the file-write primitive reaches an executable or auto-loaded path in the assessed environment.

## October 5 follow-up: Papermerge upload traversal, the file-write-to-auto-loaded-path proof this page demands

[GHSA-5557-484j-55xw](https://github.com/advisories/GHSA-5557-484j-55xw) / CVE-2026-105314 (high, Papermerge 3.5.3): a **standard user** (not admin) achieves RCE via directory traversal in `/api/documents/upload`, writing a Python **`.pth` file into `site-packages`**, whose line is executed by **every subsequent Python interpreter start** in that environment. This is exactly the escalation the reporting heuristic above asks you to complete: the write primitive alone is a file-confidentiality/integrity finding; the `.pth`-into-`site-packages` sink converts it into guaranteed, persistent, interpreter-start code execution with zero further attacker action.

- Durable auto-loaded-path checklist for any Python-service upload/copy primitive with traversal: `site-packages/*.pth`, `site-packages/usercustomize.py`, `PYTHONSTARTUP`-reachable files, cron/systemd paths owned by the service user, and the app's own plugin/auto-import directories. `.pth` is the quietest: it needs no import of your file, fires on interpreter start, and survives app restarts.
- Deferred-execution timing matters in reporting: the payload fires on the *next interpreter start* (worker respawn, restart, cron), not on upload, record the upload→fire interval and prove with an inert marker `.pth` (e.g., writes a temp-file timestamp) in a disposable instance, then delete the canary and verify no marker re-fires.
- Role boundary is the headline: a *standard* user reaching interpreter-start execution as the service account is a privilege crossing, not just storage abuse; test upload traversal with the lowest authenticated role first.

## November 18 follow-up: ansible-core galaxy install, the dependency manifest is the traversal carrier (GHSA-65g3-4m89-fc5m / CVE-2026-105929, high, CWE-22)

`ansible-galaxy role install` builds the on-disk install path from an explicit role **`name`** taken from the role's own `meta/requirements.yml` **without validating that the destination stays inside the chosen roles directory**. A `name` containing `../` escapes it; an absolute `name` replaces the directory entirely. Because ansible-galaxy **recursively processes transitive dependencies** from an installed role's `meta/requirements.yml`, a malicious role *publisher* gets attacker-supplied files written outside the operator's roles dir on a routine `ansible-galaxy install`, and with `--force` an existing role directory outside that path is **removed and replaced**. Impact bounded by invoking user's filesystem permissions; requires the operator to install attacker-influenced content.

Why this belongs on this package-manager page:

- **Manifest-declared name as path component, third spelling on this page** (wheel entry names, project-local symlink targets, now role name): the containment bug is not in the archive extractor, it is in the *metadata field that names the output directory*. Audit rule for every installer/CLI: list which manifest fields (name, id, slug, key) are interpolated into output paths, and check whether containment is validated against the **resolved** path or only the raw template.
- **Transitive trust amplification**: you don't need the operator to install your role directly, a popular role's dependency tree carries your `meta/requirements.yml`. Supply-chain shape for authorized testing: publish/host a lab role with a traversing dependency name and install it from a disposable control node; the canary write (or `--force` replacement of a scratch dir) outside the roles path is the entire finding. Never target real roles paths, shell startup, or SSH material.
- **`--force` semantics are a separate destructive verb to test**: normal install = write canary; `--force` = delete-and-replace of an out-of-root directory. On CI runners and automation hosts that pin `--force` (common in idempotent playbook bootstrap), the deletion leg is the higher-severity proof; use a scratch directory you created for the test.
- Inventory rule: any automation host that runs `ansible-galaxy install`/`ansible-playbook` with galaxy dependencies against contributor-influenced requirements files (CI, devcontainers, AWX/Tower execution environments, template repos) is a candidate for this class; fingerprint the galaxy/ansible-core version first.

## November 18 second follow-up: same galaxy class, the *collection* artifact manifest this time (GHSA-qvg5-6mh8-jpg9 / CVE-2026-130644, high)

The morning wave folded the `ansible-galaxy role install` leg (role `name` from `meta/requirements.yml` interpolated into the install path). The 06:30Z wave lands the sibling for **collections**: `ansible-galaxy collection install` derives the install destination directory from the **`namespace` and `name` fields inside the collection artifact's own `MANIFEST.json`/`galaxy.yml` metadata**, with no well-formed-identifier validation and no path-containment check. A crafted `name` escapes the configured collections path; the plugin then **deletes an existing directory writable by the invoking user and writes attacker-controlled files into that location**. The artifact can arrive as a local file, remote URL, source directory, git repo, **or as a dependency** of another collection, so the transitive-carrier amplification rule from this morning applies verbatim to the second galaxy command.

Operator-facing deltas from the role leg:

- **Two install verbs, one shared defect shape, second confirmation in ~4 hours.** When a class lands twice in one day on sibling commands of the same CLI, treat the whole command surface as the audit unit: for ansible-galaxy that means role install, collection install, and the `requirements.yml`-driven batch path all get the manifest-field-to-output-path inventory. Same-day repeat is also a strong signal more CNA advisories are coming for this codebase; re-sweep ansible-core entries against this page before the next triage pass.
- **Delete-then-write is the headline verb here, no `--force` needed**: the role leg only deleted under `--force`; the collection leg deletes the colliding directory as normal install behavior. On automation hosts (CI runners, AWX/Execution Environments, devcontainers) the deleted-directory-plus-attacker-files sink under the invoking user is the report; prove with a scratch directory you created, never real paths.
- **Identifier-grammar validation is the missing control class**: collection `namespace`/`name` have a documented grammar (`[a-z0-9_]+`, `.`-separated pair) that the installer never enforced. Generic audit rule: whenever a tool derives an output path from a manifest field that has a *published grammar*, test whether the installer validates against the grammar or only concatenates; grammar-check closes traversal for free, containment-on-raw-template does not.

## December 7 follow-up: Morgan mirror, the package-index filename and URL are the traversal carrier (GHSA-c57w-9q2x-54pc / CVE-2026-77284, high, Morgan <= 0.14.4, fixed 0.15.0)

Morgan's `mirror` command trusts the `filename` and `url` fields returned by a package index without validation. A malicious or compromised index, or a network attacker able to tamper with index responses, can supply a filename containing path separators or `..`, or a non-HTTP download URL, causing Morgan to write attacker-controlled content to arbitrary locations outside the index directory.

When mirroring, Morgan reads the PEP 691 Simple API JSON from the configured index and, for each file, builds a destination path by joining the index path, the package name, and the index-supplied filename:

```python
filepath = os.path.join(self.index_path, requirement.name, fileinfo["filename"])
```

The filename is used as-is. A crafted filename such as `../../evil-1.0.tar.gz` survives `packaging`'s sdist/wheel filename parsing and directs the subsequent download to write outside the intended directory. Because the write can target files such as a user's shell profile, a cron directory, or a Python `site-packages` directory, this can escalate to arbitrary code execution with the privileges of the user running the mirror. Separately, the download step honors whatever scheme the index provides in the `url` field: a `file://` URL causes Morgan to copy a local file into the index, disclosing its contents.

Exploitation requires control of, or the ability to tamper with, the package index that the victim mirrors from. Deployments that mirror from the default index (pypi.org) over HTTPS are not exposed to arbitrary third parties, since PyPI validates its own filenames and TLS prevents tampering; the risk applies to users mirroring from untrusted, internal, or third-party indexes, or facing a man-in-the-middle.

The fix (0.15.0): (1) rejects filenames that contain path separators (`/`, `\\`), the Windows drive and NTFS alternate-data-stream separator (`:`), NUL bytes, or that consist only of dots, before building the target path; (2) adds a containment check: the resolved target path (`os.path.realpath`) must remain inside the package's directory within the index (`os.path.commonpath`), independent of platform-specific path quirks; (3) restricts download URLs to the `http` and `https` schemes.

Operator rules extending this page's manifest-field-to-output-path family:

1. **The index-supplied filename is the traversal carrier.** The `filename` field from the PEP 691 Simple API JSON is used as-is in `os.path.join(self.index_path, requirement.name, fileinfo["filename"])`. Battery: send a crafted filename with `../`, `/`, `\\`, `:`, NUL, and dots-only; diff the resolved path. Any divergence proves the filename is identifier material, not a bound parameter.
2. **The index-supplied URL is the scheme-blind fetch sink.** The `url` field is honored as-is; a `file://` URL causes Morgan to copy a local file into the index, disclosing its contents. Battery: send a `file://` URL and confirm the local file is copied into the index.
3. **The containment check is on the resolved path, not the raw template.** The fix adds `os.path.realpath` + `os.path.commonpath` containment, independent of platform-specific path quirks. Audit rule: whenever a tool derives an output path from a manifest field, check whether containment is validated against the **resolved** path or only the raw template.
4. **The index is the trust boundary.** Exploitation requires control of, or the ability to tamper with, the package index that the victim mirrors from. Deployments that mirror from the default index (pypi.org) over HTTPS are not exposed to arbitrary third parties; the risk applies to users mirroring from untrusted, internal, or third-party indexes, or facing a man-in-the-middle.
5. **Validation boundary:** lab Morgan instance, synthetic package index, synthetic files; never target production indexes or real files.
