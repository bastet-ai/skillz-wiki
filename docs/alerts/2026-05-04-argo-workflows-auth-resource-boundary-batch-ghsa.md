# Argo Workflows auth, resource, and secret-boundary batch (GHSA)

**Signal:** GitHub Security Advisories REST fallback surfaced six Argo Workflows advisories on **2026-05-04**. The durable pattern is control-plane logic that trusted workflow, webhook, SSO, or sync input before enforcing the same authorization, size, and secret-handling invariants everywhere.

## Advisories in this batch

- **Artifact repository credentials logged in plaintext**, Argo Workflows `github.com/argoproj/argo-workflows/v4` `>= 4.0.0, < 4.0.5` logs artifact driver structs during artifact operations, exposing S3, GCS, Azure, Git, and other repository credentials to anyone with workflow pod-log read access. Fixed in **4.0.5**. References: <https://github.com/advisories/GHSA-7vf8-2cr6-54mf>, CVE-2026-42295.
- **Strict/Secure template reference bypass**, Argo Workflows `v3 < 3.7.14` and `v4 >= 4.0.0, < 4.0.5` can still merge attacker-controlled `hostNetwork`, `securityContext`, or `serviceAccountName` fields into pods even when `templateReferencing: Strict/Secure` is intended to enforce hardened templates. Fixed in **3.7.14** and **4.0.5**. References: <https://github.com/advisories/GHSA-3775-99mw-8rp4>, CVE-2026-42296.
- **Unauthenticated webhook body memory exhaustion**, Argo Workflows `v3 < 3.7.14` and `v4 >= 4.0.0, < 4.0.5` read the full `/api/v1/events/` request body before authenticating or verifying signatures, allowing unauthenticated OOM denial of service. Fixed in **3.7.14** and **4.0.5**. References: <https://github.com/advisories/GHSA-jcc8-g2q4-9fxq>, CVE-2026-42294.
- **Sync ConfigMap provider missing authorization**, Argo Workflows `v4 >= 4.0.0, < 4.0.5` allowed authenticated users, including weak/fake bearer-token paths described by the advisory, to create, read, update, or delete synchronization-limit ConfigMaps without `auth.CanI` checks. Fixed in **4.0.5**. References: <https://github.com/advisories/GHSA-xchc-cqwg-g76q>, CVE-2026-42297.
- **SSO RBAC delegation nil-pointer DoS**, Argo Workflows `v4 >= 4.0.0, <= 4.0.4` can panic when namespace-level RBAC matches but SSO-namespace RBAC does not while `SSO_DELEGATE_RBAC_TO_NAMESPACE=true`. Fixed in **4.0.5**. References: <https://github.com/advisories/GHSA-p4gq-3vxj-f4jq>, CVE-2026-42183.

## Why this is durable

Workflow control planes are high-trust systems because they mint pods, mount secrets, read repositories, and broker webhooks. Small inconsistencies become large blast-radius bugs:

- Secret-bearing structs must never be logged whole.
- Template restrictions must filter every field that reaches the pod spec, not only the originally reported bypass field.
- Authentication and request-size limits must happen before body buffering or parsing.
- Authorization must wrap all resource providers, including internal sync/coordination objects.
- Optional auth objects must be treated as hostile input until nil-safe and fully authorized.

## Immediate triage

1. **Inventory Argo lines:** search Go modules, controller images, Helm charts, and cluster manifests for Argo Workflows v3/v4. Prioritize public Argo Servers and multi-tenant clusters.
2. **Patch:** upgrade v3 deployments to **3.7.14+** and v4 deployments to **4.0.5+**.
3. **Rotate leaked artifact credentials:** if affected v4 workflow-executor logs were readable by users or log aggregation systems, rotate artifact repository keys and review access logs for use after workflow execution.
4. **Lock template references:** temporarily restrict workflow creation by untrusted tenants and explicitly deny `hostNetwork`, privileged `securityContext`, and unexpected `serviceAccountName` values in admission policy.
5. **Constrain webhook ingress:** enforce reverse-proxy body limits and authentication/signature checks before requests reach Argo Server.
6. **Audit sync objects:** review ConfigMaps used for synchronization limits for unexpected creates, updates, deletes, or namespace drift.

## Hunt ideas

- Query log stores for artifact credentials, access-key patterns, GCS JSON key fragments, Azure account keys, or Git credentials emitted by workflow executor logs.
- Search workflow specs for `hostNetwork: true`, unexpected `serviceAccountName`, added capabilities, privileged containers, hostPath mounts, and security contexts not present in referenced templates.
- Review Argo Server memory/OOM events around large requests to `/api/v1/events/`.
- Inspect Kubernetes audit logs for Argo service accounts writing sync ConfigMaps outside expected operator workflows.
- Correlate SSO login errors or panics with namespace RBAC delegation rules.

## Durable controls

- Redact by construction: logging helpers should serialize explicit safe fields, not entire driver/client structs.
- Make policy final at the object that causes the side effect: pod admission, credential mount, ConfigMap write, and webhook parse paths all need local guards.
- Add negative regression tests for every field that can flow through template merges, not just the original exploit field.
- Require body-size caps before auth parsing and before app-layer buffering.
- Treat internal providers as API surfaces: every create/read/update/delete path needs authorization, audit events, and tenancy checks.

## Operator lesson

For orchestration platforms, trace from user-controlled YAML or HTTP to the Kubernetes object or secret-bearing client. If any merge, log, or provider write skips the final authorization/redaction step, assume tenants can turn it into lateral movement or credential theft.

## September 21 follow-up: the Strict/Secure allow-list fix was depth-one only, `ArtifactGC.PodSpecPatch` reaches the same pod-patch sink

[GHSA-48p8-g2fx-3wwm](https://github.com/advisories/GHSA-48p8-g2fx-3wwm) / [CVE-2026-54526](https://nvd.nist.gov/vuln/detail/CVE-2026-54526) (High; fixed **v4 4.0.6**, **v3.7.15**; re-surfaced on the updated feed 2026-09-21): the allow-list that fixed CVE-2026-31892 / GHSA-3775-99mw-8rp4 (the Strict/Secure template-reference bypass above) validates `WorkflowSpec` user overrides with **reflection over top-level fields only**. `ArtifactGC` is allow-listed wholesale (admins legitimately let users configure artifact garbage collection), and the struct behind it (`WorkflowLevelArtifactGC`) carries a `PodSpecPatch` string that flows **unmodified** into `util.ApplyPodSpecPatch` on the artifact-GC pod, the exact strategic-merge-patch primitive the original fix closed for `WorkflowSpec.PodSpecPatch`. Under `templateReferencing: Strict` or `Secure`, any referenced template with an **output artifact** (the common case) plus submitter-supplied `spec.artifactGC.strategy: OnWorkflowCompletion` gets an arbitrary pod spec patch onto the GC pod: attacker image + command, `privileged: true`, `hostPath: /` volume, `hostNetwork: true`, and the GC pod runs with `AutomountServiceAccountToken: true`, so the pod holds a service-account token by default. No validation sits between sanitize and sink; the fix's own regression test file covers only the top-level `PodSpecPatch` field.

### Durable axes

- **Depth-one allow-lists enforce nothing.** When a field is allow-listed "wholesale" by a reflection-based validator, every allow-listed field is really a *subschema*, enumerate its sub-fields and ask which ones are themselves patch/exec/file inputs. The bypass did not touch a single line of the patched code path; it re-entered the patched sink through an allow-listed neighbor.
- **Partial-fix differential hunting:** after any allow-list/sanitizer fix, list every *other* consumer of the same primitive (here `ApplyPodSpecPatch` has a second caller in `workflow/controller/artifact_gc.go`). The advisory itself proves the grep pattern: search the codebase for every call site of the patched sink helper, not just the patched field.
- **Test coverage is an attack map:** the fix's regression test (`merge_test.go`) exercised only `WorkflowSpec.PodSpecPatch`; untested sibling fields are the first places to probe.
- **Validation harness without a cluster:** the advisory ships self-contained Go unit tests against the shipped `workflow/util` package (`ValidateUserOverrides` + `SanitizeUserWorkflowSpec` + `ApplyPodSpecPatch` against a baseline pod built like the controller's), replayable gate-1/gate-2 evidence (`require.NoError(ValidateUserOverrides(...))` passing on a hostile spec is itself the finding) with zero live infrastructure.

### Authorized validation notes

- Fingerprint the controller: `kubectl get deploy workflow-controller -o yaml | grep -i templateReferencing`, then version-fingerprint the server (`argo version`). Only 4.0.0-4.0.5 / 3.x < 3.7.15 with Strict/Secure restrictions configured are in scope.
- In an approved lab cluster only, submit the shape above with an **inert** patch (e.g. an image pointing at your owned registry with `command: [sleep, "3600"]` and a marker env var) and inspect the created artifact-GC pod spec, never hostPath mounts, hostNetwork, or privileged flags on shared infrastructure.
- Evidence chain: submitted Workflow YAML → accepted-by-server confirmation → generated artifact-GC pod spec diffed against the hardened baseline. Pod-spec diff is the whole proof; no token capture or node access needed.
- Same audit question for any platform with a "user patch" or "user override" allow-list (Tekton, KubeVela, Argo CD app-of-apps, CI template engines): for each allow-listed override field, does any sub-field land on a pod-patch/exec sink, and does the validator walk it?

## October 9 follow-up: Argo CD **repo-server** RCE, SSH repository proxy URL is interpolated into a shell `ProxyCommand` (CVE-2026-55797)

[GHSA-j6cw-g6p4-7hch](https://github.com/advisories/GHSA-j6cw-g6p4-7hch) / [CVE-2026-55797](https://nvd.nist.gov/vuln/detail/CVE-2026-55797) (High 8.8; affects **v2.11.0 → v2.14.21 and v3.0-3.2 (unpatched, EOL)**; fixed v3.3.15 / 3.4.10 / 3.5.4 / 3.6.0-rc2; introduced by the 2024 SOCKS5-proxy-for-SSH feature commit): when Argo CD clones/fetches an **SSH** repository that has any proxy URL configured (`http`, `https`, or `socks5` set on an SSH repo all take this path), the repo-server builds a shell command embedding the proxy host/port into an SSH `ProxyCommand`. A proxy host containing shell metacharacters breaks out and executes **in the repo-server**, which holds every Git/Helm/OCI credential stored for it. Trigger surface: anyone who can create/update a repository or a **repository credential template**, including *project-scoped* repository permission, `argocd repo add --proxy`, or a declarative repository Secret. A credential-template proxy silently applies to **every matching SSH repository without its own credentials**. Execution fires on connection-test and later fetches.

### Durable axes

- **"Low-privilege" CI/CD permissions are RCE when config fields reach a shell.** Project-scoped `repos` create/update is routinely granted to app teams and bounty-safe paths; it lands the attacker inside a credential-bearing pod. On any GitOps/CI control plane, enumerate every free-text config field (proxy URL, SSH opts, extra args) and ask whether it is argv-passed or shell-interpolated, metacharacter breakout from a *legitimate feature field* is the oldest sink in the book and still lands in 2026.
- **Version fingerprint is tight and passive-observable:** SOCKS5-SSH-proxy support shipped in v2.11.0 and the fix is very recent → any Argo CD ≥ 2.11 below 3.3.15 with an SSH repository + proxy field set is exposed. From an authorized recon position: does the instance accept `repo add --proxy` semantics for SSH repos (UI/API field presence, version banner), no exploitation needed to scope.
- **Credential-template fan-out is a persistence/blast amplifier:** one poisoned template proxy re-arms on every matching repo fetch. In a lab instance you own, set an inert marker proxy value on a throwaway SSH repo, trigger a fetch (Refresh), and confirm command execution as the repo-server user; proof = marker file/exec output inside the pod, plus enumerating which mounted credentials become readable, never against a shared instance.
- **Sibling-audit rule:** the same fix class (stop passing host/port through a shell) applies to every connector builder, check Helm/OCI/Kustomize init containers in the repo-server for other string-interpolated command paths.

## October 15 22:1xZ follow-up: Argo CD sync-gate skip, PreDelete/PostDelete hooks are created with controller credentials at Application deletion, never through the AppProject check ([GHSA-fmxq-cgp8-87wp](https://github.com/advisories/GHSA-fmxq-cgp8-87wp) / CVE-2026-77459, critical, v2.10.0+, fixed 3.3.15/3.4.10/3.5.4)

The October 9 leg was repo-server *fetch-time* RCE; this leg is *deletion-time* policy escape. Argo CD validates an Application's sync against its AppProject (destination namespaces/servers, cluster-scoped and namespaced allow/deny lists, resource names), but PreDelete and PostDelete hooks skip that check entirely. When anyone deletes the Application, the controller creates the hooks **with application-controller credentials** on the destination cluster: a user who can push to the synced Git repo commits a hook whose kind/namespace/name the project would refuse on sync; the delete finalizer means the app sits Synced until deletion, and the moment it's deleted the attacker's cluster-scoped object (e.g. `ClusterRoleBinding`) is created. Fix bands fingerprint: PostDelete hooks shipped v2.10.0 (Dec 2023), PreDelete shipped v3.3.0 (Dec 2025), v2.9.x and earlier are immune, v3.2.x has only the PostDelete leg.

- **Lifecycle-verb gate-matrix rule (the core axis).** Gates are written for the happy-path verb (`sync`) and silently absent on the lifecycle verbs (delete, prune, GC, orphan, cascade). Enumerate the full verb matrix of any reconciliation engine and ask which verbs share the validation call site: sync passed the project check, PreSync/Sync/PostSync/SyncFail hooks *still* pass it, only the delete-phase hooks rode an ungated path added years later. Same family as this page's Sept 21 ArtifactGC leg (a GC field reaching the same pod-patch sink the sync gate was written around): deferred/secondary code paths added post-gate are where the escapes accumulate.
- **Attacker trigger latency is a feature of this class:** the payload sits inert in a legitimate repo as a hook manifest; *someone else's* deletion action is the detonator. For validation in a lab Argo CD you own: project-restrict a lab AppProject, push a denied-kind hook to a repo you control, sync (must be refused/never created), then delete the Application and observe whether the denied object appears with controller identity. Proof = one synthetic ClusterRoleBinding bound to a dummy SA; delete it immediately. Never against shared instances, the trigger is a destructive action on someone's live app.
- **Blast-radius read:** the hook's reach is bounded by the application-controller's cluster access, which in typical installs is broad. Once you hold a hook-creation primitive, the first post-exploitation step is dumping the controller SA's effective permissions (`kubectl auth can-i --list --as=system:serviceaccount:argocd:argocd-application-controller` in your own lab), that table is your impact section.
- **Same-product re-sweep fires again** (Oct 9 repo-server ProxyCommand cmdi + today's hook gate-skip, within a week): Argo CD holds two independently-reported waves this month, keep it on the standing GitOps re-sweep list alongside the June 17 Gitea and Sept 21 precedence-page products.

## November 26 15:31Z follow-up: artifact object KEYS containing ../ write anywhere in the executor pod; the bucket is the attacker's input channel (Argo Workflows, CVE-2026-137566 / [GHSA-g53g-36hm-3r74](https://github.com/advisories/GHSA-g53g-36hm-3r74), high, 3.0.0-3.7.18, 4.0.0-4.0.11, 4.1.0-4.1.3)

The S3, GCS, and Azure Blob artifact drivers resolve object keys containing `../` sequences during download and write outside the artifact directory **inside the executor pod**, achieving code execution for anyone who can write bucket objects or supply malicious artifact sources.

- **Durable rule: an object key is a path.** Object storage clients normalize nothing for you; every driver that joins a key onto a local destination must resolve-and-contain (basename reduction or prefix check after resolution, the MONAI fix shape from this wiki's Nov 20 leg). Differential-test the three cloud drivers independently: same workflow, three bucket backends, one `../`-keyed object each, because shared abstraction plus per-driver implementation means two fixed legs do not prove the third.
- **Trust-boundary read for GitOps assessments: the artifact bucket is an input channel to the executor pod.** If a teammate, a compromised CI job, or a public bucket anyone can write feeds artifacts, bucket-write permission equals executor-pod RCE without touching Argo API permissions at all. On authorized engagements inventory which buckets feed which workflows and who can write them (`s3:PutObject` holders, GCS IAM bindings, SAS/signed-URL expiry), then prove in your own lab: upload a key like `../../../tmp/marker` to your own bucket, run a workflow that artifacts from it, and confirm the marker lands outside the artifacts dir.
- **Version fingerprint**: all three major lines patched at the same moment (3.7.18/4.0.12/4.1.4, Nov 26), so any Argo Workflows banner below those carries the leg; combine with the Oct 9/15 Argo CD legs (ProxyCommand cmdi, hook gate-skip) to keep the Argo family on the standing re-sweep list.


## December 5 06:1xZ follow-up: Argo CD generateName-only hooks bypass name-scoped clusterResourceBlacklist ([GHSA-8cjj-59h7-3h94](https://github.com/advisories/GHSA-8cjj-59h7-3h94) / CVE-2026-145491, low, Argo CD through 3.6.4)

The October 15 hook leg (PreDelete/PostDelete hooks skip the AppProject check) is the sibling of this one: the hooks are created with controller credentials, but this leg is a *name-scoped* blacklist gap. Argo CD validates hook names against `clusterResourceBlacklist` globs via `validateSyncPermissions`, but a hook manifest with an **empty `metadata.name`** (a `generateName`-only hook) skips the glob match entirely and creates the denied cluster-scoped resource when the Application is deleted. The same deletion-time detonator as the Oct 15 leg, one gate layer deeper.

- **Empty-name hooks are a distinct gate-bypass shape.** A hook that omits `metadata.name` (or sets it to an empty string) never reaches the name-scoped glob check, so a project that blacklists `ClusterRoleBinding` by name still admits a `generateName`-only hook. Enumerate every hook field that the validator walks; an empty-string field is a validator-skip, not a validator-pass.
- **Same lifecycle verb, same detonator, different gate.** Oct 15: hooks skip the AppProject check entirely. Dec 5: hooks pass the AppProject check but skip the name-scoped blacklist. Both are deletion-time escapes; both are the same class (deferred/secondary path added post-gate).
- **Validation boundary:** lab Argo CD instance you own, project with a name-scoped `clusterResourceBlacklist`, push a hook with `generateName` only, delete the Application, observe the denied object. Proof = one synthetic cluster-scoped object with controller identity. Never against shared instances.
