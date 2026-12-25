# Argo CD, Nexus, Teable, and treg wave: trusted-content URLs and non-obvious authz surfaces (4 GHSAs)

**Signal:** GitHub Security Advisories REST fallback surfaced four advisories on **2026-12-24**. The durable pattern is an authorization or scheme check that exists on the primary surface but not on a sibling surface that reaches the same sink.

## Argo CD stored XSS through chart-repository `home` URL

**Argo CD 2.8.0 before 3.4.15, 3.5.0 before 3.5.9 and 3.6.0 before 3.6.3** opens the Chart.yaml `home` URL in the web UI without scheme validation. Attackers controlling an allowed Helm chart repository can set `home` to a `javascript:` URL, so clicking the chart link runs script calling the Argo CD API with the victim's permissions.

**Operator workflow:** for any UI that renders links from third-party or tenant-supplied config, verify the scheme allowlist at the render sink, not at ingestion. Test `javascript:`, `data:`, and protocol-relative values in every free-text URL field (home, docs, repo, support) that the UI turns into an anchor. References: <https://github.com/advisories/GHSA-3gr4-4fmx-q852>, CVE-2026-159537.

## treg argument injection through allow-listed CLI subcommands

**treg (tools-registry) 0.1.0 before 0.28.0** `run_tool_server()` allows authenticated org members to execute commands by bypassing catalog deny patterns: an allow-listed CLI that itself accepts subcommands (for example `doppler run`) can launch arbitrary programs as the treg server user.

**Operator workflow:** when an allowlist matches on tool or binary name, test whether the allowed tool can spawn children (subcommands, `--cmd`, `run`, `exec` flags). Deny-pattern lists that match only the top-level invocation are bypassable by any allowed wrapper. References: <https://github.com/advisories/GHSA-rx3j-jrp4-84pm>, CVE-2026-159510.

## Nexus Repository OrientDB key-driven authz bypass

**Sonatype Nexus Repository 3.18.0 through 3.70.5** using the OrientDB database allows an authenticated user (including anonymous when enabled) to read metadata of components and assets in repositories they are not authorized to access, via a user-controlled key in the REST API.

**Operator workflow:** on artifact repositories, test read access with keys, IDs, and qualifiers copied from a repository you can access, pointed at repositories you cannot. Database-backed authz that joins on a client-supplied key often skips the permission predicate. Fixed in 3.71.0. References: <https://github.com/advisories/GHSA-m8jg-7xm4-ffpm>, CVE-2026-154865.

## Teable snapshot endpoint checks only the shared view

**Teable before 2026-12-08T14-03-22Z.4257** `ShareSocketService.validRecordSnapshotPermission()` checks record ids only against the shared view filter. Unauthenticated attackers with a publicly shared link field can POST out-of-scope record ids to the snapshot-bulk endpoint to read link-visible fields of restricted linked-table records.

**Operator workflow:** shared or public link surfaces must re-derive the object scope server-side from the share, not from client-supplied ids. Test every bulk or batch endpoint behind a share with ids from outside the shared scope. References: <https://github.com/advisories/GHSA-pwfq-2f2r-qxgj>, CVE-2026-159505.

## Cross-cutting rule

In each case the check was present somewhere in the codebase and absent at the exact sink being exercised. Inventory every path that reaches the sink (render, run, query, bulk endpoint) and test each one independently; a fix on one path is not evidence for the others.

## Argo CD follow-up wave: ApplicationSet annotation leak, SCM allowlist gap, symlink override, pprof

A second same-day Argo CD batch (21:31Z) adds four boundaries on the same product, all following the sibling-surface pattern above.

### ApplicationSet cluster-generator annotation credential leak (critical)

**Argo CD 2.4.0 and later 2.x, 3.x before 3.3.19, 3.4.x before 3.4.13, 3.5.x before 3.5.7, and 3.6.0 pre-releases** passes the `kubectl.kubernetes.io/last-applied-configuration` annotation of cluster Secrets to ApplicationSet cluster-generator templates as a parameter. A user who can create or update ApplicationSets and read generated Applications can copy the annotation into a field such as `spec.info` to obtain registered clusters' credentials. **Operator workflow:** when a generator or templating engine receives annotations or labels from one object and emits them into another, test whether the emitted sink is readable by a lower-privilege principal than the source object. Annotations are metadata, not authorization. References: <https://github.com/advisories/GHSA-3c6w-hp24-5rj8>, CVE-2026-159579.

### SCM-provider allowlist not enforced for Bitbucket Cloud and Azure DevOps (critical)

**Argo CD 2.8.0 before 2.10.0** fails to enforce `--allowed-scm-providers` for Bitbucket Cloud and Azure DevOps pull request generators. Non-admin users who can manage ApplicationSets can point generators at attacker-controlled hosts with a `tokenRef` to leak secrets such as `argocd-secret` and mint admin tokens. **Operator workflow:** allowlists that are enforced per-provider often have per-provider gaps; test every provider the control claims to cover, not only the default one. A `tokenRef` that resolves to a high-privilege secret turns a generator misconfiguration into credential theft. References: <https://github.com/advisories/GHSA-jfpf-88x7-w2c4>, CVE-2026-159580.

### repo-server symlink resolution on parameter override files

**Argo CD 1.8.0 before 2.5.0** reads `.argocd-source.yaml` and `.argocd-source-<app-name>.yaml` without checking whether they are symlinks pointing outside the repository; a symlink to another repository's checkout merges its values into the Application's parameters, visible to anyone who can view the Application. **Operator workflow:** when a tool reads a well-known filename from a repository, test a symlink variant of that filename pointing at a sibling checkout. Link resolution is a path-confinement check that must run before the read, not after. References: <https://github.com/advisories/GHSA-xq33-fv52-j3mh>, CVE-2026-159582.

### Unauthenticated pprof on metrics ports

**Argo CD 2.2.0 before 2.13.0** exposes unauthenticated Go pprof endpoints under `/debug/pprof/` on the application controller and API server metrics ports; in-cluster attackers can download CPU and heap profiles containing sensitive runtime data. **Operator workflow:** enumerate every port the process binds, not just the main one; metrics and debug ports frequently skip the auth middleware that guards the primary surface. Grep for `pprof`, `expvar`, and `runtime` registrations in the source or binary strings. References: <https://github.com/advisories/GHSA-wmxq-v7wf-99hq>, CVE-2026-159578.

## December 25 fold: Argo Workflows expression DNS exfil and cron controller namespace-blind UID match

Argo Workflows 4.0.0 before 4.0.17 and 4.1.0 before 4.1.8 exposes `sprig.getHostByName` in workflow expressions, so users who can create Workflows, WorkflowTemplates, CronWorkflows, or WorkflowEventBindings can embed it in template tags, retryStrategy, hooks, valueFrom, labelsFrom, or event binding expressions to resolve internal host names and exfiltrate data via DNS. Operator workflow: inventory every function the expression engine exposes to workflow authors and classify each as pure, network, or filesystem; `getHostByName` turns expression authoring into a DNS resolver oracle and exfil channel. References: <https://github.com/advisories/GHSA-7m4w-gwm9-9g5r>.

The cron controller matches Workflows to a parent CronWorkflow by owner-reference UID without checking the namespace, then acts on them by name. A user who can create Workflows can forge an owner reference to another namespace's CronWorkflow to delete or terminate Workflows there, purge run history, or block scheduled runs when the controller manages multiple namespaces. UID-only identity matching without namespace scope is the same class as cross-tenant resource confusion in Kubernetes controllers. References: <https://github.com/advisories/GHSA-vjr4-rhqv-jc2x>.

*(GHSA-7mgp-2442-q6rm / CVE-2026-159581, a Helm repository dependency-build break, was not promoted: availability/nuisance impact without an authorization or data-boundary crossing.)*
