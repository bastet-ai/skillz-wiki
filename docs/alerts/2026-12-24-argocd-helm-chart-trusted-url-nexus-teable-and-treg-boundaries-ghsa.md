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
