# 2026-02-04, n8n OS command injection in Git node (GHSA-9g95-qf3f-ggrw)

**Product:** **n8n** (npm package: `n8n`)

**Impact (per advisory):** An **authenticated** user with permission to create/modify workflows may be able to achieve **OS command execution** (and/or arbitrary file read) on the n8n host via the **Git** node.

## Recommended actions
- **Patch/upgrade:**
  - Upgrade to **n8n 2.5.0** (for 2.x)
  - or **n8n 1.123.10** (for 1.x)
- **Immediate mitigation (if patching is delayed):**
  - Restrict workflow authoring to fully trusted users.
  - **Disable or restrict the Git node** if not essential.
- **Hardening:** run n8n in a locked-down container/VM (no privileged mode), with minimal filesystem mounts and tight egress controls.

## Detection / hunting ideas
- Investigate unusual child processes spawned by n8n (shells, `curl/wget`, package managers, compilers).
- Review workflow diffs for Git node usage that looks suspicious (unexpected arguments/URLs).

## References
- Advisory: <https://github.com/n8n-io/n8n/security/advisories/GHSA-9g95-qf3f-ggrw>
- GitHub advisory entry: <https://github.com/advisories/GHSA-9g95-qf3f-ggrw>
- Blocking nodes docs: <https://docs.n8n.io/hosting/securing/blocking-nodes/>

## 2026-12-05 follow-up: Git clone TOCTOU race (GHSA-g3r5-9h93-4j2c / CVE-2026-65598, high, n8n < 1.123.64 / 2.0.0-rc.0-2.29.8 / 2.30.0-2.30.1)

**Mechanism:** the Git node's `clone` operation validates the target path, then swaps the directory for a symlink before the clone runs. An authenticated user with workflow-authoring permission bypasses the path restriction, plants a crafted repository in the community node directory, and n8n loads it as a custom node on the next restart. Nodes execute JavaScript, so this yields arbitrary code execution on the server.

**Operator notes:**
- Distinct from the 2026-02-04 command-injection leg (GHSA-9g95-qf3f-ggrw): that is a shell-argument injection in the Git node; this is a validate-then-use race on the clone target path.
- Authenticated-user scope, not unauthenticated; requires the Git node enabled and workflow-authoring rights.
- Mitigation: upgrade to n8n 1.123.64+ / 2.29.8+ / 2.30.1+; or disable the Git node via `NODES_EXCLUDE=n8n-nodes-base.git`; restrict egress so the clone target is not attacker-controlled.
- Hunting: watch for unusual child processes spawned by n8n (shells, `git`, compilers) and for unexpected community-node directories appearing in the n8n install tree.

**References:** <https://github.com/advisories/GHSA-g3r5-9h93-4j2c>
