# Taskosaur wave (2 GHSAs): integration selectors cross tenant boundaries

**Wave in one line:** a caller's organization can satisfy a guard for another tenant's integration, while a globally matched Jira issue ID can move a task across projects.

This is a primary-source-reviewed workflow for authorized testing, not a claim of local exploit reproduction. Both upstream advisories identify versions through `0.1.3` as affected and `0.1.4` as patched. Use disposable tenants, synthetic tasks, fake integration credentials, and mocked Jira/Trello services.

## Inputs and boundaries

- Two isolated organizations, A and B, with separate normal users and known fixture project/workspace IDs.
- A synthetic task and comment owned by B, plus an unrelated negative-control task.
- Two mock Jira sites with deliberately overlapping issue IDs. Do not connect customer integrations.
- A pre-fix lab deployment and a separate patched negative control. Record the exact build and database migrations.
- A denied outbound connector sink for authorization tests; allow only owned mock services during sync tests.

## 1. A higher-level selector wins over the resource's actual scope

[CVE-2026-160022 / GHSA-r78j-65pw-gghx](https://github.com/advisories/GHSA-r78j-65pw-gghx) references the [upstream RolesGuard advisory](https://github.com/Taskosaur/Taskosaur/security/advisories/GHSA-29c7-fmfw-v3v3). Without explicit scope metadata, the guard infers scope from request fields and prefers `organizationId` to workspace/project selectors. Integration handlers then operate on a different resource. Changing body/query/path merge order alone does not address a differently named selector winning the inference.

### Proposed canary comparison

Use a mocked connector and hold A's session and B's synthetic resource constant:

| Variant | Expected secure result | Evidence to record |
| --- | --- | --- |
| A requests its own integration | Allowed | Guard scope and connector target agree |
| A requests B's integration without an extra selector | Denied | No connector call |
| Same request with A's organization selector | Denied | Selected scope, resolved resource owner, attempted sink |
| Same variant on patched deployment | Denied | No connector call and unchanged fixture state |

Start with a read/status operation. Do not invoke import, disconnect, deletion, or credential-bearing upstream requests merely to prove that a guard selected the wrong scope. Exercise mutations only through denied sinks.

**Reusable heuristic:** enumerate different field names for organization, workspace, project, and resource scope. Same-name precedence tests do not cover cross-type scope confusion.

## 2. An external identifier is not a global ownership key

[CVE-2026-160021 / GHSA-3769-hr3p-9f6h](https://github.com/advisories/GHSA-3769-hr3p-9f6h) references the [upstream Jira sync advisory](https://github.com/Taskosaur/Taskosaur/security/advisories/GHSA-584c-cjmv-mg24). Sync searches tasks globally by `jiraIssueId`, although those IDs are site-local, and can reassign a matching task to the syncing project. The advisory also identifies a table-wide uniqueness constraint, so inspecting only the lookup is insufficient.

### Proposed synthetic replay

1. Import B's marker issue from mock site B and add a synthetic comment. Confirm A cannot read the resulting task.
2. Configure A's project against mock site A with the same issue ID but a different marker title. Seed a second nonmatching issue as a control.
3. In the disposable lab only, run the ordinary sync flow. Capture task ownership, project binding, marker visibility, and row counts before and after.
4. Repeat against the patched deployment, including a fresh database with its migrations applied. Compare both lookup scoping and duplicate-ID storage behavior.
5. Stop after marker evidence. Restore fixtures; do not move retained business records or collect real descriptions/comments.

**Reusable heuristic:** for importers and reconciliation jobs, test the composite namespace: provider instance, integration, tenant, and external ID. An authenticated user's legitimate sync can still select somebody else's row.

## Reporting and source checks

Record session principal, submitted selectors, guard-selected scope, resource owner, database predicates, connector destination, and persisted marker state. Separate source-confirmed behavior, attempted sink access, and observed lab effects. These tests are independent; neither requires chaining the other vulnerability.

Primary fix references: [RolesGuard scope binding](https://github.com/Taskosaur/Taskosaur/commit/cf365335812e8622bb5694674127093a49a8b3a2) and [Jira sync isolation](https://github.com/Taskosaur/Taskosaur/commit/6caf15eb401d623576cda66e12c6cb55810d59e2). Check the deployed code and schema rather than treating a version string alone as proof.
