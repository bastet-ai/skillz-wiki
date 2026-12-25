---
title: MongoDB Ops Manager wave (4 GHSAs): public backup API returns stored DB credentials and agent keys write cross-tenant
description: Ops Manager backup API credential disclosure to read-only roles, agent API key cross-tenant monitoring write, webhook template CPU DoS, and cross-project Performance Advisor read.
date: 2026-12-25
---

# MongoDB Ops Manager wave (4 GHSAs): backup API returns stored DB credentials, agent keys write cross-tenant

**Wave in one line:** four MongoDB Ops Manager GHSAs (21:30Z Dec 24 batch): a public administrative backup API returns backing-store connection credentials in cleartext to global read-only roles, an agent API key for any one project writes monitoring data into other projects and organizations, webhook alert templates run unbounded CPU/iterations, and Performance Advisor results leak cross-project.

**Primary sources:** [GHSA-w9wx-87c6-56cv](https://github.com/advisories/GHSA-w9wx-87c6-56cv), [GHSA-j46v-hxxq-f5xm](https://github.com/advisories/GHSA-j46v-hxxq-f5xm), [GHSA-4pxv-m3g4-379m](https://github.com/advisories/GHSA-4pxv-m3g4-379m), [GHSA-gq9w-7cw4-gqxm](https://github.com/advisories/GHSA-gq9w-7cw4-gqxm).

## 1. Public backup API credential disclosure (GHSA-w9wx-87c6-56cv)

The Ops Manager public administrative backup API may return backing-store connection credentials in API responses to users holding a global read-only role. Stored database usernames and passwords may appear in cleartext rather than masked. The backup API is therefore a credential oracle for any read-only role holder.

## 2. Agent API key cross-tenant write (GHSA-j46v-hxxq-f5xm)

The agent monitoring data ingestion component lacks an authorization check: a party holding a valid agent API key for any single project can write monitoring data into other projects and organizations it does not own, and can reactivate deactivated projects. Agent keys are scoped at issuance but not at the ingestion sink.

## 3. Webhook alert template CPU exhaustion (GHSA-4pxv-m3g4-379m)

Webhook alert templating does not limit CPU time, iterations, or output for user-supplied notification templates rendered server-side. A project-level Monitoring Admin (not a global administrator) can save a template that keeps server threads busy indefinitely, stopping alert delivery for all projects on the server.

## 4. Performance Advisor cross-project read (GHSA-gq9w-7cw4-gqxm)

The Performance Advisor component lacks an authorization check: an authenticated read-only user on one project can view stored Performance Advisor results belonging to another project, disclosing database names, index suggestions, and sample query information. The issue only applies when the Performance Advisor feedback setting (off by default) is enabled.

## Operator takeaways

- When a management API exposes backup or configuration objects, read-only roles may still receive stored credentials in responses; test backup/admin list endpoints with the lowest read role.
- API keys issued per-project must be re-scoped at every write sink, including ingestion components that accept data on behalf of agents.
- Template rendering endpoints (webhook bodies, notification templates, alert rules) are CPU-exhaustion sinks when the renderer lacks iteration/output limits; verify limits exist before allowing low-privilege template authors.
- Feature-gated components (feedback settings, advisor modules) can hold authorization checks that only become reachable when an admin enables the feature, so verify reachability in the target deployment config before reporting.
