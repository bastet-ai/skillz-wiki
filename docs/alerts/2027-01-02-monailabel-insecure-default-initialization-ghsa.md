# MONAI Label wave (1 GHSA): server binds all interfaces with auth disabled by default

**Wave in one line:** `start_server` listens on every interface while `MONAI_LABEL_AUTH_ENABLE` defaults to false, so an unauthenticated network caller can read, modify, and administer studies through datastore endpoints.

## Confirmed boundary and prerequisites

[GHSA-8jx5-mf4x-4gxm / CVE-2026-163527](https://github.com/advisories/GHSA-8jx5-mf4x-4gxm) covers MONAI Label 0.1.0 before 0.8.9, classified critical (CWE-1188).

Per the upstream advisory, the server binds to all interfaces while `MONAI_LABEL_AUTH_ENABLE` defaults to false. Attackers with network access can read and modify studies, images, and labels through datastore endpoints and invoke administrative API operations. No authentication token is required on any of these routes.

## Operator workflow

1. **Inventory.** Check for MONAI Label deployments reachable from non-loopback networks, including lab and demo servers that were never meant to be network-exposed.
2. **Confirm the bind.** Record the process listen address and the value of `MONAI_LABEL_AUTH_ENABLE`. A `0.0.0.0` bind with the default false is the finding, not just the version match.
3. **Probe read access.** Issue an unauthenticated GET against a study or image datastore endpoint and record whether data is returned.
4. **Probe a write.** Create or modify a label or study entry without credentials and verify the change persisted.
5. **Bound impact.** Confirm whether administrative API operations are reachable without credentials, and enumerate what they control (users, segmentation jobs, model endpoints).
6. **Remediation check.** Verify the fixed version and that enabling auth does not break the intended workflow.

## Evidence to retain

- Listen address and `MONAI_LABEL_AUTH_ENABLE` value from the process environment.
- Unauthenticated read and write responses with timestamps.
- List of administrative operations reachable without credentials.

**Reusable reporting heuristic:** a default-off auth flag combined with an all-interfaces bind is two independent failures; score and report them separately so the fix cannot silently address only one.
