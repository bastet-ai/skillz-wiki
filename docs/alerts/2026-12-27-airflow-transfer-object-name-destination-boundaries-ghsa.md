# Airflow wave (2 GHSAs): source object names escape transfer destinations

**Wave in one line:** Bucket writers can influence where privileged transfer operators write: Azure blob-prefix confinement and Samba path validation disagree with downstream path interpretation.

This is an authorized assessment workflow for Airflow pipelines, not a claim that every bucket upload reaches a vulnerable task. Inventory source-writer permissions, the selected operator, its name transformations, and the destination connection's authority before proposing impact.

## Findings and prerequisites

| Operator boundary | Advisory | Evidence-backed scope |
| --- | --- | --- |
| GCS/S3 object name to Azure blob destination | [GHSA-6hgp-296c-q35x](https://github.com/advisories/GHSA-6hgp-296c-q35x), CVE-2026-149385 | Source-controlled names with parent segments can escape `blob_prefix`, including into another container writable by the Azure connection. Advisory identifies provider 15.6.0 as the fix. |
| GCS object name to Samba destination | [GHSA-qvv8-qjpj-8m9q](https://github.com/advisories/GHSA-qvv8-qjpj-8m9q), CVE-2026-149384 | Earlier CVE-2026-49818 fix missed backslash separators. Advisory identifies Samba provider 4.15.0 as the follow-up fix; installing 4.12.6 alone is not sufficient evidence of closure. |

Required access is the ability to create names in a source bucket that an affected task actually selects. A source-bucket foothold is distinct from DAG-edit or Airflow-administrator privileges. Record destination permissions separately; a configured prefix is not an Azure RBAC boundary.

The [Azure fix](https://github.com/apache/airflow/pull/78260) and [Samba fix](https://github.com/apache/airflow/pull/78271) merged on December 17, 2026. Global GHSA ingestion was December 27, 2026. Do not describe ingestion time as the patch date. The global entries have no structured package ranges; do not invent a first affected version.

## Recon: map the complete name pipeline

Run inventory commands inside the approved worker image or its disposable clone, not against an unrelated controller environment:

```bash
python -m pip show apache-airflow-providers-microsoft-azure apache-airflow-providers-samba
```

Review authorized DAG source for these classes and fields:

- `GCSToAzureBlobStorageOperator`, `S3ToAzureBlobStorageOperator`, `GCSToSambaOperator`.
- Source bucket, listing prefix or wildcard, and who can create selected object names.
- `blob_prefix`, `destination_path`, `keep_directory_structure`, and `flatten_structure`.
- Explicit `blob_name`, replace behavior, and whether the relevant task reaches a copy sink.

Build one record per path:

```text
source principal -> listed object name -> transformation -> checked name
                 -> backend-normalized destination -> connection authority
```

Operator names or installed versions establish leads, not exploitability. A key excluded by the listing prefix never reaches the transfer. A normalized path string alone does not establish that a cloud service accepted an outside-prefix write.

## Why the two boundaries differ

**Azure:** The [merged helper](https://github.com/apache/airflow/blob/9d620d99ec5f2c899697dec733fc6f6ec47c9d2d/providers/microsoft/azure/src/airflow/providers/microsoft/azure/utils.py) checks the destination against the configured prefix and rejects dot segments, treating backslashes as separators for that check. Review the final name, not just the original key: absolute names can discard the prefix during joining, and GCS directory transformations affect the checked result. The S3 fix deliberately excludes explicitly supplied `blob_name` from this derived-name validation. Treat that branch as a separate caller-control question, not a demonstrated bypass of the published fix.

**Samba:** The [merged resolver](https://github.com/apache/airflow/blob/eff8f69ca1382843cdc0d49c6913495d0e37781a/providers/samba/src/airflow/providers/samba/transfers/gcs_to_samba.py) converts backslashes before resolving and checking path components. POSIX normalization previously left backslashes literal while the SMB client interpreted them as separators. Listing still uses the original prefix; wildcard-relative destination calculation uses its normalized form. Compare both stages instead of assuming the same string grammar governs listing and writes.

## Canary-only validation workflow

Use an isolated Airflow clone, fake hook recorders first, and disposable storage only if the engagement explicitly permits a live transfer. Never point these checks at production shares, customer containers, scheduler configuration, DAG directories, credentials, or existing files.

1. **Establish the positive control.** Select a unique ordinary marker object and confirm the task would copy it under the intended destination. If the task does not select it, repair the fixture before interpreting negative results.
2. **Replace sinks with recorders.** Record GCS/S3 listing and retrieval, Azure `load_file`, and Samba `makedirs`/`push_from_local`. Deny real network and file-write sinks. Keep recorders outside user-controlled hook configuration.
3. **Vary one name dimension per run.** Use forward-slash parents, backslash parents, mixed separators, leading separators, and a sibling-prefix name. Include harmless names containing dots without dot segments as negative controls.
4. **Exercise transformation branches.** Compare preserved versus flattened directory structure and literal versus wildcard selection. For Samba, include backslashes within the wildcard prefix and immediately before `*`. For Azure, compare derived destinations with explicitly supplied names without conflating their trust assumptions.
5. **Compare the original fix and follow-up.** In Samba, distinguish the older slash-only containment fix from the backslash-aware resolver. Keep the same synthetic list results and configuration across builds.
6. **Require a sink-level result.** A rejection should happen before the denied write recorder is called. An accepted outside-target argument is stronger evidence than a helper-only decision, but still not proof of a successful backend write.
7. **If live proof is approved, stop at a marker.** Use fresh, empty destination resources and uniquely named marker content. Record the actual backend object/path and which test identity owns it. Never overwrite an existing object or use executable content.

Suggested decision table:

| Case | What to distinguish |
| --- | --- |
| Ordinary child name | Legitimate copy reaches the intended recorder |
| Parent segments using `/` | Original containment coverage |
| Parent segments using `\` | POSIX-versus-SMB interpretation |
| Mixed separators | Partial normalization |
| Absolute name | Join discards the configured prefix |
| Sibling-prefix name | String prefix versus path-component containment |
| Wildcard plus directory transformation | Listing selection versus final destination |
| In-root name containing `..` as part of a filename | Dot substring versus parent segment |

These are proposed lab replays, not completed transfer exploits. Our local check extracted the exact merged Azure validator and Samba resolver from their source files and exercised them without importing Airflow. Ordinary child controls passed, traversal controls raised `ValueError`, and the earlier POSIX-style containment expression accepted a literal-backslash parent string. This confirms helper behavior only: no cloud request, SMB write, vulnerable Airflow service, or outside-root file operation was executed.

## Reporting and reusable heuristic

Capture provider version, DAG/operator configuration, source-list membership, exact synthetic key bytes, transformed destination, sink-call decision, destination principal, and patched negative control. Redact connection strings and storage tokens. Keep “candidate destination,” “write attempted,” and “marker observed at backend” as separate evidence levels.

The durable bug-hunting rule is **source names become destination authority when a privileged copy pipeline changes path grammars**. Apply it to migration tools, backup restores, object synchronization, and cross-cloud ETL. A prefix validated under one parser is not confinement under the next.

Additional primary references: [Azure provider changelog](https://github.com/apache/airflow/blob/main/providers/microsoft/azure/docs/changelog.rst), [Samba provider changelog](https://github.com/apache/airflow/blob/main/providers/samba/docs/changelog.rst), [Apache Azure advisory](https://lists.apache.org/thread/w760kk38rfrxz4zlw21g27hxxlbl45zk), and [Apache Samba advisory](https://lists.apache.org/thread/on03tqqwghmlgo0kdv0hqw90jsfclxqr). Mailing-list links are source references; this run directly reviewed the GitHub advisory records, upstream patches, merged helper source, and changelogs.
