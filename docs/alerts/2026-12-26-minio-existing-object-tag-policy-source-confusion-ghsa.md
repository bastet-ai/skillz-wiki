# MinIO AIStor wave (2 GHSAs): request tags override stored-state authorization

The operator question is whether a policy evaluates existing object state or a caller's proposed state. These two advisories expose that distinction on read and tag-write paths. The workflow below is proposed lab validation, not a claim that a vulnerable server was exercised here.

## Confirmed scope

- **Read boundary:** CVE-2026-55813 / GHSA-4rc6-24hf-gc3r describes `X-Amz-Tagging` influencing `s3:ExistingObjectTag` decisions. Tagged versus untagged objects and the particular read operation matter. Early fixes left sibling operations or crafted-key variants exposed.
- **Write boundary:** CVE-2026-55821 / GHSA-5c4q-gv7c-295w describes `PutObjectTagging` evaluating existing-tag conditions from proposed tags instead of stored tags. Demonstrated impact is tag integrity, not automatically object-content disclosure.
- Both vendor advisories identify affected AIStor releases from `RELEASE.2022-10-02T19-29-29Z` to before `RELEASE.2026-08-07T18-34-35Z`. The June 6 fix was incomplete. Vendor public disclosure was October 22, 2026; December 27 UTC is GitHub ingestion, not initial disclosure.
- Exploitation requires a relevant conditional IAM grant, or an anonymous bucket-policy grant. This is not an unconditional unauthenticated bypass.

Sources: [MinIO MSA-2026-004](https://dl.min.io/security/advisories/MSA-2026-004), [MinIO MSA-2026-012](https://dl.min.io/security/advisories/MSA-2026-012), [read GHSA](https://github.com/advisories/GHSA-4rc6-24hf-gc3r), [write GHSA](https://github.com/advisories/GHSA-5c4q-gv7c-295w).

## Prerequisites and inputs

Use an owned disposable bucket, synthetic object bytes, an administrator fixture identity and a restricted test identity. Record exact release, policy JSON, object versions and initial tags. Obtain explicit permission before testing anonymous access. Keep production objects, retention settings and legal holds outside the fixture.

## Proposed replay matrix

1. Seed three marker objects: no tags, a nonmatching tag, and a matching tag. Give the restricted identity a narrowly scoped existing-tag condition. Keep the administrator's fixture credentials out of test requests.
2. Confirm the matching control succeeds and the other controls are denied without extra request metadata. If those controls fail, repair the fixture before interpreting a bypass.
3. Through a signing-capable lab client, compare otherwise identical read requests without and with caller-supplied tag metadata. Log only synthetic marker results. Do not infer success from status alone.
4. Repeat for the operation families actually enabled in the lab: object reads, metadata/tag reads, archive-member reads and copy-source reads. An ordinary `GetObject` result cannot establish sibling coverage. Copy only into a disposable destination.
5. Independently test tag writes: restore the initial stored tags before every case, vary proposed tags, then use the fixture administrator to verify actual persisted changes. Compare conditional allow and conditional deny policies separately.
6. Repeat against the vendor-fixed release with the same policies and fixtures. Preserve unsuccessful variants too. A failed simple-header case does not clear every historical crafted-key variant.

## Evidence and reporting

Capture release, principal, operation, stored tags before evaluation, proposed tags, expected decision, actual decision and marker-only readback. Separate read disclosure from unauthorized tag mutation. Any downstream access enabled by changed tags needs its own positive and negative controls.

The reusable reporting heuristic is **state provenance**: name the authoritative stored field, the caller-controlled substitute and the authorization decision joining them. Do not report a missing policy prerequisite as a product-wide bypass. Remove only the disposable fixture resources after evidence capture.
