# Krayin CRM wave (2 GHSAs): public storage bypasses import download authentication

**Wave in one line:** Import source files and validation error reports can remain anonymously downloadable through a public storage alias even when their application download routes require login; an upgrade must also account for previously generated files.

## Sources and confidence

- [GHSA-85wj-fvgf-22xf / CVE-2026-162547](https://github.com/advisories/GHSA-85wj-fvgf-22xf) and [GHSA-f84q-vf2v-gqh5 / CVE-2026-162548](https://github.com/advisories/GHSA-f84q-vf2v-gqh5) describe overlapping import-file exposure, cite the same patch, and identify versions before 2.2.8. Do not count them as two independently demonstrated exploit paths.
- The [upstream patch 3cfa2f7](https://github.com/krayin/laravel-crm/commit/3cfa2f763563723469dd1cb7ab53e51b269139bc) changes file storage, naming, download handling and migration of existing artifacts. It was committed November 5, 2026. The [v2.2.8 release](https://github.com/krayin/laravel-crm/releases/tag/v2.2.8) was published November 6; the global advisory records were published December 30. Ingestion is not the patch date.
- [Import regression tests at the patch](https://github.com/krayin/laravel-crm/blob/3cfa2f763563723469dd1cb7ab53e51b269139bc/tests/Feature/Security/ImportFileExposureTest.php) cover private storage, authenticated downloads, source-versus-report selection and migration of legacy public files.

The source was inspected. The workflow below is proposed authorized validation, not a claim that a vulnerable CRM deployment was exercised.

## Operator value

A login redirect on the named download controller proves only that route's behavior. Importers, exporters, previewers and failed-job reports often create another serving path through a web-server alias, object-store URL or public filesystem disk. A predictable name improves discovery but is not the underlying authorization boundary: repeat the test with the exact known name of your own artifact before discussing guessing resistance.

The Krayin parent source stores uploads on Laravel's `public` disk using a timestamp and the original client filename. Error reports similarly use timestamp-derived names. The fixed source uses the `local` disk and randomized names for both. Whether a disk is actually private remains a deployment question, not a property proved by its label.

## Prerequisites and inputs

- An owned, disposable Krayin lab with an approved importer account, a separate clean HTTP client and a fixed-version comparison.
- Synthetic CSV rows containing unique marker strings, no customer records or real contact information.
- Exact source/report paths recorded from the lab filesystem or application metadata. Never enumerate timestamps or guess paths on an unrelated deployment.
- Read-only knowledge of disk roots and the web server's storage mapping. Do not change production symlinks or storage configuration.

## Canary workflow

1. **Establish the intended boundary.** Upload a synthetic CSV using the normal import UI. Include one harmless invalid row so validation produces an error report. Record the import ID, source path and report path separately. Verify the authenticated source download contains the source marker and the error-report download includes the validation column as well as the rejected-row marker.
2. **Test the named routes anonymously.** Replay the two recorded application download requests without cookies or authorization headers. Capture status and redirect location without following redirects. A login page returned as HTTP 200 is not file disclosure.
3. **Test the independent serving path.** For the exact canary paths only, request the configured public storage URL from a clean client. Record whether the source or report marker is returned without authentication. Do not infer protection from the controller result in step 2.
4. **Compare storage and name independently.** On the fixed lab, confirm both artifact classes are written to the private disk. Check that neither the original client filename nor a timestamp-only report name determines the new stored basename. Then repeat the anonymous exact-path test: randomization alone is not sufficient evidence of confinement.
5. **Exercise the historical cohort.** Before updating the disposable lab, create one legacy source and report. After the supported upgrade and migration, verify the same artifacts remain available through the intended authenticated routes but no longer through the former public URLs. Also create a fresh import after upgrading. Report historical and new artifacts as separate rows.
6. **Check lifecycle parity.** Replace the canary upload, rerun validation, then delete the disposable import through the UI. Check source and report paths separately after each action. Record orphaned files without reading unrelated artifacts. A fixed creation path does not establish update, regeneration or deletion parity.

For step 3, supply only the exact URL obtained from your owned canary:

```bash
# No cookie jar, no redirect following, and no URL discovery loop.
CANARY_URL='http://127.0.0.1:8080/storage/imports/EXACT_OWNED_CANARY.csv'
curl --silent --show-error --max-time 10 \
  --dump-header canary.headers --output canary.body "$CANARY_URL"
```

Keep the local origin, port and path aligned with the lab. Check the unique marker in `canary.body`; status alone does not prove the file was served.

## Patch details that shape the test

The fixed error-report action passes `error_file_path`, not `file_path`, to the download helper. This is an independent response-selection check: a working download button does not prove it returns the intended artifact.

The migration copies legacy import files from public to private storage, preserves relative paths and removes the public copy only after the destination exists. It explicitly returns when the configured roots are identical. Therefore, record actual roots and public URL behavior before interpreting an upgrade result. The source does not establish that every deployment has distinct, non-public roots, that a migration was run, or that an external cache discarded old content.

The same patch also changes upload-extension validation. This page establishes only the import-file disclosure workflow; do not infer script execution, stored XSS or unrelated authorization fixes from sharing a commit.

## Evidence and reporting

Use a small matrix:

| Artifact cohort | Serving path | Principal | Evidence |
| --- | --- | --- | --- |
| Fresh source and report | Application download | Approved importer / anonymous | Marker versus login or denial |
| Fresh source and report | Public storage alias | Anonymous | Marker presence, not just status |
| Pre-upgrade source and report | Former public URL | Anonymous after migration | Absence of marker and authenticated continuity |
| Replaced, regenerated or deleted canaries | Both paths | Approved importer / anonymous | Old/new path lifecycle results |

Record the build, import ID, artifact class, disk root, alias mapping, sanitized URL, status and marker result. Keep CSV bodies, credentials and session material out of public reports. A positive finding requires an anonymously returned owned marker or an independently proven authorization mismatch, not a version string, a predictable filename or a source comment alone.
