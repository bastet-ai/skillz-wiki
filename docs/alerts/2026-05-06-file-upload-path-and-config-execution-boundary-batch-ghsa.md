# File upload, path, and config-execution boundary batch

**Signal:** GitHub Security Advisories REST fallback surfaced a **2026-05-06** cluster where file names, upload types, project paths, and configuration values crossed into filesystem writes or command execution.

## Advisories covered

- **Cockpit dangerous upload, path traversal, and RCE batch**, [GHSA-j2rx-4jg9-79mw](https://github.com/advisories/GHSA-j2rx-4jg9-79mw), [GHSA-p46p-7pmj-m34f](https://github.com/advisories/GHSA-p46p-7pmj-m34f), [GHSA-fm6c-rhcf-7439](https://github.com/advisories/GHSA-fm6c-rhcf-7439): upload and traversal boundaries could reach dangerous server-side effects.
- **mcpo-simple-server path traversal**, [GHSA-3jmq-qhg3-f58j](https://github.com/advisories/GHSA-3jmq-qhg3-f58j): path input could escape the intended file root.
- **Grav Form Plugin anonymous content overwrite**, [GHSA-w4rc-p66m-x6qq](https://github.com/advisories/GHSA-w4rc-p66m-x6qq): uploaded filenames could overwrite page content.
- **Jenkins Credentials Binding Plugin path traversal**, [GHSA-p2rf-wpxj-mx2g](https://github.com/advisories/GHSA-p2rf-wpxj-mx2g): credential-binding paths needed strict containment.
- **Dolibarr configuration-triggered command injection**, [GHSA-w5j3-8fcr-h87w](https://github.com/advisories/GHSA-w5j3-8fcr-h87w): `MAIN_ODT_AS_PDF` configuration could become an OS command execution path.

## Why this is durable

Upload handlers and admin configuration both look like data-entry features, but they frequently become write primitives or execution primitives. The invariant is simple: user-controlled names, paths, and command-like configuration must never be interpreted in a more privileged filesystem or shell context.

## Immediate triage

1. Patch affected applications and plugins; prioritize internet-facing admin consoles and file-upload workflows.
2. Inventory writable upload roots and verify generated storage names are server-owned, random, and extension allowlisted.
3. Test path inputs with encoded separators, absolute paths, symlink targets, Windows drive prefixes, and archive-style traversal.
4. Review configuration fields that select binaries, converters, templates, or shell fragments; replace free-form command values with allowlisted modes.
5. Hunt for unexpected writes under content roots, plugin directories, build workspaces, credential-binding workspaces, and document-conversion temp paths.

## Durable controls

- Canonicalize and re-check the final path after joins, symlink resolution, archive extraction, and temporary-file moves.
- Store uploads outside executable/content-served roots unless a separate publication step sanitizes and copies immutable artifacts.
- Treat admin-set command paths as privileged code deployment and require explicit allowlists, audit logs, and rollback.
- Run converters and upload processors in least-privilege sandboxes with no access to application secrets.

## December 4 03:1xZ follow-up: Jirafeau async upload workflow writes outside the intended VAR_ASYNC directory (CVE-2026-144503 / [GHSA-gq3v-7583-5qcx](https://github.com/advisories/GHSA-gq3v-7583-5qcx), medium, Jirafeau 4.7.1)

Jirafeau 4.7.1 allows an unauthenticated attacker to abuse the asynchronous upload workflow to write attacker-controlled data outside the intended VAR_ASYNC directory and finalize it as a real Jirafeau file/link object. The resulting public link is immediately considered expired because of degraded metadata. The administrative cleanup skips it because the link has an empty time value. The fix validates upload references and the corresponding files before opening. The fix also invalidates an empty time value stored in a reference and marks it for deletion.

Operator rules:

1. **Async upload workflows are a standing write primitive.** The advisory's primitive is an upload that writes outside the intended directory and finalizes as a real file/link object; the cleanup skips it because the link has an empty time value. Battery: upload a synthetic file with a traversal-bearing filename, trigger the async workflow, and confirm the file lands outside the intended directory.
2. **The cleanup skip is the tell.** The advisory's primitive is a cleanup that skips the file because the link has an empty time value; the fix invalidates the empty time value and marks the file for deletion. Grep for cleanup/expiry logic in async upload workflows and ask what the empty-time-value branch does.
3. **The precondition is the async workflow.** The advisory's primitive is an async upload workflow; the fix validates upload references and the corresponding files before opening. On authorized engagements, enumerate which async upload workflows are in scope and which cleanup logic they run.
4. Validation: lab Jirafeau instance, synthetic traversal-bearing filenames, no production data.

## December 6 follow-up: Tbed multipart upload filename traversal, unauthenticated overwrite/delete ([CVE-2026-145831 / GHSA-95wc-x3gv-f7mx](https://github.com/advisories/GHSA-95wc-x3gv-f7mx), high, Tbed through 20240319)

Tbed's `SetFiles.changeFile_new` accepts crafted multipart filenames with `../` sequences in the filename and a matching `usersOrigin` header, allowing unauthenticated attackers to overwrite and delete files writable by the application. The primitive is an upload that writes outside the intended directory and finalizes as a real file/link object; the cleanup skip is the tell.

Operator rules:

1. **Multipart filename is attacker data.** The advisory's primitive is an upload that writes outside the intended directory and finalizes as a real file/link object; the cleanup skips it because the link has an empty time value. Battery: upload a synthetic file with a traversal-bearing filename, trigger the async workflow, and confirm the file lands outside the intended directory.
2. **The cleanup skip is the tell.** The advisory's primitive is a cleanup that skips the file because the link has an empty time value; the fix invalidates the empty time value and marks the file for deletion. Grep for cleanup/expiry logic in async upload workflows and ask what the empty-time-value branch does.
3. **The precondition is the async workflow.** The advisory's primitive is an async upload workflow; the fix validates upload references and the corresponding files before opening. On authorized engagements, enumerate which async upload workflows are in scope and which cleanup logic they run.
4. Validation: lab Tbed instance, synthetic traversal-bearing filenames, no production data.

## December 7 follow-up: EverOS knowledge document upload filename traversal (CVE-2026-115875 / [GHSA-grm3-hcqf-hm28](https://github.com/advisories/GHSA-grm3-hcqf-hm28), high, EverOS <= 1.1.3 / 1.2.0, fixed 1.1.4 and 1.2.1)

EverOS builds the storage path for the original uploaded file from the client-supplied filename without validation. A filename containing `..` or an absolute path places the uploaded bytes outside the document directory, anywhere the server process can write. Affected routes: `POST /knowledge/documents` and `PUT /knowledge/documents/{doc_id}` on whichever API prefix the release serves (`/api/v1` in all affected versions, `/api/v2` additionally from 1.2.0). The fix reduces the filename to a safe basename and verifies the resolved target stays inside the document's `_original/` directory before any filesystem write; the read path that reconstructs the stored filename is validated the same way.

Operator rules:

1. **Upload filenames are attacker data.** The advisory's primitive is a filename-derived storage path; the fix reduces the filename to a safe basename and verifies the resolved target stays inside the document's `_original/` directory before any filesystem write. Battery: upload a synthetic file with a traversal-bearing filename (`../canary.txt`, absolute path), confirm the file lands outside the document directory.
2. **Version-band fingerprinting matters.** The fix first shipped in 1.1.4; 1.2.0 was built without it and reintroduced the issue, so "everything before 1.2.1" is wrong. Check the exact version band, not just the major.
3. **The read path is the second sink.** The fix validates the read path that reconstructs the stored filename the same way; grep for the read-side filename reconstruction and ask what it does with a traversal-bearing stored name.
4. Validation: lab EverOS instance, synthetic traversal-bearing filenames, no production data.

## December 8 follow-up: Stormkit `redirectsFile`/`headersFile` path traversal (CVE-2026-146835 / [GHSA-7x2q-475r-7vxc](https://github.com/advisories/GHSA-7x2q-475r-7vxc), medium, Stormkit < 2026.12.07.1)

Stormkit before 2026.12.07.1 lets an authenticated app owner set `..` segments in `redirectsFile` or `headersFile`, and the deployment manifest parses the referenced file contents server-side. The attacker deploys a zip archive via `POST /app/deploy`; the parsed file contents are returned in the deployment manifest, exposing files like `/etc/hosts` and revealing file existence. The primitive is a deployment-manifest file read driven by a config field, not a direct upload path.

Operator rules extending this page's file-upload and config-execution arm:

1. **Deployment manifests are file-read sinks.** The advisory's primitive is a config field (`redirectsFile`, `headersFile`) that names a file the server parses and returns in the deployment manifest. Battery: set `redirectsFile` or `headersFile` to a traversal-bearing path (`../../etc/hosts`, absolute path), deploy a zip archive via `POST /app/deploy`, and confirm the file contents appear in the manifest. The positive is the file contents in the response.
2. **The deployment manifest is a file-read oracle.** The advisory's primitive is a deployment manifest that returns parsed file contents; the fix validates the path before reading. Grep for deployment-manifest file reads and ask what the config field names; the positive is file contents in the response.
3. **Version-band fingerprinting.** The fix shipped in 2026.12.07.1; check the exact version band, not just the major.
4. Validation: lab Stormkit instance, synthetic traversal-bearing paths, no production data.
