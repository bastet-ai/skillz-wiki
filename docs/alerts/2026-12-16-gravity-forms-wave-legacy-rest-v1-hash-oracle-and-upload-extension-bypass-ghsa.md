---
title: "Gravity Forms wave (1 GHSA): legacy REST v1 hash oracle and upload extension bypass"
---

# Gravity Forms wave (1 GHSA): legacy REST v1 hash oracle and upload extension bypass

**Wave in one line:** Gravity Forms through 3.2.2 chains a legacy REST API v1 key derivation that accepts auto-generated default keys, an unauthenticated admin-ajax `wp_hash()` oracle reachable from any public form's `gform_ajax_submission` nonce, and missing path canonicalization in `copy_post_image` that permits extension bypass and directory traversal. The result is unauthenticated arbitrary file upload to remote code execution on sites that enabled the legacy v1 REST API with default keys and embed a Gravity Form publicly.

Source: [GHSA-pr9j-69x9-j9h2 / CVE-2026-121566](https://github.com/advisories/GHSA-pr9j-69x9-j9h2) (critical 9.8, CWE-434, Gravity Forms through 3.2.2, fixed 3.2.3 and also addressed in 3.3.0). Wordfence Intelligence title: "Gravity Forms <= 3.2.2 - Unauthenticated Arbitrary File Upload to Remote Code Execution via Default API Key and Extension Bypass": [Wordfence threat intel](https://wordfence.com/threat-intel/vulnerabilities/wordpress-plugins/gravityforms/gravity-forms-322-unauthenticated-arbitrary-file-upload-to-remote-code-execution-via-default-api-key-and-extension-bypass). Changelog references: [Gravity Forms changelog](https://docs.gravityforms.com/gravityforms-change-log).

!!! warning "Lab installs and inert proofs only"
    Run the chain in a disposable WordPress install with Gravity Forms 3.2.2 and a synthetic public form. Use a marker file with a harmless PHP body, never a web shell, and never execute an uploaded file on a shared or production host.

## Why this is worth an operator page

- **Default secrets plus a hash oracle defeat key derivation without offline work.** The legacy v1 REST API derives its keys from `wp_hash()` material. When the administrator enabled v1 and kept the auto-generated default keys, an attacker needs the key material; the plugin exposes a `wp_hash()` oracle through an unauthenticated admin-ajax handler, and any public Gravity Form supplies the freely obtainable `gform_ajax_submission` nonce needed to reach it. The oracle computes the right hash for attacker-selected values, so the derivation no longer requires guessing or cracking the WordPress salts.
- **The upload path decides the extension, not the validation path.** `copy_post_image` is missing path canonicalization, which allows extension bypass and directory traversal. The authoritative result is unauthenticated code execution, and the fix lands in 3.2.3, with 3.3.0 carrying further security changes on 2026-12-15.
- **Every precondition can be confirmed before any exploit traffic.** Legacy v1 REST API enabled, default keys unchanged, and a publicly embedded form are three configuration states an assessor can read or probe on an authorized target. The report item is the deployment that has all three, not the generic plugin version.

Operator rules:

1. **Fingerprint the plugin version from the readme and changelog artifacts.** Probe `readme.txt` and `changelog.txt` in the plugin directory and the plugin asset version string. Gravity Forms through 3.2.2 is the vulnerable band; 3.2.3 is the first patched release.
2. **Confirm the legacy v1 REST API toggle.** Enumerate the REST surface (`/wp-json/`, `?rest_route=/`) for v1 namespace routes and legacy key-derivation handlers. The legacy v1 API is an opt-in surface; its presence and response shape tell you whether the derivation path exists.
3. **Enumerate public forms and their AJAX nonces.** Any page with an embedded Gravity Form exposes `gform_ajax_submission` and a form ID in the page markup. That nonce is the entry token for the unauthenticated `admin-ajax` handler hosting the `wp_hash()` oracle. Record form ID, nonce, and the AJAX action names used by the form.
4. **Probe unauthenticated admin-ajax for hash responses.** Look for `wp_ajax_nopriv_` handlers that accept input fields and return a hash string, a derived key, or a value built from `wp_hash()`. Run a differential battery on the value: same request with changed field, same field with changed input length, and a comparison against a local `wp_hash()` copy using a lab salt set. Match responses to the library's `wp_hash()` output.
5. **Confirm default keys rather than assuming them.** On a lab copy of the site, read the Gravity Forms legacy v1 key options from the database with default install values and then repeat with the oracle output. The oracle is what turns the stored default into usable key material; keep the proof to the lab copy.

## 1. The precondition chain

Exploitation requires all of the following, per the advisory:

- The administrator has enabled the legacy v1 REST API.
- Its auto-generated default keys have been saved unchanged, with the admin user context the installation uses by default.
- A Gravity Form is publicly embedded on the front end so the attacker can reach the `wp_hash()` oracle through the freely obtainable `gform_ajax_submission` nonce.

On an authorized engagement, build a matrix of those three states for every Gravity Forms target: v1 REST enabled yes/no, default keys yes/no, public form yes/no. A site with v1 and a public form but rotated keys still exposes the oracle but loses the fixed-key derivation; a site with default keys and no public form has no unauthenticated oracle path. Only sites with all three are the marquee finding.

## 2. The `wp_hash()` oracle and REST v1 key derivation

`wp_hash()` is WordPress's salted hash helper. The advisory credits insufficient authorization and input validation in the REST API v1 key derivation, plus a `wp_hash()` oracle exposed via an unauthenticated admin-ajax handler. The oracle accepts attacker input and returns the hash, which lets the attacker compute the derived v1 key material using the site's own salts.

Operator rules:

1. **Map every unauthenticated `wp_ajax_nopriv_` action to its response.** For Gravity Forms, these include the legacy submission path tied to `gform_ajax_submission`. Request each action with a valid form ID and nonce and record the exact JSON response fields. Oracle fields are the ones that change for attacker-controlled input and look like fixed-length hex or base64 output.
2. **Trace key derivation end to end.** Read the v1 REST root and its key-derivation handler: what prefix and fields feed `wp_hash()`, what user identity the default keys belong to, and where the derived value is compared. Test a request with the oracle-derived value against that handler.
3. **Keep the oracle proof differential.** Build a table: field input, oracle output, locally computed `wp_hash()` of the same input with a lab salt, and the REST handler's accept/reject decision. A match across all four is the proof; an oracle that reflects back the exact server hash removes the salt from the attack.
4. **Default keys are a deployment defect, not a version defect.** The same plugin at 3.2.2 with rotated keys and default keys behaves differently. Report the keys' status as its own precondition, and recommend rotating or disabling the legacy v1 API as a deployment change.

## 3. `copy_post_image`, extension bypass, and directory traversal

`copy_post_image` is missing path canonicalization. The advisory says this allows extension bypass and directory traversal: the upload or image-copy path resolves a stored filename without normalizing it, so the check and the final write destination disagree. The downstream effect of the RCE chain is unauthenticated arbitrary file upload to remote code execution.

Operator rules:

1. **Treat the filename as attacker-chosen at the write sink, not at validation.** Trace the `copy_post_image` path inside a lab copy of 3.2.2: whichever request fields reach the source and destination names, and where the extension allowlist is evaluated relative to the final resolved path.
2. **Test the extension matrix against the final destination path.** Upload benign GIF-header marker content with names such as `marker.php`, `marker.php.jpg`, `marker.jpg.php`, and single or double-extension variants that match the plugin's own allowlist. Observe where the file lands and what extension it keeps. The proof is the write location and stored name, not execution.
3. **Test traversal in any filename field that reaches the copy step.** Use only synthetic path segments in a disposable WordPress install and a marker target inside the lab web root. Record whether the copy step permits `../` or absolute segments and whether the extension check re-runs after the destination is resolved.
4. **Reuse the earlier Gravity Forms upload lessons.** The hidden-field upload leg (CVE-2026-84434, GHSA-x9x4-5g6j-pvj3) was a validate-stage versus persist-stage mismatch by visibility setting. This leg is the same split through filename canonicalization: the validation target and the write target differ. For every form builder with staged or temp uploads, check what path and extension are used at each stage and whether the final step re-validates.

## 4. Validation workflow

1. **Lab setup:** disposable WordPress install, Gravity Forms 3.2.2, legacy v1 REST API enabled, auto-generated default keys untouched, one public Gravity Form embedded on a page. Confirm the plugin version reads 3.2.2 and the page emits `gform_ajax_submission`.
2. **Oracle discovery:** fetch the public form page, extract the nonce and form ID, and replay the `admin-ajax` action with variations in the nonce and form fields. Record HTTP status, length, and JSON paths returned to unauthenticated clients. Save the oracle response for a known input.
3. **Key derivation proof:** compare the oracle output with a local `wp_hash()` computation using the lab salt set; then send a v1 REST request built from that derived value and record whether the handler accepts it.
4. **Upload path proof:** on the same lab form, submit a benign GIF-header marker file with a dangerous extension through the upload or copy path. Verify the final path and extension in `wp-content/uploads/gravity_forms/` (and any traversal destination inside the lab root). Never execute the marker as a live shell on a shared host.
5. **Negative control:** repeat the sequence with Gravity Forms 3.2.3 or 3.3.0 and with the legacy v1 REST API disabled.

## 5. Same-wave context

The same 2026-12-16 WordPress advisory wave also published WP Steam Auth 0.6.4 unauthenticated authentication bypass via an empty Steam ID (`openid.claimed_id`), folded on the [identity-provider authority page](2026-09-16-zitadel-keycloak-nezha-identity-provider-authority-boundaries-ghsa.md), and Master Addons for Elementor before 3.2.9 unrestricted upload, tracked with the WordPress upload class on the [shortcode and upload boundary page](2026-09-19-wordpress-shortcode-execution-hidden-field-upload-and-encrypted-blob-dispatch-ghsa.md).

## Reporting heuristics

- Name the three preconditions and the boundary crossed at each step: legacy v1 REST key derivation, unauthenticated `wp_hash()` oracle via `admin-ajax` and public `gform_ajax_submission` nonce, and `copy_post_image` missing path canonicalization allowing extension bypass and directory traversal.
- Include Gravity Forms version, whether legacy v1 REST API is enabled, whether default keys remain, the public form ID and nonce source, the oracle response table, and the final upload path and extension proof.
- Do not present the oracle or upload as a universal plugin finding; they depend on deployment state, and the fix is 3.2.3 or later plus rotating legacy keys.
