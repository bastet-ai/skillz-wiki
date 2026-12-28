# Mojo::DOM wave (1 GHSA): escaped text becomes markup after serialization

**Operator value:** audit HTML-cleaning pipelines across parsing, node removal, serialization and browser reparsing. A tree with no forbidden elements is not sufficient evidence that its serialized output remains safe.

## Confirmed scope

[GHSA-x6hw-xrwc-m3w2 / CVE-2026-160285](https://github.com/advisories/GHSA-x6hw-xrwc-m3w2) identifies Mojo::DOM versions 4.90 to before 9.50. Encoded closing tags inside `title` and `textarea` are decoded as text, then emitted without escaping, potentially creating active markup after an application removes unwanted elements.

The [upstream fix](https://github.com/mojolicious/mojo/commit/da40b9c04e31a530b05ce285fca322e135b3b780) changes those parsed nodes from raw content to ordinary text nodes. Its regression tests cover both element types. The patch was authored September 30, 2026; the [9.50 changelog](https://github.com/mojolicious/mojo/blob/v9.50/Changes) dates the release October 16. Global advisory ingestion on December 28 is not the initial fix date.

This is not evidence that every Mojolicious application is exploitable. The relevant application must accept untrusted HTML and expose the affected parse/serialize output to an HTML-interpreting sink. HTML escaping at the final sink, text-only delivery and application-specific transformations require separate verification.

## Prerequisites and inputs

- Written authorization and a disposable application or document-processing fixture.
- Exact deployed Mojolicious version and dependency resolution evidence.
- The application's real HTML-cleaning entry point, enabled transformations and final rendering context.
- Two inert fixtures, one for each element type, plus plain-text and ordinary-element controls.
- A fixed-version comparison with otherwise identical application settings.

Do not use executable event handlers, external resources, session data or privileged production accounts. A harmless marker element proves a text-to-markup transition without running script.

## Proposed application replay

1. **Locate the complete pipeline.** Trace user input through `Mojo::DOM->new`, selector-based filtering, node removal or replacement, stringification and the eventual HTML sink. Include stored previews, exports and background-generated email bodies when they use the same code.
2. **Record the first tree.** Submit the following title fixture and a textarea equivalent. Verify that no `data-skillz` element exists before serialization:

   ```html
   <title>&lt;/title&gt;&lt;b data-skillz=canary&gt;MARKER&lt;/b&gt;</title>
   ```

3. **Apply actual cleaning.** Use the application's filtering routine unchanged. Record whether it removes the whole container, preserves its text or rewrites the content. Removing the container can invalidate this particular route; do not silently replace application behavior with a convenient harness.
4. **Capture serialized bytes.** Preserve the exact output before any browser, template helper, transport encoder or second sanitizer changes it.
5. **Reparse without script execution.** In an isolated DOM context, check whether the marker remains text or becomes an element. Record element counts and the owning container at both stages. A parser differential is established only if those observations differ.
6. **Compare controls.** Repeat with the fixed library and identical transformations. Also compare final HTML insertion versus text insertion. Keep separately encoded and double-encoded input cases distinct rather than assuming all decoding paths are equivalent.
7. **Bound impact.** Marker creation demonstrates a sanitizer boundary failure. Report script execution only if independently established within the authorized application context; do not infer cookie access, account takeover or universal stored XSS from the library issue alone.

## Local verification and limits

The exact fixed upstream commit was exercised locally using its Perl library files. For both `title` and `textarea`, the inert fixture above retained its escaped representation and produced no marker element before or after the round trip. Both assertions passed. No browser, vulnerable application, executable markup or real user content was used.

This verifies the fixed library's marker handling, not an end-to-end exploit or the behavior of every downstream sanitizer. The application replay above remains a proposed workflow.

## Evidence to retain

| Stage | Minimal evidence |
| --- | --- |
| Dependency | Installed version, resolved package path and fixed control |
| Admission | Accepted field, actor and storage/preview route |
| First parse | Container text and marker-element count |
| Cleaning | Actual transformation configuration and output tree |
| Serialization | Exact bytes before the next rendering layer |
| Final parse | Marker-element count and insertion context |
| Impact | Proven markup transition, separate from executable-sink claims |

**Reusable heuristic:** when a sanitizer operates on a parsed tree, test the serializer as another trust boundary. Decoded text, raw-text nodes and browser reparsing are separate stages, even when a single library exposes them through a convenient string conversion.
