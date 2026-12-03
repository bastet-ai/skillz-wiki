# 2026-02-03, HtmlSanitizer bypass via `<template>` tag (GHSA-j92c-7v7g-gj3f)

**What happened:** HtmlSanitizer had an XSS sanitization bypass involving the `<template>` tag.

**Why it matters:** HTML sanitizers are notoriously hard to get right; bypasses often appear via:
- overlooked elements (`template`, `svg`, `math`)
- parser differentials between sanitizer and browser
- attribute/namespace edge-cases

## Durable guidance (defensive)

1. **Prefer context-aware output encoding** over sanitization
   - If you can render as text, do that.

2. If you must accept rich HTML:
   - Use a **well-maintained** sanitizer and keep it updated.
   - Apply a **strict allowlist** (tags + attributes) and ban high-risk elements (`script`, `style`, `template`, `svg`, `math`).

3. **Backstop with CSP**
   - `Content-Security-Policy` with `script-src` nonces/hashes reduces exploitability.

4. **Test bypasses in real browsers**
   - Add regression tests with known payloads.

## References

- GitHub Advisory Database: <https://github.com/advisories/GHSA-j92c-7v7g-gj3f>

## Consolidation note
<!-- consolidation-note: wiki-redundancy-2026-05-22 -->

This is the canonical page for this topic. During the 2026-05-22 redundancy pass, overlapping pages were reduced to compatibility pointers:

- `alerts/2026-02-05-htmlsanitizer-template-tag-bypass-ghsa-j92c-7v7g-gj3f.md`

## December 3 19:1xZ follow-up: OWASP Java HTML Sanitizer XSS via noscript/style tag sanitization (GHSA-g9gq-3pfx-2gw2 / CVE-2025-66021, high)

OWASP Java HTML Sanitizer is vulnerable to XSS if `HtmlPolicyBuilder` allows `noscript` and `style` tags with `allowTextIn` inside the style tag. The sanitizer does not sanitize the CSS and allows tags not mentioned in the HTML policy. Two payloads are nearly identical, differing only in the leading tag:

```html
<noscript><style></noscript><script>alert(1)</script>
<p><style></p><script>alert(1)</script>
```

The `noscript` variant is the sharper case: the browser parses `<noscript><style></noscript>` as a raw-text element, so the `<script>` after the `</noscript>` is treated as real markup and executes. The `p` variant is the same shape but the browser treats the `<style>` as raw text inside the `p`, so the `<script>` is also real markup. The sanitizer's raw-text model for `style` is wrong for both cases.

Durable axis for this page's sanitizer family: **the sanitizer's raw-text model for `style` is wrong for both `noscript` and `p` wrappers.** The December 2 HyperText Mischief Language methodology page documented the same class of parser differential for DOM clobbering and entity overflow; this leg adds the `noscript`/`style` shape. Audit rule: on any OWASP Java HTML Sanitizer deployment with `noscript` and `style` allowed + `allowTextIn("style")`, submit the two payloads above and confirm the `<script>` executes. Decision table: `noscript` + `style` + `allowTextIn` = XSS (vulnerable); `noscript` + `style` without `allowTextIn` = correct. Validation boundary: lab sanitizer harness, synthetic payloads, marker-only canary; never validate production data.
