# HTML Sanitizer Bypass Testing

Source: PortSwigger Research, ["HyperText Mischief Language"](https://portswigger.net/research/hypertext-mischief-language) (Gareth Heyes, December 2, 2026). Fifteen popular HTML sanitizers tested; the bypasses fall into five legs. This page turns the post into a replayable hunt battery for any product that accepts user HTML (forums, webmail, CMS bodies, MCP/agent asset pipelines, rich-text editors).

## Why this is durable

HTML sanitizers must reason about the browser's parser, which is a state machine with foreign-content islands, raw-text elements, self-closing-tag quirks, and comment-end rules that differ from XML. Every bypass below is a mismatch between "what the sanitizer's grammar model covers" and "what the browser will still execute." Same thesis as the SVG sanitizer page, generalized to HTML.

## Leg 1: DOM clobbering of native functions

Certain elements with a `name` attribute are exposed as properties of the document, and those properties take priority over the document's own methods. The affected sanitizers (symfony/html-sanitizer, nahsra/antisamy, flavorjones/loofah, loofah-html5) allowed `name` on `img` and `form`:

```html
<img name=querySelector><img name=getElementById>
```

```html
<form name=querySelector><form name=getElementById>
```

Once the output lands on the page, any code that calls `document.getElementById()` or `document.querySelector()` gets an image or form instead and throws. Two tiny tags break the host application's JavaScript.

**Operator rule:** for any sanitizer that allows `name` on `img`, `form`, `iframe`, `object`, or `embed`, submit `name=getElementById` and `name=querySelector` and check whether the host page's own JavaScript survives. The clobbering is a page-break, not an XSS, but it is a reliable fingerprint that the sanitizer did not model the DOM property table.

## Leg 2: one-link collection clobbering

Classic two-level clobbering (`x.y`) normally needs two elements sharing an `id`. A single anchor can do it: when `</p>` closes the paragraph while the anchor is still open, the parser remembers it and reconstructs the anchor when it reaches the text, cloning every attribute.

```html
<p><a name=y id=x href="javascript:alert(1)">First</p>Second
```

The DOM ends up with two elements with `id=x`, so `x` is a collection, `x.y` returns the anchor named `y`, and because anchors stringify to their `href`, `alert(x.y)` shows the supplied URL. **Rule:** when a sanitizer allows `href` on `a`, test the single-anchor collection form; it is a one-tag clobber that needs no second element.

## Leg 3: label jacking

The sanitizer allowed the `for` attribute on `label` (HTMLSanitizer). A label does not care where its target lives, so it can point at an element outside the sanitized content:

```html
<label for=x>Click me</label>
```

If the host page contains `<button id=x onclick="alert('Called from sanitized HTML')">Test</button>`, clicking the label in the sanitized content clicks the application's button. The untrusted HTML can trigger whatever actions the host page exposes while looking like anything you want. **Rule:** when auditing a sanitizer that allows `label`, check whether `for` is validated against the sanitized subtree or the whole document; the document-wide form is the bug.

## Leg 4: entity overflow

Sanitizers that store the entity code point in a fixed-width integer overflow on values above the range. The hex value `&#x10000000000000061;` is too big for the integer the sanitizer stores, so the top bit falls off and what is left is `0x61`, the letter `a`. A browser, on the other hand, follows the spec and turns any code point above the Unicode range into the replacement character. The sanitizer and the browser disagree about what the input says, and anything that inspects the raw input, such as a WAF or a blocklist, sees nothing but harmless-looking entities.

```html
&#x10000000000000061;&#x10000000000000062;&#x10000000000000063;
```

**Operator rule:** submit entity references with hex values above 0x10FFFF (e.g. `&#x10000000000000061;`). If the sanitizer and the browser disagree, the sanitizer's view of the input is not the browser's view. AntiSamy goes further: `&#xfffffffffffffffff;` wraps to -1, the code point check throws, and the whole scan aborts with `ScanException`. One entity stops any document containing it from being sanitized.

## Leg 5: dangling textarea and conditional comments

AntiSamy serializes an empty textarea as an XML-style self-closing tag:

```html
<textarea></textarea>
```

HTML does not have self-closing tags for normal elements. The browser ignores the slash and opens a textarea, and because textarea content is parsed as text, it swallows everything after it until it sees a closing `</textarea>`. Combine it with any other injection the sanitizer considers safe:

```html
<img title="</textarea><img src onerror=alert(1)>">
```

The sanitizer sees an image with a harmless title. The browser sees a textarea that ends halfway through that title, followed by a brand new `img` tag with an `onerror` handler.

AntiSamy's conditional-comment bug (requires `preserveComments`) is the flagship: with comments preserved,

```html
<div><!-- --[if IE]-!><img src=x onerror=alert(1)> --></div>
```

comes out as

```html
<div><!-- ---!><img src=x onerror=alert(1)> --></div>
```

AntiSamy uses NekoHTML, which parses everything between `<!--` and `-->` as a single comment. The `-!>` sequence, with a single dash, does not close a comment, so the comment data is `--[if IE]-!><img src=x onerror=alert(1)>`. The `img` tag only exists as text inside the comment, so it never goes near AntiSamy's attribute validation. Then AntiSamy tries to be helpful: `processCommentNode()` strips IE conditional directives like `[if IE]`, and removing that from the middle of the data glues the dashes together: `--[if IE]-!>` becomes `---!>`. The serializer then checks the comment for `-->`, does not find it, and writes everything out raw. When the browser parses the output, it hits `---!>` and follows the HTML spec: `--` enters the comment end state, the third dash keeps it there, `!` moves to the comment end bang state, and `>` closes the comment. Everything after it, including the unsanitized `img`, is live HTML.

**Rule:** when a sanitizer preserves comments, submit IE conditional-comment shapes with `-!>` inside the comment data. The serializer's comment-close check (`-->`) is not the browser's comment-close rule (`--!>` also closes).

## Leg 6: Safari mystery slash in the encoding attribute

Loofah (HTML5 mode) parses in XML mode while the browser parses in HTML mode. An `<annotation-xml>` element with an encoding of `text/html` is an HTML integration point, which means its contents are parsed as HTML rather than foreign content. The trick is the character 0x0F, which Safari treats as a forward slash:

```html
<math><svg><annotation-xml encoding=text&#x0f;html> <textarea> <a style="font-family:'</textarea><script>alert(1)</script>';"></a> </textarea></annotation-xml></svg></math>
```

Loofah decodes the entity, sees an encoding of `text\x0Fhtml`, which is not `text/html`, and treats everything inside as foreign content. In that world the textarea is just an element and the `</textarea><script>` is just text inside a style attribute, so it outputs everything untouched with 0x0F in place of the entity. Safari reads the encoding as `text/html`, switches to HTML parsing, and now the textarea really is a textarea. It closes at the `</textarea>` inside the style attribute and the script that follows executes. This only works in Safari. The same trick works with `+` as well (`application/xhtml&#x0b;xml`).

**Rule:** when a sanitizer allows `annotation-xml`, submit the 0x0F / 0x0B encoding-attribute shapes. The sanitizer's encoding check and the browser's encoding check disagree.

## Leg 7: contenteditable paste-based exfiltration

The sanitizers allowed the `contenteditable` attribute (loofah, mganss/htmlsanitizer). An editable region inside a trusted page is a great place to land a paste-based attack. In Firefox, you can get a user to paste CSS into the editable element and use it to steal hex-based tokens from the page. The CSS leaks the first three and last three hex characters of the token, then every three-character hex sequence that appears somewhere in it. The exfiltration tool Frag stitches the token back together by walking overlapping three-character windows from the start to the end.

**Rule:** when a sanitizer allows `contenteditable`, check whether the host page renders user-controlled content inside a trusted page. A paste-based exfiltration channel is a zero-JS, zero-script-execution path that needs no CSP bypass.

## Leg 8: attr() exfiltration in Safari beta

Back in April 2025 Slonser discovered you could use the `attr()` function in CSS to steal data in Chrome. Safari beta lets you use `attr()` inside `-webkit-image-set()`:

```html
<div data-image="a258782afcad518aca1a7659de5e1f77" style="width:100px; height:100px; background-image: -webkit-image-set(attr(data-image))"></div>
```

The attribute value is used as an image URL and Safari makes the request, so CSS can read an attribute and send it over the network without any selector brute force at all. `attr()` is supposed to be prevented from producing URLs for exactly this reason. This works in Safari technology preview Release 257 (WebKit 22627.1.8.19.1).

**Rule:** when a sanitizer allows `style` and `data-*` attributes, check whether the host page renders user-controlled content with a `style` attribute. The `attr()` channel is a zero-script exfiltration path that needs no CSP bypass.

## Leg 9: mutation XSS with marker processing instructions

Template elements can now be streamed into a location in the document that has been marked with a marker processing instruction: `<template for="x">` sends its contents to wherever `<?marker name="x"?>` lives. So what happens if that marker lives inside MathML or SVG?

```html
<div><math><?marker name="x"?></math></div><template for="x"><style><img src onerror=alert(1)></style></template>
```

```html
<div><svg><?marker name="x"?></svg></div><template for="x"><style><img src onerror=alert(1)></style></template>
```

Inside the template, the parser is in HTML mode, where `style` contains raw text. As far as the sanitizer is concerned, the `img` is just some text inside a `style` element. But the content gets streamed into the marker inside `math` or `svg`, where `style` is not a raw text element. The `img` becomes a real tag, breaks out of foreign content, and the `onerror` fires.

**Rule:** when a sanitizer allows `template` and `style`, submit the marker-processing-instruction shape. The sanitizer's raw-text model for `style` is wrong for the streamed-into-foreign-content case.

## Fingerprint the sanitizer first

Each library leaves characteristic output (attribute reordering, comment stripping, allowlist residue). If the response HTML embeds sanitized content, diff a benign input against your raw input to identify the library and version before choosing a leg. The affected libraries for each leg are named in the post; the fingerprint is the same as the SVG sanitizer page's.

## Operator checklist

- [ ] Submit `name=getElementById` / `name=querySelector` on `img` and `form`; check whether the host page's JavaScript survives.
- [ ] Submit the single-anchor collection form (`<p><a name=y id=x href="javascript:alert(1)">First</p>Second`).
- [ ] Submit `label for=x` and check whether the host page's `id=x` button fires.
- [ ] Submit entity references with hex values above 0x10FFFF; check whether the sanitizer and the browser disagree.
- [ ] Submit `&#xfffffffffffffffff;` and check whether the scan aborts.
- [ ] Submit `<textarea></textarea>` and check whether the output is self-closing.
- [ ] Submit IE conditional-comment shapes with `-!>` inside the comment data.
- [ ] Submit `annotation-xml` with 0x0F / 0x0B encoding attributes.
- [ ] Submit `contenteditable=true` and check whether the host page renders user content inside a trusted page.
- [ ] Submit `style` with `attr()` and check whether the host page renders user content with a `style` attribute.
- [ ] Submit `template` with a marker processing instruction inside `math` or `svg`.

## Config delimiter mismatch: space-separated deny_attribute lists

Graby 2.5.1 and earlier (`j0k3r/graby`, fixed 2.5.2, [GHSA-rhpm-4qpj-gpx6](https://github.com/advisories/GHSA-rhpm-4qpj-gpx6)) configures htmLawed with `'deny_attribute' => 'style srcdoc'`. htmLawed normalises `deny_attribute` by stripping all whitespace first and then splitting on commas only, so the value collapses to the single token `stylesrcdoc`. The deny-set never contains `style` or `srcdoc`, and both attributes survive `safe` mode: `<div style="position:fixed;inset:0;z-index:2147483647;background:#fff">` and `<iframe srcdoc="<script>alert(document.domain)</script>">` pass unchanged.

Operator rules:

- **Test the config grammar, not the documented example.** A list option that is documented comma-separated but implemented by whitespace-strip then comma-split turns a space-separated list into one non-matching token. Submit space, tab, semicolon and mixed delimiters and diff the sanitized output.
- **Fingerprint by output.** Send a benign `style` and `srcdoc` input; if both come back untouched, the deny-list entry did not take. `style` alone is CSS injection (overlay, attribute-selector exfil) and `srcdoc` is script execution inside the frame.
- **Execution-adjacent attributes deserve their own matrix.** `style` and `srcdoc` are denied by intent in most sanitizers; treat a surviving instance as an XSS primitive, not a cosmetic finding.
- **Validation boundary:** owned render path, marker payloads in a lab page; never point stored content at another user's session.
