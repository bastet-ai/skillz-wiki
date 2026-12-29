# Koillection wave (2 GHSAs): injected clients bypass scraper network policy

**Wave in one line:** A dependency-injected HTTP client skips the browser scraper's network wrapper, while escaped caption attributes become HTML when a gallery reads them back.

The reusable testing question is whether the production service graph and the final consumer preserve a control that looks correct in isolation. Test the real container, not just a manually constructed class; inspect the opened gallery, not just the escaped page source.

## Scope and source confidence

- Use an owned disposable Koillection instance, a normal test account, synthetic items, an owned redirect origin, and a dedicated lab-only HTTP canary. Do not probe metadata services, management APIs, or production internal hosts.
- The upstream SSRF advisory explicitly identifies **1.8.6** and a development snapshot. Its global entry says before 1.9.0; do not infer that every earlier version contains the same browser implementation. The caption advisory covers releases before **1.9.0**. Both identify **1.9.0** as patched.
- Upstream advisories were published **December 28, 2026**. Global advisory ingestion occurred **December 29, 2026 UTC**. The linked SSRF and caption commits are dated November 17 and November 18 respectively, so ingestion is not the patch date.
- This page is based on upstream advisories and patch review. The following lab workflows are proposed, not a claim that vulnerable Koillection was executed during this scan.

| Finding | Global identifier | Upstream identifier | Boundary |
| --- | --- | --- | --- |
| Redirect SSRF | [GHSA-w8rw-459w-g8rq](https://github.com/advisories/GHSA-w8rw-459w-g8rq), CVE-2026-161409 | [GHSA-gr8j-rj92-4vh5](https://github.com/benjaminjonard/koillection/security/advisories/GHSA-gr8j-rj92-4vh5) | Injected client versus fallback security wrapper |
| Stored caption XSS | [GHSA-563x-8r63-gmfm](https://github.com/advisories/GHSA-563x-8r63-gmfm), CVE-2026-161408 | [GHSA-m57v-9892-mx97](https://github.com/benjaminjonard/koillection/security/advisories/GHSA-m57v-9892-mx97) | Attribute decoding followed by HTML insertion |

The global and upstream GHSA identifiers refer to the same two findings, not four separate vulnerabilities.

## 1. Scraper: validate the service graph as well as the submitted URL

The submitted URL passes an address guard, but later browser requests reach `ScrapingBrowser::forward()` with a scheme-only check. The vulnerable constructor supplies a private-network-blocking client only when no client is injected. Symfony supplies `http_client.uri_template`, bypassing that fallback. A unit test that explicitly supplies the blocking client therefore misses production wiring. This is a bypass of the 1.8.6 redirect fix, not evidence that direct private URLs also pass.

The [network-client patch](https://github.com/benjaminjonard/koillection/commit/7d83a56d42915dfbf82299cfd40c52baa015676d) wraps the injected client and adds a regression that retrieves `ScrapingBrowser` from the application container. It also changes collection-image fetching, making sibling fetch paths useful review targets rather than assuming the main navigation is the only sink.

### Prerequisites and inputs

- Lab releases 1.8.6 and 1.9.0, with the browser scraper available.
- One disposable scraper account and collection.
- An owned public origin with a plain HTML page and a separate endpoint returning a single redirect.
- A dedicated private-network canary, isolated from real internal services, returning only `<h1>skillz-koillection-canary</h1>` and recording requests.
- A unique run marker in both redirect and canary paths, plus synchronized request logs.

### Replay and decision table

1. Inspect the actual Symfony service arguments inside the lab container:

   ```bash
   php bin/console debug:container 'App\Service\Scraper\ScrapingBrowser'
   ```

   Record the injected client identity and the installed source revision. A familiar class name is not proof that its wrapper is active.
2. Configure an HTML item scraper with a text field selecting the canary's heading, using the application's delimiter-wrapped XPath syntax `#//h1/text()#`.
3. Submit the public plain page first. Confirm that scraping works and returns its public marker.
4. Submit the dedicated private canary URL directly. Record rejection and whether the canary received a request.
5. Submit the public redirect endpoint pointing only to that same canary. Record the redirect request, canary request, and extracted marker separately.
6. Repeat with the patched release using the real container wiring, not a hand-constructed client.

| Input | Vulnerable hypothesis | Patched negative control |
| --- | --- | --- |
| Public plain marker | Marker extracted | Marker extracted |
| Direct private canary | Address guard rejects | Address guard rejects |
| Public redirect to that canary | Canary request and marker readback | No canary request; scrape rejected |

These are test expectations, not locally observed application results. A redirector hit alone proves only the first hop. Canary logs prove the destination was reached; a returned marker additionally proves response disclosure. Do not convert DNS changes, images, or subframe navigation into confirmed variants without separate evidence.

**Generalize:** Compare default construction, explicit safe-client injection, and production dependency injection for every URL-fetch service. A secure fallback is not an invariant when the container replaces it.

## 2. Captions: inspect the second parser after opening the gallery

Datum labels and item names can reach `data-sub-html`. Initial escaping keeps the HTML attribute intact, but the DOM returns its decoded value. lightGallery then inserts that value as HTML. Normal page labels can remain safe while the lightbox is unsafe; user interaction is required to build the caption. The [caption patch](https://github.com/benjaminjonard/koillection/commit/8b9dc96a306860b1dc51220c64db8545aa89c63b) changes item, signature, album-grid and album-list templates, with tests inspecting caption values after attribute parsing.

### Canary-only workflow

1. Create a synthetic public collection and item under the test account. Add a benign image with label `<b data-skillz="caption-canary">caption-canary</b>`.
2. Compare the ordinary label, raw response attribute, and DOM `getAttribute('data-sub-html')` value. Preserve all three, not only a screenshot of the initial page.
3. Open the shared item in a clean browser context and click through to its gallery. Inspect `.lg-sub-html` for an actual `b[data-skillz="caption-canary"]` node versus literal markup text.
4. Repeat with an item name used by a signature caption. If expanding coverage, give album grid/list views distinct markers and report each result independently.
5. Repeat on 1.9.0. The marker should remain text through the final caption sink. A blank caption or failed gallery initialization is not a passing negative control.

In browser developer tools, these read-only expressions capture the relevant stages:

```javascript
document.querySelector('[data-sub-html]')?.getAttribute('data-sub-html');
document.querySelector('.lg-sub-html')?.innerHTML;
document.querySelector('.lg-sub-html b[data-skillz="caption-canary"]') !== null;
```

The inert marker establishes HTML reinterpretation, not script execution or account takeover. Attribute any stronger XSS impact to the upstream report unless separately demonstrated under an approved lab plan. Do not read tokens, alter passwords, call admin endpoints, or introduce external script loaders.

**Generalize:** Map every `data-*` producer to its consuming widget. Escaping for storage in an attribute is not necessarily escaping for a later HTML sink. Keep initial rendering, attribute decoding, and widget insertion as separate evidence stages.

## Evidence and report format

Retain the version/revision, feature prerequisites, actual injected service, exact synthetic inputs, per-hop timestamps, canary hit counts, extracted markers, before/after DOM excerpts, and fixed-release controls. Redact cookies, CSRF fields and test credentials from captures. Report network reachability, response readback, HTML reinterpretation and script execution as distinct outcomes; do not infer the last from the first three.

Related workflows: [URL allowlists and canonicalization](../best-practices/url-allowlists-canonicalization.md).
