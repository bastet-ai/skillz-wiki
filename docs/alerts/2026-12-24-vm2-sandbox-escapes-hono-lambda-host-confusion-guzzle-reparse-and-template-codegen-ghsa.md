# vm2 sandbox escapes (2 GHSAs): host Promise species and nullish this-receiver reach host RCE

**Signal:** A late-December 2026 advisory batch adds two fresh vm2 sandbox escapes fixed after the previously covered 3.11.2 batch, plus Hono Lambda adapter Host-to-URL path confusion, Guzzle host-check bypass on URI reparse, es-toolkit template codegen injection, and Docker Engine insecure-registry fallback via DNS. The sandbox items are the durable core: vm2 3.12.1 fixed two escapes whose root causes (host `Promise.species` and nullish `this` on non-strict host functions) are distinct from the null-prototype exception and internal-state escapes covered in May.

**Wave in one line:** Sandbox escapes persist because host function dispatch still reaches unguarded engine behaviors; parser normalization (Hono/Guzzle) and string-to-source compilation (es-toolkit) remain the other three boundary classes in this batch.

## vm2 sandbox escapes

- **vm2 host Promise species escape**, [GHSA-j89j-5m6r-cr2q](https://github.com/advisories/GHSA-j89j-5m6r-cr2q): `vm2` 3.12.1 sandbox escape to host RCE via host `Promise` species handling; patch to 3.12.1+. Regression-check both May 2026 escapes (null-prototype exception, internal-state exposure) on any deployment that pins between 3.11.2 and 3.12.1.
- **vm2 nullish this-receiver escape**, [GHSA-6454-5x88-m6jw](https://github.com/advisories/GHSA-6454-5x88-m6jw): `vm2` sandbox escape via nullish `this`-receiver on non-strict host functions; patch to 3.12.1+. Treat non-strict host functions as a distinct test class from strict ones.

## Parser normalization and codegen

- **Hono AWS Lambda adapter Host header path confusion**, [GHSA-fchq-xxfc-3c5m](https://github.com/advisories/GHSA-fchq-xxfc-3c5m): the Lambda adapter puts the `Host` header into the request URL without a check, causing path confusion. Fingerprint by checking whether the framework rebuilds the request URL from a client header; verify against the non-Lambda adapter as the control.
- **Guzzle host-check bypass on URI reparse**, [GHSA-2g6w-c7gx-fxj8](https://github.com/advisories/GHSA-2g6w-c7gx-fxj8): reparsed URI strings can bypass host-based checks. Test host validation against the post-reparse form of the URL, not the submitted string.
- **es-toolkit `compat` `template` codegen injection**, [GHSA-mc5p-3gj7-h877](https://github.com/advisories/GHSA-mc5p-3gj7-h877): three injection sinks where attacker-controlled options are compiled into executable source. Any library that turns options into generated source is an injection surface; grep for `Function(` / `eval` / template compilation in dependencies.

## Trust fallback

- **Docker Engine insecure-registry fallback via malicious DNS**, [GHSA-7cfq-22r6-qp73](https://github.com/advisories/GHSA-7cfq-22r6-qp73): insecure-registry fallback can be triggered via DNS responses. Verify registry TLS enforcement against a DNS-controlled resolver in the lab, not just config review.

## Validation approach

1. Inventory `vm2` versions in lockfiles; any version below 3.12.1 gets the two new PoC classes plus the two May 2026 classes.
2. For Hono Lambda deployments, send conflicting `Host` values and compare routing decisions against the non-Lambda adapter.
3. For Guzzle, submit URLs that change form after reparse and check whether host checks run pre- or post-reparse.
4. Grep dependencies for string-to-source compilation (`new Function`, `eval`, template codegen) and treat option objects as injection input.
5. Test Docker registry TLS enforcement with DNS under lab control.

## Scope note

This page records the advisory batch from 2026-12-22 to 2026-12-24 (updated feed). Verify exact affected versions against each advisory before acting.
