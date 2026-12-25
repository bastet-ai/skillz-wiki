# strongSwan wave (1 GHSA): certificate URLs trigger pre-authentication fetches

## Scope and prerequisites

[CVE-2026-132815 / GHSA-g36q-75hv-6h9h](https://github.com/advisories/GHSA-g36q-75hv-6h9h) affects strongSwan from 4.2.1 before 6.2.0. The [vendor advisory](https://strongswan.org/security/CVE-2026-132815.html), dated December 7, predates the December 25 GitHub entry.

`charon.hash_and_url` must be enabled; it is disabled by default. Certificate retrieval happens before peer AUTH verification. Available URL schemes depend on loaded fetchers. This is SSRF, not demonstrated RCE.

## Proposed lab comparison, not an executed exploit

Use disposable IKEv2 peers, an owned HTTP callback serving a synthetic certificate, and isolated network egress. No internal services, metadata addresses, local files, credentials, or thread-exhaustion tests.

1. Record versions, effective feature settings, and fetcher plugins.
2. Compare an inline certificate with a hash-and-URL reference to the owned callback.
3. Correlate callback arrival with authentication rejection. A failed handshake alone does not rule out an outbound request.
4. Repeat with the feature disabled and with 6.2.0 using explicit allowed URL prefixes. Compare an allowed callback path against a disallowed sibling path.

## Evidence and reporting

Keep callback timestamps, synthetic path markers, sanitized handshake outcomes, and configuration differences. Distinguish network reachability, fetch occurrence, and returned-data disclosure. The reusable heuristic is deferred resource retrieval before identity verification; do not infer file disclosure or code execution from callback evidence.
