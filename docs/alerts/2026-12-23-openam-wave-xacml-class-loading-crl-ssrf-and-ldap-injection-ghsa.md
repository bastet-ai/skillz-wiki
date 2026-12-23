# OpenAM wave (8 GHSAs): XACML import instantiates arbitrary classes before the type check

**Wave in one line:** OpenAM 16.1.0-16.1.2 trusts caller-controlled class names, certificate extension URLs, and LDAP filter fragments before the validation that was supposed to gate them, and its legacy Liberty ID-FF endpoints authenticate nobody.

## Why this matters to operators

OpenAM is a legacy IdP still deployed on many customer and carrier networks. The wave combines three testable boundaries: pre-validation sinks (class instantiation, CRL fetch), unescaped filter construction in two different auth stages, and a deprecated protocol family (Liberty ID-FF) that never inherited the modern auth requirements. The two SSRF legs differ in timing: one fires before trust-chain validation, the other persists until removed.

## Pre-validation class instantiation

- XACML policy import (`/xacml/policies`) calls `Class.forName(className).newInstance()` with the `DataType` attribute from imported XML, with no allowlist; the `instanceof` check runs only after instantiation, so static initializers and constructors execute. Reachable by a realm administrator. GHSA-f4gj-9m66-8rcx, CVE-2026-104880.
- The entitlement applications REST endpoint (`/json/{realm}/applications`) takes Java class names for policy-set extension points and loads, initializes, and instantiates them before checking the expected interface. GHSA-6jpj-522x-53vv.

**Operator test:** on an authorized lab OpenAM, import a synthetic XACML policy whose `AttributeValue` `DataType` names a harmless classpath class with a side-effecting constructor (a marker file write), and confirm the marker appears before any type-check error. Compare against the patched build where the allowlist rejects the class name outright.

## Certificate-auth CRL fetch before trust-chain validation

When CRL checking is enabled, OpenAM fetches the `crlDistributionPoints` URL from a presented client certificate before completing PKIX validation. An unauthenticated attacker with a self-signed certificate makes the server issue an HTTP request to an arbitrary URL. GHSA-4cw7-9wf6-5536.

**Operator test:** present a self-signed lab certificate whose CRL DP points at an owned listener, with CRL checking enabled, and confirm the listener receives the fetch while the certificate itself is still rejected. The fetch-before-reject ordering is the finding.

## Stored entitlement-listener SSRF

`POST /openam/ws/1/entitlement/listener` registers a client-supplied URL as a policy-change callback without scheme, host, or address validation. Every policy create, modify, or delete issues an HTTP POST with policy metadata to the registered URL until it is removed. GHSA-g499-5qm8-4grm.

**Operator test:** register an owned callback URL as a listener, trigger one policy change, and verify the callback fires with the expected metadata fields. This is a persistent SSRF that survives until the registration is deleted.

## Pre-auth LDAP filter injection in certificate authentication

The certificate authentication module builds LDAP search filters from Subject DN attribute values by direct concatenation, without RFC 4515 escaping. A client certificate whose CN or UID contains filter metacharacters injects into the filter during the authentication step itself, notably through portal-gateway certificate authentication. GHSA-q49f-qmq2-hgc9.

**Operator test:** mint a lab certificate with a hostile CN such as `*)(objectClass=*` and observe whether the directory search matches entries it should not. Confirm the injection happens pre-authentication, before any session exists.

## Authenticated LDAP injection in the entitlement REST API

`/ws/1/entitlement/privilege` concatenates the `filter` query parameter into an LDAP search filter without RFC 4515 escaping, exploitable by any authenticated user, not only administrators. GHSA-vm58-h4v3-qw6w.

**Operator test:** issue the entitlement search with an inert filter metacharacter canary and diff the returned privilege set against the benign query.

## Legacy Liberty ID-FF endpoints authenticate nobody

The SOAP receiver and HTTP-Redirect binding servlets accept federation-management requests without caller authentication; by default requests are not required to be signed, and there is no check that the caller is entitled to act on the targeted user. GHSA-qcqm-7432-wg7r.

**Operator test:** send an unsigned federation request to the ID-FF endpoints with a synthetic handle and confirm acceptance. Deprecated protocol families routinely retain weaker auth than the modern surface.

## URL validator IPv6 transition-address bypass

OpenAM 16.1.2 added a URL validator for `sector_identifier_uri` and entitlement listener callbacks, but its address check does not recognize all IPv6 forms that embed an IPv4 address, so crafted URLs still reach internal destinations. GHSA-xq25-2x9w-94w9. Vendor withheld the exact bypass until 16.1.3.

**Operator test:** run a battery of IPv6 transition-address encodings (NAT64, 6to4, Teredo) of loopback and link-local addresses against both registration endpoints and record which forms the validator admits.

## Version and fingerprint notes

- Affected: OpenAM up to and including 16.1.2 (LDAP injection legs up to 16.1.1); fixed in 16.1.3.
- Fingerprint: `/openam/json` and `/xacml/policies` paths, plus OpenAM error-page signatures, identify the product before any probing.

## Evidence and safety

All proofs run against an authorized lab OpenAM instance with synthetic certificates, synthetic policies, and owned callback listeners. No production directory data, real user certificates, or customer IdP traffic is needed for any leg. The Liberty ID-FF and CRL legs are the highest-value unauthenticated probes.
