# Supply-chain, signature, SSRF, and crypto-boundary batch

Sources: GitHub Security Advisories updates on 2026-05-15.

This batch is durable because package/install tooling, signature verification, registry identity, protocol plugins, and crypto bindings all fail dangerously when they normalize or trust attacker-controlled metadata before containment. Treat plugin manifests, Git objects, PKCS7 certificates, OIDC audiences, OpenAPI server URLs, DTLS fingerprints, and certificate fields as untrusted parser inputs that must be validated before they influence trust decisions.

## Advisories covered

- **Microsoft APM CLI's plugin.json component paths escape plugin root and copy arbitrary host files during install**, [GHSA-xhrw-5qxx-jpwr](https://github.com/advisories/GHSA-xhrw-5qxx-jpwr) / CVE-2026-44641 (high).
- **gitsign verify accepts signatures over go-git-normalized bytes, enabling trust confusion on malformed commits**, [GHSA-7rmh-48mx-2vwc](https://github.com/advisories/GHSA-7rmh-48mx-2vwc) / CVE-2026-44309 (medium).
- **bitcoinj has a ScriptExecution P2PKH/P2WPKH Verification Bypass**, [GHSA-hfcf-v2f8-x9pc](https://github.com/advisories/GHSA-hfcf-v2f8-x9pc) / CVE-2026-44714 (high).
- **gitsign --verify panics on empty-certificate PKCS7 and exits 0, bypassing exit-code callers**, [GHSA-7c37-gx6w-8vc5](https://github.com/advisories/GHSA-7c37-gx6w-8vc5) / CVE-2026-44310 (medium).
- **ex_webrtc client-role handshake is missing DTLS peer fingerprint validation**, [GHSA-qwfw-ggxw-577c](https://github.com/advisories/GHSA-qwfw-ggxw-577c) / CVE-2026-44700 (high).
- **rust-openssl vulnerable to heap buffer overflow when encrypting with AES key-wrap-with-padding**, [GHSA-xv59-967r-8726](https://github.com/advisories/GHSA-xv59-967r-8726) / CVE-2026-44662 (medium).
- **utcp-http vulnerable to SSRF via attacker-controlled OpenAPI servers[0].url in HTTP communication protocol**, [GHSA-39j6-4867-gg4w](https://github.com/advisories/GHSA-39j6-4867-gg4w) / CVE-2026-44661 (medium).
- **rust-openssl has undefined behavior in X509Ref::ocsp_responders for certificates with non-UTF-8 OCSP URLs**, [GHSA-xp3w-r5p5-63rr](https://github.com/advisories/GHSA-xp3w-r5p5-63rr) / CVE-2026-42327 (high).
- **MCP Registry's GitHub OIDC tokens are replayable across registry deployments due to shared audience**, [GHSA-95c3-6vvw-4mrq](https://github.com/advisories/GHSA-95c3-6vvw-4mrq) / CVE-2026-44428 (low).
- **MCP Registry has an unauthenticated SSRF: HTTP namespace verification dials 6to4 / NAT64 / site-local IPv6 addresses, bypassing private-address allowlist**, [GHSA-r48c-v28r-pf6v](https://github.com/advisories/GHSA-r48c-v28r-pf6v) / CVE-2026-44430 (medium).

## Operator triage

1. Run installer and plugin workflows for Microsoft APM and similar tools in throwaway sandboxes; inspect manifests for component paths that escape plugin roots or copy host files.
2. For gitsign/go-git verification, avoid using exit code alone as a trust signal until malformed commits, empty-certificate PKCS7 objects, and byte-normalization edge cases are tested in your pipeline.
3. For MCP Registry or UTCP HTTP namespace verification, test private-address bypasses including redirects, IPv6 literals, 6to4, NAT64, and site-local ranges at the final dial step.
4. For crypto/protocol libraries, add negative tests for missing DTLS fingerprint validation, non-UTF-8 certificate fields, AES key-wrap edge cases, and consensus/script-verification bypasses.

## Durable controls

- Installer manifests may name files, but they must not choose arbitrary host read/write paths. Normalize, resolve, and enforce root containment before every copy/extract.
- Signature verification must bind exactly the bytes that downstream consumers trust; alternate normalizations create trust-confusion vulnerabilities.
- Verification tooling must fail closed on parser panics, malformed certificates, empty certificate sets, unsupported encodings, and ambiguous errors.
- OIDC audience, issuer, subject, repository, and deployment identity should all be scoped per registry/deployment. A shared audience makes replay a feature.
- SSRF filters need canonical network-layer enforcement for every protocol adapter, not just user-facing URL parsing.

## November 30 follow-up: Pion DTLS signature-scheme confusion, the handshake verifies the wrong primitive ([CVE-2026-135388](https://github.com/advisories/GHSA-7c2r-jhm9-43vf), critical, pion/dtls v3 >= 3.0.0 < 3.1.13)

Pion DTLS selected the signature-verification primitive from the certificate's public-key type but derived the digest from the peer-controlled handshake signature scheme, so a signature constructed solely from an ECDSA P-256 certificate's public key was accepted by both `verifyKeySignature` (ServerKeyExchange) and `verifyCertificateVerify` (CertificateVerify), and the same forged signature was accepted for two different handshake messages, confirming verification was independent of the transcript. An attacker who can redirect the victim's DTLS handshake and has access to the peer's public certificate may impersonate that peer without its private key. For WebRTC, checking the SDP certificate fingerprint does not prevent this attack because the attacker presents the genuine peer certificate.

- **Fingerprint the primitive selection, not the certificate.** Grep the DTLS/TLS handshake code for where the verification primitive is chosen (key-type switch) and where the digest is derived (signature-scheme switch). If the two switches are independent, the same public key can be re-used across schemes. A peer-fingerprint check (SDP `fingerprint`, certificate pin) is not a proof-of-possession check: the attacker presents the genuine certificate.
- **Battery:** (1) forged signature over the ServerKeyExchange transcript using only the peer's public key; (2) the same forged signature over the CertificateVerify transcript; (3) the same forged signature over an unrelated message; (4) an attacker-controlled signature scheme with a mismatched hash (e.g., ECDSA P-256 cert with a SHA-512 signature scheme). A positive is a signature accepted that the verifier should have rejected.
- **Validation boundary:** disposable DTLS listener/client in a lab, no production WebRTC or TLS traffic; never capture real certificates. Pair with the page's earlier DTLS-fingerprint-validation rule: fingerprint validation is a separate control from signature-scheme validation.

## December 1 follow-up: node-forge multi-prime RSA keys read as two-prime keys, and nested DigestAlgorithm extra elements (CVE-2026-140099 / [GHSA-w73w-hhm4-q25p](https://github.com/advisories/GHSA-w73w-hhm4-q25p), low, node-forge <= 1.4.3; CVE-2026-85393 / [GHSA-2g46-22mc-6gwp](https://github.com/advisories/GHSA-2g46-22mc-6gwp), high, node-forge <= 1.4.0)

Two node-forge legs in the same RSA family, both in the key-parsing and signature-verification paths:

- **Multi-prime RSA keys read as two-prime keys** (low): `pki.privateKeyFromPem()` and `pki.privateKeyFromAsn1()` ignore the RSAPrivateKey version and the `otherPrimeInfos` field. A multi-prime RSA key (RFC 8017, version 1, with extra primes in `otherPrimeInfos`) is read with only its first two primes. Signatures made with such a key are invalid, and each one reveals a factor of the modulus to anyone who sees it: `gcd(s^e - EM, n) = p*q`, where `EM` is the PKCS#1 encoding of the signed message, which a verifier can compute. For a three-prime key (the usual case; OpenSSL with `rsa_keygen_primes:3`) this reveals the third prime and leaves a two-prime modulus of about two thirds of the size: for a 2048-bit key, a 1366-bit RSA modulus instead of 2048 bits.
- **Nested DigestAlgorithm extra elements** (high): RSASSA-PKCS1-v1_5 signature verification (`publicKey.verify()` with the default scheme, also used by X.509 certificate and PKCS#7 verification) ignored extra elements inside the nested DigestAlgorithm SEQUENCE of the DigestInfo. The fix for CVE-2026-33894 (GHSA-ppp5-5v6c-4jwp) added a check on the element count of the outer DigestInfo SEQUENCE only; `asn1.validate()` ignores extra children of the nested DigestAlgorithm SEQUENCE, so elements placed after the OID and NULL parameters were neither validated nor counted. They give an attacker a block of freely chosen bytes inside an accepted DigestInfo, enough to construct a signature that verifies for an arbitrary message without the private key when the public exponent is small (Bleichenbacher-style).

Durable axes:

1. **ASN.1 version and extension fields are not optional metadata.** The battery for any ASN.1 parser: check the version field, enumerate the extension fields, and verify that the parser rejects or handles them. A parser that reads a fixed subset of fields and ignores the rest is a trust-confusion surface. Fingerprint: grep the parser for `version` / `otherPrimeInfos` / `extension` and check whether the parser rejects or handles them.
2. **Nested SEQUENCE validation is a separate check from outer SEQUENCE validation.** The fix for CVE-2026-33894 checked the outer SEQUENCE's element count but not the nested DigestAlgorithm SEQUENCE's. Audit rule: for any ASN.1 validator, enumerate every nested SEQUENCE and check whether the validator counts or rejects extra elements at every level.
3. **Multi-prime RSA keys are a real deployment shape.** OpenSSL with `rsa_keygen_primes:3` produces three-prime keys. The battery for any RSA consumer: check whether the key is multi-prime, and if so, whether the parser reads the extra primes. A two-prime read of a three-prime key is a silent downgrade.

Validation boundary: disposable node-forge instance, synthetic multi-prime keys, no production keys; never capture real certificates.

## December 3 follow-up: Pion DTLS session-store and premature-caching client-auth bypasses (CVE-2026-135390 / [GHSA-cqhp-ggp7-58qj](https://github.com/advisories/GHSA-cqhp-ggp7-58qj), medium, pion/dtls v3 >= 3.0.0 < 3.1.13; CVE-2026-135389 / [GHSA-hhpj-h56m-9f2p](https://github.com/advisories/GHSA-hhpj-h56m-9f2p), medium, pion/dtls v3 >= 3.0.0 < 3.1.13)

Two same-day Pion DTLS legs, both in the session-resumption path, both bypassing client authentication:

- **Client sessions stored under a key derived from remote address and server name, not from role** ([GHSA-cqhp-ggp7-58qj](https://github.com/advisories/GHSA-cqhp-ggp7-58qj)): when an application shares a `SessionStore` between its outbound connections and its listener, a malicious server previously contacted by the application can reuse the outbound session to bypass the listener's authentication requirements. During DTLS 1.2 resumption, the listener looks up the peer-supplied session ID and accepts the returned session without checking which role created it. The attacker completes an outbound connection, retains the session secret, and reaches the application's listener; the listener accepts application data without running its normal PSK callback or client-certificate checks.
- **Sessions saved before the original handshake completes client authentication** ([GHSA-hhpj-h56m-9f2p](https://github.com/advisories/GHSA-hhpj-h56m-9f2p)): the server stores the session ID and master secret after processing ClientKeyExchange, before receiving and validating the client's Finished message and enforcing the final authentication checks. An attacker can omit the client Certificate message, send ClientKeyExchange, and leave the handshake unfinished; because the attacker participated in the key exchange, it knows the resulting master secret, and can open another connection and resume the cached session. The abbreviated handshake validates possession of that secret without enforcing the original client-authentication requirements.

Operator rules:

1. **Session-store role confusion is a standing differential.** When a client and server share a `SessionStore`, the same key space serves both roles. Battery: (1) complete an outbound connection to an attacker-controlled server; (2) reuse the resulting session ID against the listener; (3) confirm the listener accepts data without PSK/cert checks. Grep fingerprint: `SessionStore` shared between outbound and listener paths, and session lookup keyed on remote address + server name with no role tag.
2. **Session caching before Finished is a standing differential.** The server stores the session after ClientKeyExchange, before the client's Finished message and before the final authentication checks. Battery: (1) omit the client Certificate message; (2) send ClientKeyExchange; (3) leave the handshake unfinished; (4) resume the cached session on a new connection. Grep fingerprint: `SessionStore.Set` or equivalent called in the ClientKeyExchange handler, not in the Finished handler.
3. **Both legs are WebRTC-adjacent but not WebRTC-only** (the advisory notes they do not affect webrtc users). They apply to any pion/dtls application that shares a session store or caches sessions before handshake completion.

Validation boundary: disposable DTLS listener/client in a lab, no production WebRTC or TLS traffic; never capture real certificates.
