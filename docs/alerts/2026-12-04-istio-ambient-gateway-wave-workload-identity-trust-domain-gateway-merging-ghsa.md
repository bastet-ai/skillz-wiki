# Istio ambient/gateway wave (9 GHSAs): workload identity, trust domains, and gateway merging

**Wave in one line:** A coordinated Istio wave (published 2026-12-04, CVE-2026-145366..145372 plus CVE-2026-144418/144419) exposes a mis-encoded SAN impersonation, a ztunnel trust-domain conversion gap, three istiod panic/OOM paths reachable with namespace-scoped permissions, a strict-gateway-merging annotation bypass, a fail-open BackendTLSPolicy, and an HTTP/2 method-case bypass on AuthorizationPolicy.

## Workload identity impersonation via a mis-encoded SAN (GHSA-jjv7-h974-mjch / CVE-2026-145366, high, 8.2)

`ExtractIDsFromSAN` in `security/pkg/pki/util/san.go` matched on the ASN.1 tag number alone, ignoring the class and constructed bit, and an unmapped tag fell through to a DNS identity. An entry in another class with tag 6 (application-class `0x46`, constructed `0xa6`), or a `spiffe://` value carried in a dNSName/rfc822Name slot, was returned as an identity. Go `crypto/x509` and the TLS layer surface only the single legitimate URI, so TLS verification and the signer's own authorization check never see the extra entry. The signer authorizes only the real identity, the issuer copies the whole SAN into the leaf, and istiod's client-certificate authenticator (CA gRPC server and XDS mTLS) then acts on the extra one. The impersonated identity can be any namespace/service account that passes the Kubernetes SubjectAccessReview for listing secrets in that namespace, not only istiod's.

Operator rules:

1. **SAN parsing is a trust boundary.** On any external signer path (cert-manager `istio-csr`, custom CA), the CSR SAN is attacker-controlled bytes. Enumerate the signer's SAN handling: does it validate the ASN.1 class and constructed bit, or match on tag number alone? A mis-encoded SAN that the signer copies verbatim into the leaf is a workload-identity impersonation primitive.
2. **The impersonated identity is the attacker's target.** The impersonated identity can be any namespace/SA that passes SubjectAccessReview for listing secrets in that namespace. Sweep SDS/CA-gRPC/XDS-mTLS paths for the extra identity and confirm which secrets are reachable.
3. **Built-in Istio CA and plugged-in `cacerts` are not affected** (istiod builds the SAN from the authenticated caller). The exposure is external signers only.
4. **Validation boundary:** lab Istio cluster with cert-manager `istio-csr`, synthetic CSR with a mis-encoded SAN, marker-only canary; never validate production data.

## ztunnel does not enforce AuthorizationPolicy trust domain restrictions (GHSA-2crx-44xc-8wq7 / CVE-2026-145367, medium)

In ambient mode, `istiod` does not correctly convert the `trustDomains` and `notTrustDomains` source fields, or the `source.trustDomain` condition, of an `AuthorizationPolicy` into the policy that ztunnel enforces. `handleRule` in `pilot/pkg/serviceregistry/ambient/authorization.go` builds each source match from IP blocks, namespaces, service accounts and principals. It never reads `trustDomains` or `notTrustDomains`.

| Policy | Behavior in ztunnel |
| --- | --- |
| `DENY`, source sets only trust domain fields | The source becomes an empty match, which ztunnel never matches. If the rule has no other source, the whole rule never matches, including any `to` or `when` restrictions in it. |
| `DENY`, trust domain fields combined with another field, such as `namespaces` | Only the other field is enforced. The rule denies more traffic than requested. |
| `ALLOW`, source sets only trust domain fields | The source never matches. Traffic that should be allowed through it is not. |
| `ALLOW`, trust domain fields combined with another field | Only the other field is enforced. Callers outside the requested trust domains, or in excluded ones, can be admitted. |

Operator rules:

1. **Ambient-mode AuthorizationPolicy is not the same as sidecar AuthorizationPolicy.** The conversion layer is a separate code path; a policy that looks correct in the sidecar model can be silently wrong in ambient mode. Sweep every `trustDomains`/`notTrustDomains`/`source.trustDomain` rule against the ztunnel-enforced policy, not the sidecar-enforced one.
2. **Policy status does not report the gap.** The policy status can show that the policy is attached to ztunnel even when the trust-domain fields are ignored. Do not trust the status; test the actual enforcement.
3. **Validation boundary:** lab ambient-mode cluster, synthetic AuthorizationPolicy with trust-domain-only source, marker-only canary; never validate production data.

## istiod panic/OOM paths reachable with namespace-scoped permissions (GHSA-g435-phf9-7g5m / CVE-2026-145371, GHSA-r567-vfff-9c27 / CVE-2026-145368, GHSA-vwc3-94w5-r373 / CVE-2026-145372, GHSA-7vw6-2xxx-fch6 / CVE-2026-145370, all high)

Four distinct paths let a namespace-scoped actor crash or OOM the shared control plane:

- **DNS ServiceEntry with no endpoints** (CVE-2026-145371): a DNS or DNS_ROUND_ROBIN ServiceEntry enrolled in a waypoint that resolves to no endpoints makes istiod panic with a nil pointer dereference while generating the waypoint's inbound clusters. Any user who can create a ServiceEntry in a namespace that uses a waypoint can trigger it.
- **xDS NACK for an unsubscribed resource type** (CVE-2026-145368): a discovery request with `error_detail` set for a resource type the stream never subscribed to makes istiod dereference a nil pointer and exit. Both the state-of-the-world and delta ADS paths are affected. The plaintext xDS port 15010 requires no authentication, so any workload that can reach istiod can crash the control plane, and repeating the request keeps it down.
- **Gateway API disabled + gateway-name label or cross-namespace credentialName** (CVE-2026-145372): when Kubernetes Gateway API support is disabled (`PILOT_ENABLE_GATEWAY_API=false`), istiod can be made to panic with a nil pointer dereference through either of two paths: adding the `gateway.networking.k8s.io/gateway-name` label to an injected workload pod (panic while generating the pod's inbound listeners), or creating an Istio `Gateway` (`networking.istio.io`) whose TLS `credentialName`/`credentialNames` (or a `kubernetes-gateway://` `caCertCredentialName`) references a Secret in another namespace (panic while merging gateway servers for the gateway proxy). Both can be triggered with namespace-scoped permissions alone, and the resulting crash-loop is self-sustaining: it continues after the attacker loses access, until the label or the `Gateway` resource is removed.
- **Unbounded JWKS fetch** (CVE-2026-145370): istiod's JWKS resolver reads remote JWKS and OpenID discovery HTTP responses with no size limit. A principal able to create or update a `RequestAuthentication` can point `jwksUri` (or `issuer`, for OpenID discovery) at an endpoint that returns an arbitrarily large response, causing istiod to buffer the entire body in memory and be `OOMKilled`. Because this runs in istiod's default JWKS fetch mode and the background refresher re-fetches the malicious endpoint after every restart, istiod enters a crash loop and stops distributing configuration to the whole mesh.

Operator rules:

1. **The control plane is a shared resource.** A namespace-scoped actor with the ability to create a ServiceEntry, label a pod, create a Gateway, or update a RequestAuthentication can crash or OOM the whole mesh. Sweep every namespace-scoped write path against the control plane.
2. **Crash-loops are self-sustaining.** The panic/OOM continues after the attacker loses access, until the label or resource is removed. The attacker does not need to keep the resource; they need to create it once.
3. **The plaintext xDS port 15010 requires no authentication.** Any workload that can reach istiod can crash it. Sweep the xDS port for the nil-deref path.
4. **Validation boundary:** lab Istio cluster, synthetic ServiceEntry/Gateway/RequestAuthentication, marker-only canary; never validate production data.

## Strict gateway merging bypass via internal annotations (GHSA-94hp-7c48-x2x3 / CVE-2026-145369, medium)

Istio validation rejects the internal annotations `internal.istio.io/parent-namespace` and `internal.istio.io/parents` when users set them, but it does not reject `internal.istio.io/gateway-semantics` and `internal.istio.io/service-account-name`. A user who can create an Istio `Gateway` in one namespace can set these two annotations to make the `Gateway` look like one generated by the Kubernetes Gateway API controller. This bypasses the strict gateway merging protection (`PILOT_ENABLE_STRICT_GATEWAY_MERGING`, enabled by default), so the `Gateway` is merged into a managed Gateway API gateway proxy in a different namespace. Because istiod reads these annotations from stored resources and trusts them at merge time, a `Gateway` stored before the fix, or created while the validation webhook was unavailable, was also exploitable.

Operator rules:

1. **Internal annotations are a trust boundary.** The validation wrapper rejects two of four internal annotations; the other two are user-settable. Sweep every internal annotation on the Gateway resource against the validation wrapper.
2. **Stored resources are trusted at merge time.** A `Gateway` stored before the fix, or created while the validation webhook was unavailable, is exploitable even if the webhook is now healthy. Sweep stored resources, not just new ones.
3. **Validation boundary:** lab Istio cluster, synthetic Gateway with user-set internal annotations, marker-only canary; never validate production data.

## BackendTLSPolicy fails open to plaintext on sidecars (GHSA-qm8v-g4f9-qhjx / CVE-2026-144418, medium)

When a BackendTLSPolicy's `caCertificateRefs` cannot be resolved, sidecar proxies drop the upstream TLS transport socket and send traffic in **plaintext** instead of blocking it (fail open), defeating the encryption and CA validation the policy required. An on-path attacker can read or modify that traffic. Gateway proxies are not affected; they fail closed. The downgrade is silent; only `ResolvedRefs=False` on the policy signals it.

Operator rules:

1. **Fail-open is the default for unresolved references.** Sweep every BackendTLSPolicy with a `caCertificateRefs` that may not resolve (missing ConfigMap, wrong namespace, deleted secret). The sidecar sends plaintext; the gateway fails closed.
2. **The downgrade is silent.** Only `ResolvedRefs=False` on the policy signals it. Sweep the policy status, not just the traffic.
3. **Validation boundary:** lab Istio cluster, synthetic BackendTLSPolicy with unresolved `caCertificateRefs`, marker-only canary; never validate production data.

## AuthorizationPolicy method rules bypassed over HTTP/2 by changing the method case (GHSA-w44g-8m76-8gc5 / CVE-2026-144419, high)

An `AuthorizationPolicy` `DENY` rule with `methods` (or an `ALLOW` rule with `notMethods`) is compiled to a case-sensitive `:method` matcher. Over HTTP/2 a request whose method differs only in case (e.g. `post` instead of `POST`) does not match the rule and is forwarded to the workload, bypassing the authorization policy. HTTP/1.1 is not affected because the codec rejects non-uppercase methods before authorization.

Operator rules:

1. **HTTP/2 method case is a trust boundary.** Sweep every AuthorizationPolicy `DENY`/`notMethods` rule against HTTP/2 with mixed-case methods. The HTTP/1.1 codec rejects non-uppercase methods before authorization; HTTP/2 does not.
2. **ALLOW with explicit `methods` allow-list is the safe shape.** A case-mismatched method does not match the allow-list and is denied. Prefer `ALLOW` policies with an explicit `methods` allow-list over `DENY`/`notMethods` rules.
3. **Validation boundary:** lab Istio cluster, synthetic AuthorizationPolicy with `DENY`/`notMethods`, marker-only canary; never validate production data.

## Tracked no-publish

- filelock batch (GHSA-jcqr-c9r9-vgjh, GHSA-5qxg-3g64-7g62, GHSA-fmp2-7mgr-gp5h, GHSA-x9cq-qqfm-8972, GHSA-7mx6-8qvh-pvc4, GHSA-gqj6-5294-r46r, GHSA-hjx8-83j4-9x3q, GHSA-x3f4-g3q6-f985, GHSA-69rv-9gxw-r2jh, GHSA-gvhc-qmqx-22pq, GHSA-vggp-mrgc-7g8j, GHSA-j77v-qg7h-37qr, GHSA-v72p-9mx4-gh3c, GHSA-h4mc-mqxc-5vrm, GHSA-6hxh-7x44-pwfg, GHSA-8f2v-28m2-26xx, GHSA-f37p-fqrx-f498, GHSA-q5j8-xrw5-8mhf, GHSA-8gxc-gmm5-cjc4, GHSA-jw9g-h6rh-jp8v, GHSA-qm8v-g4f9-qhjx): Windows/Linux lock-file correctness issues, no reusable operator workflow beyond the filelock class already covered.
- GHSA-4grx-2x9w-596c (Duplicate Advisory: Marvin Attack): duplicate, no-publish.

## Validation boundaries

All proofs in this page are lab-only, synthetic, and marker-only. Never validate production data, never collect real tokens, never mutate live resources.

## December 11 follow-up: Kubeflow Model Registry Istio AuthorizationPolicy presence-only match (GHSA-r7g8-78wq-m666 / CVE-2026-63631, critical, 3.3)

The Kubeflow Model Registry core REST server performs no authentication or authorization of its own. It never reads the caller identity; the only `Authorization` reference anywhere in the server is a CORS allowlist. Tenancy is meant to be enforced by deploying one Model Registry per profile namespace and by the Istio AuthorizationPolicy shipped in `options/istio`. That policy contains a rule that allows any request carrying a non-empty `Authorization` header as long as it does not also carry a `kubeflow-userid` header, with no constraint on the caller principal or source namespace, and the project ships no RequestAuthentication to validate the token. Because Istio ALLOW policies are additive, this rule widens access past the per-namespace owner-only baseline: any pod in any namespace can present its own ServiceAccount token, omit the `kubeflow-userid` header, and reach another tenant's Model Registry to read, modify, and remove its registered models, versions, and artifacts. The core server has no application-layer authorization; the generated router installs only a logger and a CORS handler; the one custom middleware rejects null bytes only.

Operator rules:

1. **Presence-only AuthorizationPolicy is a standing bug shape.** For any Istio/Envoy/service-mesh authorization policy that matches on header presence (`Authorization: *`) without validating the token or the caller principal, every in-mesh pod with a mounted ServiceAccount token satisfies the rule. Sweep every AuthorizationPolicy rule that matches on header presence against the actual enforcement path, not the policy YAML.
2. **The core server has no application-layer authorization.** The only `Authorization` reference in the server is a CORS allowlist; the one custom middleware rejects null bytes only. Sweep the server's middleware chain for the absence of a caller-identity check.
3. **No RequestAuthentication resource exists in the manifests.** The bearer token is never validated. Sweep the manifests for a RequestAuthentication resource; its absence means the token is decorative.
4. **Validation boundary:** lab Istio cluster, synthetic AuthorizationPolicy with presence-only match, marker-only canary; never validate production data.
