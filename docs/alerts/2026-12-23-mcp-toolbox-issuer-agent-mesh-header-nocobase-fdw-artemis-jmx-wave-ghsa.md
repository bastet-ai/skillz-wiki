# MCP Toolbox issuer confusion and Agent Mesh header spoof wave (5 GHSAs): JWT issuer never validated

**Wave in one line:** Five advisories from the Dec 23 21:31Z GHSA wave that share one root shape, a trust decision made on a claim, header, or option the verifier never bound. Google MCP Toolbox verifies JWT signature and audience but not the issuer claim, so any JWT signed by a trusted JWKS from an unrelated tenant is accepted as a tool caller. Google Agent Mesh skips JSON-RPC body inspection when a client-supplied `X-Mesh-Mcp-Tool` header is present, so a header naming a tool the caller lacks replaces the body the policy actually reads. NocoBase `@nocobase/plugin-collection-fdw` spreads request values into the Database constructor and `require()`s the `dialectModulePath` option, turning a data-source test into code execution, while `blockTemplates:link` passes nested association values to `repository.create()` for any signed-in user. Apache Artemis accepts a direct JMX `MLet` MBean from a management-unauthorized client, loading attacker classes into the broker JVM, and its XPath selectors allow XXE.

## Operator guidance

- **Issuer-claim binding:** when you fingerprint an OAuth/OIDC/MCP auth provider, check that `iss` is validated, not only `aud` and signature. A JWKS trusted for multiple tenants is the precondition for cross-tenant token reuse.
- **Header-skip policy:** any middleware that branches on a client header to skip body inspection is a spoofing surface. Test the branch by sending the header with a body that names a different, more privileged operation.
- **Low-code option-to-require:** enumerate low-code plugin actions that spread request values into a constructor or config object, then check whether any option reaches a `require()`/import/dialect-module loader.
- **JMX MLet:** on Java brokers, a direct JMX connection from a non-management principal that can create `javax.management.loading.MLet` means class loading into the JVM, independent of broker RBAC.
- **XPath XXE:** message selectors or query filters that accept XPath are XML parsers; run an external-entity probe before trusting them as filters.

## References

- [Google MCP Toolbox issuer confusion GHSA-v55c-8xc9-hw7c](https://github.com/googleapis/mcp-toolbox/security/advisories/GHSA-v55c-8xc9-hw7c)
- [Google Agent Mesh header spoof GHSA-9pm9-gpc9-5mmw](https://github.com/google/agentmesh/security/advisories/GHSA-9pm9-gpc9-5mmw)
- [NocoBase FDW code exec GHSA-vmxm-9j2q-24hv](https://github.com/nocobase/nocobase/security/advisories/GHSA-vmxm-9j2q-24hv)
- [NocoBase block-template privilege GHSA-68jm-qj59-hjj8](https://github.com/nocobase/nocobase/security/advisories/GHSA-68jm-qj59-hjj8)
- [Artemis JMX MLet GHSA-gwwp-h7rh-53hh](https://github.com/apache/activemq-artemis/security/advisories/GHSA-gwwp-h7rh-53hh)
- [Artemis XPath XXE GHSA-7fwx-p72g-58c8](https://github.com/apache/activemq-artemis/security/advisories/GHSA-7fwx-p72g-58c8)
