# Rocket RTE Web: unauthenticated WebSocket traffic becomes server-side TCP

**Operator finding:** A browser terminal gateway can expose the server's network position without exposing an interactive terminal. Test the WebSocket relay's authentication and destination binding independently of the login page.

## Confirmed signal and dates

[CVE-2026-155261](https://www.cve.org/CVERecord?id=CVE-2026-155261) describes unauthenticated WebSocket-mediated TCP connections from Rocket Terminal Emulator Web Edition to destinations reachable by its server. [CISA added it to KEV on December 28, 2026](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-155261).

The [vendor notice](https://community.rocketsoftware.com/rocket-host-access-24/cve-2026-155261-rocket-te-web-rte-web-and-rocket-web-deployment-manager-wdm-security-vulnerabilities-update-36712) was first posted December 16 and updated December 22: RTE Web and Web Deployment Manager fixes are available in 10.3.1.5. Rocket says no RTE Desktop upgrade is required for the WDM issue. The CNA description still says all RTE Web 10.* versions are affected; do not translate that older wording into a claim that 10.3.1.5 remains vulnerable.

**Scope limit:** The public sources reviewed do not supply a verified relay route, frame schema or fixed-build authentication contract. Do not invent endpoint names or assume that WDM has the same relay implementation. The workflow below is a proposed authorized replay, not an exploit reproduced here.

## Prerequisites and inputs

- Explicit permission for both the gateway and one destination peer, including the gateway's outbound connection.
- Disposable affected and fixed RTE Web installations, or source/configuration access sufficient to identify the actual transport.
- A valid synthetic account for capturing a normal connection, and a separate clean client with no session, cookies or injected proxy credentials.
- One owned TCP listener with a fixed canary greeting, a one-connection limit and a short timeout. Bind it only to the lab network.
- Gateway-side connection logs and peer-side socket metadata. Use synthetic hostnames and a random non-secret marker.

Do not scan internal address ranges, contact cloud metadata, connect to customer mainframes, replay stored terminal sessions, or send real credentials. A lab peer can model otherwise-unreachable placement without touching another system.

## Recon: map the relay, not just the login page

1. Identify RTE Web from approved inventory, deployed artifacts or an owned instance. Record the installed build separately from any reverse-proxy banner.
2. In the disposable instance, capture one legitimate terminal connection using browser developer tools. Identify the actual WebSocket URL, negotiated subprotocol, destination-selection message and any token or cookie attached before application frames.
3. Inspect the corresponding client bundle or server handler when available. Trace where the remote host and port originate: fixed server-side profile, caller-selected profile ID, direct frame fields, URL parameters, or saved session configuration.
4. Map every transport variant actually present. Treat login HTML, upgrade handling, post-upgrade messages and backend connect operations as separate gates.
5. Record whether a front proxy adds credentials or limits destinations. Compare a direct lab connection only if that listener is explicitly in scope; do not bypass production network controls.

Bundle strings and a successful HTTP upgrade are recon evidence, not proof of an unauthorized TCP connection.

## Canary-only decision table

Use the captured **lab** message shape. Change only the identity state or the explicitly approved canary selector; do not develop a general-purpose tunnel.

| Case | Client identity | Destination | Required evidence |
| --- | --- | --- | --- |
| Positive control | Synthetic authenticated session | Configured owned peer | One gateway-origin connection and expected greeting |
| Authentication test | No cookie, token or proxy-injected identity | Same owned peer | Rejection before connect, or a correlated unauthorized connection |
| Destination binding | Synthetic authenticated session | Second explicitly approved canary selector | Server-side profile enforcement versus caller-directed selection |
| Fixed-build control | Same clean-client state | Same owned peer | Denial before the backend socket is opened |

Run sequentially with one connection per case. Stop once the unauthorized connection is demonstrated. If the implementation accepts an arbitrary host field, use only the pre-agreed canary value, not a list of targets.

Capture four stages separately: HTTP upgrade outcome, application-level acceptance, outbound socket creation and canary bytes returned to the client. An open WebSocket without a peer connection does not prove the CVE; a peer connection without returned bytes proves narrower outbound reachability, not a bidirectional tunnel.

## Reporting and reusable heuristic

Record the product/build evidence, transport route discovered locally, credential state, proxy path, canary selector source, sanitized frame shape, gateway egress identity, peer timestamp and fixed-build comparison. Redact session cookies, stored connection profiles and terminal data.

Separate these claims:

1. The anonymous client reaches a transport handler.
2. The handler causes a connection from the server's network position.
3. The client can exchange canary bytes through that connection.
4. A named application or segmentation policy is crossed.

Only report the stages actually observed. This issue does not by itself establish command execution, mainframe authentication bypass, credential recovery or arbitrary filesystem access.

Apply the same review question to browser SSH/RDP/serial consoles and remote-access gateways: **does the WebSocket backend authorize the caller and bind the destination before opening a socket, or merely rely on the page that normally creates it?** Protocol reachability and user authentication are different boundaries.

**Verification status:** Primary vendor notice, CNA record and current KEV entry were retrieved and compared. No vulnerable gateway, relay frames, backend sockets or exploit were executed during this scan. Website build and hosting verification are separate from product validation.

## Primary sources

- [Rocket December 22 update and fixed build](https://community.rocketsoftware.com/rocket-host-access-24/cve-2026-155261-rocket-te-web-rte-web-and-rocket-web-deployment-manager-wdm-security-vulnerabilities-update-36712)
- [CVE record and CNA description](https://www.cve.org/CVERecord?id=CVE-2026-155261)
- [Machine-readable CNA record](https://cveawg.mitre.org/api/cve/CVE-2026-155261)
- [CISA KEV entry](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-155261)
