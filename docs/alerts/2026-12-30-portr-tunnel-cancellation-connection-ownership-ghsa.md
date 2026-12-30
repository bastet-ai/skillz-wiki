# Portr wave (1 GHSA): tunnel cancellation skips connection ownership

**Wave in one line:** an authenticated SSH client can cancel a different connection's remote forward, freeing a TCP port or unreserved HTTP subdomain for reassignment. The useful test is not just whether cancellation succeeds, but whether the original route changes owner while the first client remains connected.

## Scope and source confidence

- Global record: [GHSA-h7h4-qxxx-xwcm / CVE-2026-162590](https://github.com/advisories/GHSA-h7h4-qxxx-xwcm), an alias of [upstream GHSA-23hp-249v-5vj2](https://github.com/amalshaji/portr/security/advisories/GHSA-23hp-249v-5vj2), not a second finding.
- Upstream identifies server versions through 2.2.1, fixed in 2.2.2. This is an SSH transport authorization issue, not a break in SSH cryptography. Servers configured with `PORTR_TRANSPORT=websocket` do not start the affected SSH server.
- The attacker requires a valid server secret key. No unauthenticated access is established. HTTP-name takeover additionally requires that the released subdomain is not reserved.
- The [exact patch](https://github.com/amalshaji/portr/commit/cceaab4aa5d6f1792152a8e7582cda5406519e89) was committed on December 30, 2026 at 05:45 UTC; [2.2.2](https://github.com/amalshaji/portr/releases/tag/v2.2.2) was published at 06:54 UTC. Global advisory ingestion at 18:31 UTC is later that day, not the fix time.

**Verification performed for this page:** reviewed upstream advisory, release metadata, both tagged handler files, the patch and added regression test. Eleven static source assertions passed. The replay below is a proposed lab workflow; no vulnerable server, tunnel takeover, customer traffic or live secret was exercised.

## Boundary to trace

In the [2.2.1 handler](https://github.com/amalshaji/portr/blob/v2.2.1/internal/server/ssh/forward_handler.go), active forwards share an address-keyed map. Opening a forward receives the SSH context, but the cancellation dispatcher drops that context before looking up the requested address. A global resource selector becomes authority to close the selected listener.

The [2.2.2 handler](https://github.com/amalshaji/portr/blob/v2.2.2/internal/server/ssh/forward_handler.go) keys creation, lookup and cleanup by both the connection context and address. The added regression test opens a forward on one connection, attempts cancellation from another, then verifies that only the opening connection can remove its listener.

An important evidence trap: the fixed cancellation handler still returns a successful protocol reply when it finds no matching forward. **A successful SSH request acknowledgment does not prove an authorization failure.** Check listener state and synthetic route delivery independently.

## Prerequisites and inputs

Use an isolated server with no real clients or Internet-facing visitors, two disposable accounts in different teams, two distinct SSH connections, and two owned marker backends. Record:

- Server image/tag or commit and the active transport, separately from client version.
- A single permitted loopback listener/address, its dynamically assigned port, and any HTTP name's reservation state.
- Which account, team and connection created each forward.
- Expected backend marker `PORTR-A` or `PORTR-B`, plus the connection and route state before and after each action.

Do not enumerate ports, cancel third-party tunnels, claim shared subdomains or send credentials through the proof. A customer deployment needs explicit approval for this state-changing test; prefer a disposable reproduction instead.

## Replayable validation workflow

1. **Prove the baseline.** On connection A, create one test forward and send a single synthetic marker through it. Confirm delivery to backend A. Keep A connected and capture the server's exact bound address and port rather than guessing selectors.
2. **Separate identity from connection.** From connection B, request cancellation of that one lab forward using `cancel-tcpip-forward`. Record the request acknowledgment, but do not use it as the finding. Recheck the listener and deliver another marker through the original route.
3. **Observe the final state.** A missing listener supports unauthorized cancellation. Delivery to A supports isolation. Separately record whether A's SSH connection remains alive; a connected client is not proof that its listener still exists.
4. **Prove reassignment only if authorized.** In the same disposable lab, ask B to bind the released port, or the same explicitly unreserved HTTP name. Send one synthetic request and require the `PORTR-B` backend marker before reporting traffic redirection. A cancellation-only result does not establish takeover.
5. **Run fixed and own-owner controls.** On 2.2.2, B's cancellation must leave A's route delivering `PORTR-A`. A's own cancellation must still remove it. Include another connection using A's account: the patch binds to the creating connection, not merely to a username or team.
6. **Compare lifecycle paths.** Repeat only within the fixture for explicit cancellation and disconnect cleanup. Inspect map removal and any route-unregistration callback; confirm that an old connection's cleanup cannot remove a newer test route. Treat additional race/lifecycle questions as hypotheses, not disclosed findings.
7. **Restore and stop.** Close test connections, release marker routes and confirm no canary listeners or names remain. Do not convert the test into an availability campaign.

For source-oriented replay against an approved disposable checkout, inspect the change and run the narrowly named upstream tests:

```bash
git show cceaab4aa5d6f1792152a8e7582cda5406519e89 -- \
  internal/server/ssh/forward_handler.go \
  internal/server/ssh/forward_handler_test.go

go test ./internal/server/ssh \
  -run '^(TestForwardsAreKeptPerConnection|TestForwardHandlerCancelIsIdempotent)$' \
  -count=1
```

Those Go commands are proposed replay commands, not execution evidence from this publication. Review test dependencies and use a disposable environment before running them. The upstream test's permissive authentication and host-key callback are fixture conveniences, not production client settings.

## Evidence and reporting

| Case | Required observation | Reportable conclusion |
| --- | --- | --- |
| B receives success, A still serves its marker | Listener and backend delivery unchanged | No cancellation bypass demonstrated |
| B cancels A, original route stops serving | A's connection and route state recorded separately | Cross-connection cancellation |
| B binds released selector, original test route delivers B's marker | Single owned marker request, no real visitors | Reassignment and synthetic traffic redirection |
| Reserved HTTP name cannot be claimed | Reservation decision captured | Do not claim HTTP-name takeover for that configuration |
| Fixed B cancellation preserves A; A cancellation removes A | Same fixture and selector | Positive and negative ownership controls |

Keep secret keys, session identifiers and real HTTP bodies out of reports. Retain only redacted principal labels, version/transport evidence, permitted selectors and marker results. Avoid equating a scanner banner, a protocol acknowledgment or a client still marked connected with proof of the final routing impact.

## Reusable operator heuristic

Audit every resource lifecycle verb, not just creation. Reverse tunnels, temporary exports, worker leases and callback registrations can validate ownership on allocate/read while accepting a globally unique name during cancel/delete. Compare the authority tuple used at creation, explicit teardown and disconnect cleanup; then prove who receives the next synthetic request after the resource is released.
