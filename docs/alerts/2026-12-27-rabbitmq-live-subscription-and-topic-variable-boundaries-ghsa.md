# RabbitMQ wave (2 GHSAs): topic ACLs miss live subscriptions and wildcard identities

**Wave in one line:** Test broker authorization across both time and grammar boundaries: an established consumer can outlive its permission, while an identity placeholder can become a topic wildcard even when regex handling is not the problem.

## Sources and version scope

- [Live-subscription advisory, GHSA-rq8p-wfrv-3m72](https://github.com/rabbitmq/rabbitmq-server/security/advisories/GHSA-rq8p-wfrv-3m72), globally indexed as [GHSA-4pgp-rcrc-xp2r / CVE-2026-160623](https://github.com/advisories/GHSA-4pgp-rcrc-xp2r).
- [Topic-variable advisory, GHSA-qfch-6w85-wxqj](https://github.com/rabbitmq/rabbitmq-server/security/advisories/GHSA-qfch-6w85-wxqj), globally indexed as [GHSA-qgjp-f7j5-hq8j / CVE-2026-160624](https://github.com/advisories/GHSA-qgjp-f7j5-hq8j).
- [Permission-change patch](https://github.com/rabbitmq/rabbitmq-server/commit/2ca8a56f11889f407f9aa3e873a3a01c10946734) and [variable-expansion patch with MQTT/STOMP tests](https://github.com/rabbitmq/rabbitmq-server/commit/158acb26692a50b9b8da932fdbec51b8eb8d8792).

Both upstream advisories were published December 16, 2026; global advisory ingestion occurred December 28 UTC, December 27 PST. This is not a new December 28 vendor disclosure. Upstream lists affected branches starting at 3.13.0, 4.1.0, 4.2.0, 4.3.0 and 4.4.0, with respective fixes in 3.13.23, 4.1.19, 4.2.14, 4.3.9 and 4.4.2.

## Prerequisites and inputs

Use an isolated broker, MQTT enabled, a disposable virtual host, a low-privilege subscriber, and a separately controlled publisher and administrator. Record broker version, enabled transports, auth backend, topic-permission templates, MQTT version, QoS and session settings. No production subscriptions or customer messages belong in this workflow.

**Execution status:** upstream advisories, exact patches and regression-test changes were source-reviewed. The broker replays below are proposed lab procedures, not locally reproduced exploit claims.

## 1. Revocation must reach the already-running consumer

The reporter found that an existing MQTT subscription still received after topic read permission changed, although fresh subscriptions and persistent-session resume failed closed. The patch routes CLI and HTTP permission updates through wrappers that close connections when stored values change. Reapplying identical values does not close connections; legacy internal setters remain for compatibility.

### Canary replay

1. Create a run-specific topic namespace with two harmless marker payloads, one before and one after revocation. Never reuse a live topic.
2. Grant the subscriber read access only to that namespace. Establish a QoS 1 subscription and verify the first marker arrives.
3. Through the lab administrator, replace its read rule with a disjoint canary namespace. Capture the effective rule and change time.
4. Publish the second marker only after the change completes. Record receipt time and connection status without reconnecting the subscriber.
5. Separately attempt a fresh subscription and a persistent-session resume. Compare them with the original live connection rather than treating any single denied request as proof of complete revocation.
6. Repeat on a fixed branch. Include an unchanged-rule update as a control, then an actual rule change. Where clustered deployment is in scope, keep the client connected to a different node from the management request.

Record only marker IDs, timestamps, session mode, policy before/after, and sanitized denial/disconnect results. A buffered pre-change message is not evidence of post-change access.

## 2. Identity data must remain literal in the next grammar

The variable patch rejects read checks when a referenced variable contains a dot-separated part exactly equal to `*` or `#`. Its tests distinguish embedded characters such as `dev*1`, unused variables, write checks, MQTT subscription filters and STOMP usernames. Do not reduce this to generic regex injection: the next interpreter is the topic-binding grammar.

### Canary decision table

Build a dedicated template binding an identity placeholder to a run-specific namespace. Seed only two synthetic sibling identities and their marker topics.

| Control | Question |
| --- | --- |
| Ordinary identity | Can it receive its own marker but not its sibling's? |
| Referenced wildcard-word identity | Does a wildcard subscription widen access beyond that identity? |
| Embedded wildcard character | Is a literal-looking identity distinguished from a whole wildcard word? |
| Placeholder absent from rule | Is rejection actually tied to variable use? |
| Read versus write | Are binding authorization and publish authorization being conflated? |
| Fresh versus resumed session | Does retained subscription state bypass the new decision? |

Keep MQTT wire filter syntax separate from the broker's internal dot-separated binding representation. Do not copy one notation blindly into the other. Test STOMP only if enabled and separately authorized; a shared backend does not prove every transport is exploitable.

## Reporting heuristic

Report the exact policy template, identity value, translated binding/filter, session lifecycle and post-change marker result. Distinguish missing invalidation from grammar confusion and from deliberately broad ACLs. Stop at synthetic sibling-marker delivery, restore disposable policy state, close lab clients and remove the test virtual host. Never enumerate real topics or capture retained business messages.
