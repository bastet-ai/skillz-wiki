# Apache Answer wave (3 GHSAs): saved relationships outlive content authorization

**Wave in one line:** Test the relationship graph, not just the question endpoint: bookmark creation and collection read-back, follow creation, and subsequent notification delivery are separate authorization boundaries.

## Confirmed scope and source evidence

The GitHub advisory batch was ingested on December 28, 2026. The advisories identify Apache Answer through 2.0.3 as affected and 2.0.4 as fixed. The [upstream 2.0.4 release](https://github.com/apache/answer/releases/tag/v2.0.4) was published December 21, 2026; ingestion is not the release date.

| Advisory | Boundary to validate | Stated impact |
| --- | --- | --- |
| [GHSA-624j-fhr5-vqf5](https://github.com/advisories/GHSA-624j-fhr5-vqf5), CVE-2026-107919 | Question identifier to bookmark and personal collection | Authenticated users can bookmark hidden or pending questions and retrieve unauthorized titles and metadata |
| [GHSA-rfmp-wmrx-3xgx](https://github.com/advisories/GHSA-rfmp-wmrx-3xgx), CVE-2026-108513 | Question identifier to follow relationship | Authenticated users can follow hidden, pending, or deleted questions and change follower counts without authorization |
| [GHSA-7437-5f55-fvcc](https://github.com/advisories/GHSA-7437-5f55-fvcc), CVE-2026-113462 | Existing follow relationship to later notification | Previous followers can receive question metadata after losing access |

The [collection fix](https://github.com/apache/answer/commit/bca2a69792a081574987c4798c316e37a3eb9010) introduces authorization context at both bookmark mutation and personal collection listing, and joins collection rows against question visibility. Its tests distinguish ordinary viewers from authors and moderators. Personal ownership of the collection is not sufficient authority over every referenced question.

The [follow and notification fix](https://github.com/apache/answer/commit/640a9ab2ccfbe659180619f817fd317e1b87712c) checks object visibility before creating a follow and filters recipients by current visibility before notification fan-out. Its regression tests retain author/moderator access while rejecting an ordinary user. Cancellation remains a distinct operation; do not mistake permission to remove an old relationship for permission to create one.

**Evidence boundary:** These are advisory and patch-review findings. The replay below is a proposed authorized lab workflow, not a claim that a vulnerable deployment was exercised or that every notification channel leaks.

## Prerequisites and inputs

- An explicitly authorized disposable Answer deployment, with version and plugin inventory recorded.
- Separate author, ordinary viewer, and moderator accounts. Keep anonymous access as an independent control where the site permits it.
- Synthetic questions containing unique title and body markers, plus known IDs supplied by the lab owner. Do not enumerate unknown IDs.
- Public, hidden, pending, deleted, and closed-public fixtures where supported. Establish each state's actual access policy before testing.
- A test notification destination owned by the engagement, with outbound mail/webhooks otherwise disabled.
- Sanitized UI-captured requests for direct reads, bookmark creation/removal, personal collections, follow creation/cancellation, and notification-producing actions. Derive routes and request shapes from the tested version instead of guessing them.

## Replay pattern

### 1. Establish independent access controls

Read each fixture as each principal through its ordinary question endpoint. Save status, application error, and marker presence. A successful HTTP response containing an authorization error is not successful access. Keep the author and moderator results separate from the ordinary viewer's expected denial.

### 2. Test denied object to new relationship

As the ordinary viewer, replay one captured bookmark request against a known restricted fixture. Read back the personal collection independently. Record both relationship creation and any returned marker; a mutation response alone does not prove disclosure.

Repeat once for follow creation and inspect the fixture's follower count through the authorized author account. Stop after the first canary state change. A count change proves unauthorized mutation, not necessarily body disclosure or account takeover.

### 3. Test existing relationship after revocation

While a marker question is public, create a legitimate bookmark and follow as the viewer. Change its visibility using the author or moderator account, then confirm direct viewer access is denied.

Re-read the viewer's collection. Trigger one harmless, supported notification-producing event on that question using an authorized account. Inspect only the owned notification destination for a newly generated title marker. Separate new delivery from historical notifications already received before revocation.

### 4. Compare operation and lifecycle branches

| Branch | Evidence to preserve |
| --- | --- |
| Restricted object, new bookmark | Mutation decision plus collection marker presence |
| Restricted object, new follow | Mutation decision plus before/after follower count |
| Public to hidden, existing bookmark | Direct denial plus current collection response |
| Public to hidden, existing follow | Direct denial plus newly generated notification |
| Ordinary viewer versus author/moderator | Principal-specific decisions, not a blanket hidden-content rule |
| Relationship cancellation | Separate cleanup permission and final absence of the lab relationship |

Repeat the same fixtures on 2.0.4 or an independently verified backport. Record the actual policy outcome rather than assuming all hidden content must disappear for its author or a moderator.

## Output and reporting

Use one row per principal, question state, relationship age, operation, and channel. Include sanitized request identifiers, current direct-read decision, metadata marker presence, counter delta, event time, delivery time, and fixed-build comparison. Keep full session tokens, cookies, private messages, and real question content out of evidence.

**Reusable hunting heuristic:** For any application with bookmarks, watches, favorites, collections, or subscriptions, test authorization at relationship creation, later projection, and asynchronous delivery. A denied primary object can still leak through a user-owned relationship or stale recipient list. Treat each projection and delivery channel as a hypothesis requiring its own canary proof.

Remove only the synthetic relationships and fixtures created for the lab. Do not trigger customer notifications, collect existing subscriber data, or turn a metadata finding into an unsupported full-content claim.
