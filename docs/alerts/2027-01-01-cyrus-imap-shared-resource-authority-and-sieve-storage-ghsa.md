# Cyrus IMAP wave (4 GHSAs): shared access becomes permission-changing authority

**Wave in one line:** Test the difference between using a shared resource, administering its permissions, retaining access after revocation, and naming the file used to store an automation script.

## Confirmed sources and boundaries

The [vendor's 3.12.5 release notes](https://www.cyrusimap.org/imap/download/release-notes/3.12/x/3.12.5.html) identify four CVE fixes:

| Advisory | Boundary |
|---|---|
| [GHSA-2xjf-92jw-2fww / CVE-2026-111859](https://github.com/advisories/GHSA-2xjf-92jw-2fww) | JMAP `Mailbox/set shareWith` lets a sharee change mailbox permissions without administrative rights. Affected: 3.2.0 through 3.12.4. |
| [GHSA-vjvg-h8f5-2879 / CVE-2026-61914](https://github.com/advisories/GHSA-vjvg-h8f5-2879) | Calendar `mayWriteOwn` permits changes to events organized by somebody else. The vendor also identifies event destruction. Fixed: 3.12.5. |
| [GHSA-q2fr-f7g3-mrvf / CVE-2026-111860](https://github.com/advisories/GHSA-q2fr-f7g3-mrvf) | An appended message's Subject supplies an unchecked script filename through the special `#sieve` mailbox. Affected: 3.6.0 through 3.12.4. |
| [GHSA-6vp5-p2w5-2wx8 / CVE-2026-111857](https://github.com/advisories/GHSA-6vp5-p2w5-2wx8) | Overlong JMAP blob GUID decoding overflows a fixed buffer. Affected: 3.0.0 through 3.12.4. No overflow replay is included here. |

The vendor additionally documents retained access on an already-selected mailbox after revocation, without a CVE. Do not count that behavior as a fifth GHSA. [Release 3.12.5](https://github.com/cyrusimap/cyrus-imapd/releases/tag/cyrus-imapd-3.12.5) was published November 17, 2026; January 1, 2027 is global advisory ingestion, not the release date. Cyrus IMAP and Cyrus SASL are separate products.

## Prerequisites and inputs

Use an explicitly authorized disposable mail server with JMAP and the relevant sharing features enabled. Create three lab principals: owner A, restricted sharee B, and initially unshared C. Use only synthetic mail, calendars, addresses, and scripts. Record exact package revision, enabled transports, account IDs, resource IDs, effective ACLs, and session lifetime.

Do not discover real mailbox names, inspect messages, forward mail, send invitations outside the lab, or change production sharing. Keep requests, responses, and tokens local; publish redacted decision tables, not credentials.

## 1. Separate resource use from permission administration

Proposed replay, using the same synthetic mailbox throughout:

1. As A, create a mailbox containing one harmless marker and grant B read access only. Confirm C cannot read it.
2. As B, confirm the ordinary marker read succeeds. This is the positive control, not a finding.
3. Submit one `Mailbox/set` sharing update that proposes an additional harmless lab permission for B or C. Use the deployment's supported extension schema; do not assume another implementation exposes the same nonstandard field.
4. As A, read back the authoritative ACL. Independently check the proposed recipient's effective access to the marker.
5. Restore the fixture as A and repeat on 3.12.5. Capture any method-level failure and verify that the ACL and recipient access remain unchanged.

A successful HTTP status is insufficient: distinguish transport acceptance, JMAP method result, stored ACL mutation, and effective access. For calendar testing, create separate A-organized and B-organized marker events, give B only the documented own-event permission, and compare a reversible title edit. Never delete an event to establish impact.

## 2. Put revocation on the same test timeline

Hold B's existing selected-mailbox session open. After A removes the share, compare a marker-only read through that session with a fresh B session. Add a newly created post-revocation marker to avoid mistaking a cached message for a server read. Record the revocation acknowledgment, session identity, request time, and whether the server returned the new marker.

Use only a disposable fixture and a fixed-version control. This tests ongoing authorization separately from login, token validity, or initial mailbox selection. Do not retain a real revoked session to continue reading customer mail.

## 3. Trace script naming before allowing a filesystem effect

For an approved lab with the special Sieve mailbox available, first substitute a denied file-operation recorder or inspect the exact source call site. Compare an ordinary script label with separator-bearing and parent-component labels using a synthetic Subject. Record the derived name, configured script root, normalized final target, and operation that would occur. Do not publish a ready-to-send traversal message.

Only if separately authorized, permit one write to an exact canary outside the script directory but inside a disposable lab parent. Do not overwrite or activate another user's script, send mail through it, target system paths, or infer command execution. Restore the fixture and compare the fixed version. An application error is not proof that no write occurred; verify the canary and operation log.

## Output and verification status

Report one row per principal, method, resource owner, requested operation, effective right, session state, and observed sink. Separate permission escalation, event ownership drift, stale-session access, and outside-root storage. Keep the blob memory-safety advisory as a version-inventory lead, not an implied RCE demonstration.

This page is based on vendor release-note and advisory review. The workflow is proposed, not a locally executed Cyrus exploitation result. Site build and hosting checks validate this documentation artifact, not the vulnerable server behavior.
