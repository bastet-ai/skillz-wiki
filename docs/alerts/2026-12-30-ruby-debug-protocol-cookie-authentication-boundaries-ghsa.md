# Ruby debug wave (2 GHSAs): alternate protocols skip the listener cookie

A reachable Ruby debugger is a process-control surface, not just a source viewer. Two advisories show independent authentication gaps on a cookie-protected listener: alternate debugger protocols never checked the cookie, while the native greeting could skip its check with an absent-cookie representation. The durable operator workflow is to inventory every protocol sharing a listener and test credential presence separately from credential correctness.

## Confirmed scope and chronology

- [GHSA-7r39-x8rp-x2hf / CVE-2026-162279](https://github.com/ruby/debug/security/advisories/GHSA-7r39-x8rp-x2hf): DAP and CDP clients could reach the debuggee without the configured cookie.
- [GHSA-wg5r-4h8f-3w25 / CVE-2026-162280](https://github.com/ruby/debug/security/advisories/GHSA-wg5r-4h8f-3w25): the native greeting treated the no-cookie sentinel as a reason not to check the configured cookie.
- Both upstream advisories identify **debug 1.11.2** as fixed. The [shared patch](https://github.com/ruby/debug/commit/868870de106aff824932d81a7af342a27d379413) and upstream disclosure are dated December 10, 2026; the [release](https://github.com/ruby/debug/releases/tag/v1.11.2) was published that day. December 30 global ingestion is not a new upstream disclosure.
- Remote debugging must be explicitly opened. The default private Unix-domain socket and default loopback TCP bind do not establish Internet exposure. A listener without a configured cookie accepts clients intentionally; that is not this bypass.

## Prerequisites and inputs

Use a disposable Ruby application and an explicitly approved debugger listener. Record the package version, transport, bind address, socket-directory permissions, cookie-enabled state and network reachability from the test principal. Use a fake cookie and an application containing only a fixed marker value. Do not attach to production debuggees or inspect real process state.

The relevant question is whether an untrusted principal can reach a listener that relies on its cookie. Loopback can still be reachable by other local users; prove the actual caller boundary rather than inferring it from the address alone.

## What the patch establishes

The [server implementation](https://github.com/ruby/debug/blob/v1.11.2/lib/debug/server.rb) branches on the initial greeting before selecting native, DAP or CDP handling. The fix:

1. Checks every supplied native cookie, including the sentinel representation.
2. Tracks whether the native greeting contained a cookie and checks the missing case explicitly.
3. Rejects DAP and CDP when a cookie is configured, because those greetings cannot carry it.
4. Closes the rejected connection when greeting validation fails.

Do not describe the fixed alternate protocols as newly cookie-authenticated. They are refused under cookie-enabled configuration. A configured value, an omitted field and an explicit no-value representation are separate parser states.

## Authorized validation workflow

1. **Establish a valid baseline.** Connect with the native client and the fake configured cookie. Record only the session-ready indicator; do not evaluate Ruby or read application variables.
2. **Test native field states.** In the disposable fixture compare correct, incorrect, omitted and explicit no-cookie inputs. Keep protocol version and other greeting fields identical. A version error does not prove the cookie gate worked.
3. **Test alternate protocol dispatch.** Use initialization-only DAP and CDP fixtures from the upstream test suite. Do not send evaluate, launch, attach-to-another-process or filesystem requests. Under cookie-enabled fixed configuration, both paths should be rejected before protocol activation.
4. **Prove rejection and recovery.** Check connection closure, absence of session readiness and the specific server-side rejection category. Then reconnect with the valid native client. A timeout, failed probe or dead debuggee is not a passing authentication control.
5. **Compare configuration and release controls.** Repeat the decision table on the affected lab artifact and 1.11.2. Treat cookie-disabled acceptance as a configuration control, not an additional vulnerability. Use separate throwaway processes where necessary so one protocol cannot leave state for the next.

The [upstream cookie regression suite](https://github.com/ruby/debug/blob/v1.11.2/test/console/cookie_test.rb) supplies wrong, sentinel, omitted, DAP, CDP and valid native cases. Review its fixture setup before adapting it; it starts a local disposable debuggee. Do not copy its network probes onto an unapproved host.

## Evidence and reporting

Capture this table with synthetic data only:

| Version | Transport / caller | Cookie configured | Protocol | Input state | Session ready | Connection closed | Rejection category |
| --- | --- | --- | --- | --- | --- | --- | --- |
| exact lab build | approved local peer | yes / no | native / DAP / CDP | valid / wrong / absent / no-value | yes / no | yes / no | sanitized category |

Report reachable debugger authority separately from observed execution. Upstream reports arbitrary Ruby execution after unauthorized admission; a handshake-only replay proves admission, not a command execution event. Do not retain cookies, prompts, stack frames, environment values or debuggee memory.

**Reusable heuristic:** when one port multiplexes protocols, compare authentication coverage before and after dispatch. Then test every accepted representation of missing credentials, not only a deliberately wrong value.

## Verification boundary

This page is based on primary advisories, the exact shared patch, tagged source, release metadata and upstream regression tests. Local static source assertions were executed. Ruby is unavailable on the review host, so neither the upstream Ruby tests nor a vulnerable debugger were executed. The lab workflow above is proposed validation, not a claimed exploit reproduction.
