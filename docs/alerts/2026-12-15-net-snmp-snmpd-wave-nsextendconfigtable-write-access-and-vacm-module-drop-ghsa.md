---
title: Net-SNMP snmpd wave (2 GHSAs): nsExtendConfigTable write access and VACM module drop
---

# Net-SNMP snmpd wave (2 GHSAs): nsExtendConfigTable write access and VACM module drop

**Wave in one line:** Net-SNMP snmpd 5.10.pre1/pre2 shipped two independent ways to run commands as the snmpd user (typically root) from an unauthenticated or low-privilege SNMP writer: a missing VACM access-control module in Linux builds lacking `netlink/route/addr.h`, and an `ENABLE_EXTEND_WRITE_ACCESS` guard that never fires. Both legs end at the same sink, `nsExtendConfigTable`, so the fix is the same sweep: enumerate the SNMP write surface and test every writable community string and SNMPv3 user against the `nsExtendConfigTable` row.

Sources: [GHSA-68qg-5vwx-p35c](https://github.com/advisories/GHSA-68qg-5vwx-p35c) / CVE-2026-151973 (critical 9.8, Net-SNMP snmpd 5.10.pre2 before 5.10.rc2) and [GHSA-cj5w-vjxq-g6ch](https://github.com/advisories/GHSA-cj5w-vjxq-g6ch) / CVE-2026-151974 (high 8.8, Net-SNMP snmpd 5.10.pre1 before 5.10.rc2).

!!! warning "Authorized scope only"
    SNMP is a management protocol, not a web app. Probe only snmpd instances you are authorized to test. The snmpd process runs as root or a dedicated service account; a write to `nsExtendConfigTable` executes the command as that user. Never create a row that runs a destructive command on a production snmpd. Use a disposable snmpd or a marker command (`touch /tmp/marker`) on a lab host.

## Why this is worth an operator page

SNMP is the oldest and most-forgotten management surface on the internet. It is usually reachable on UDP 161 with default community strings (`public`, `private`), and it is rarely treated as an application. This wave is the clean proof that **the SNMP write path is a command-execution path**, and that the two most common ways to gate it (VACM access control and the `ENABLE_EXTEND_WRITE_ACCESS` compile-time guard) both fail silently.

- **The VACM module drop is a silent build-time failure.** Linux builds lacking `netlink/route/addr.h` silently drop the mibII VACM access-control modules. The result is that SNMPv1/v2c GET and SET requests with any community string can modify `nsExtendConfigTable` and execute commands as the snmpd user. There is no error, no log line, no warning at runtime. The fingerprint is the build environment, not the runtime config.
- **The `ENABLE_EXTEND_WRITE_ACCESS` guard is a compile-time flag that never fires.** SNMP write users (a writable community or SNMPv3 user) can create an `nsExtendConfigTable` row with arbitrary commands, run it, and execute commands as the snmpd process, typically root. The guard is a compile-time define, not a runtime check, so a build that omits it has no protection at all.
- **Both legs end at the same sink.** `nsExtendConfigTable` is the shared command-execution table. The operator sweep is: enumerate every writable community string and SNMPv3 user, then for each, attempt a SET on `nsExtendConfigTable` with a marker command and check for the marker file.
- **The command runs as the snmpd user, typically root.** The blast radius is the snmpd process's privileges, which on most Linux systems is root. A marker file in `/tmp` proves the execution; the same command with a different payload proves the privilege.

## Operator workflow

1. **Fingerprint the snmpd.** `snmpwalk -v2c -c public <target>` to confirm the service is up and which community strings work. Check the version banner (`snmpget` on `sysDescr.0`) for the Net-SNMP version string.
2. **Enumerate writable communities.** Try `public`, `private`, `community`, `snmp`, `admin`, `manager`, `default`, and any vendor-default community strings from the snmpd config. For SNMPv3, check the `snmpd.conf` for `createUser` entries and their auth/privacy levels.
3. **Test the nsExtendConfigTable write path.** For each writable community, attempt a SET on `nsExtendConfigTable` with a marker command. The OID is `NET-SNMP-EXTEND-MIB::nsExtendConfigTable`. Use a marker command (`touch /tmp/marker-<community>`) and check for the marker file on the target.
4. **Check the VACM module state.** If the build lacks `netlink/route/addr.h`, the VACM modules are silently dropped. The fingerprint is the build environment, not the runtime config. On a lab host, check the snmpd build log or the `snmpd.conf` for `mibII` module references.
5. **Check the ENABLE_EXTEND_WRITE_ACCESS guard.** If the build omits this compile-time define, the write path is open. The fingerprint is the snmpd build, not the runtime config. On a lab host, check the snmpd build log or the `snmpd.conf` for the guard.
6. **Report the blast radius.** The command runs as the snmpd user, typically root. A marker file in `/tmp` proves the execution; the same command with a different payload proves the privilege.

## See also

- [Zimbra SNMP-notification SMTP command-injection authority validation](2026-08-21-zimbra-snmp-notification-smtp-command-injection-cve-2026-73570.md): unauthenticated SMTP route crossing into a privileged pipeline, same "management protocol is an API" doctrine.
- [Poste.io wave](2026-11-20-poste-io-dmarc-report-ingestion-root-rce-ghsa.md): unauthenticated mailbox is a root RCE via unsafe attachment unpacking, same "protocol port is an API" doctrine.
