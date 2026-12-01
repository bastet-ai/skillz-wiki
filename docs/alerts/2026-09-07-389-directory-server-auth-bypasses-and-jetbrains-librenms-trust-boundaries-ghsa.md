# 389 Directory Server auth-boundary cluster, plus JetBrains, LibreNMS, and MISP trust boundaries

**Why this is worth an operator page.** The 2026-09-07 unreviewed advisory wave is dominated by one product, **389 Directory Server**, and four of its five findings share a single durable theme: *identity state that outlives the credential that set it, and string fields that cross trust boundaries unescaped*. 389 DS is a default LDAP backend for RHEL, FreeIPA, and countless internal PKI/SSO stacks, so these boundaries recur on every engagement that touches enterprise directory services. Alongside it: a **JetBrains** cluster (YouTrack Helpdesk self-asserted email ATO, Hub unauth trusted-service superuser, cross-tenant token cache), a **LibreNMS** pair (numeric-token type-coercion auth bypass + `graph_title` argument injection), and a **MISP** feed-redirect SSRF that forwards configured feed credentials across redirect hosts.

## 389 Directory Server, SASL PLAIN stale-identity crossbind (CVE-2026-18922, GHSA-pr87-24g5-hphv)

Critical, CVSS 9.8, unauthenticated. During SASL PLAIN authentication, a **stale identity carried in a Cyrus SASL auxiliary property from a prior failed bind can be installed on the connection following a subsequent, unrelated successful bind**, regardless of which SASL mechanism completes the second bind. Documented attack shape:

1. `SASL PLAIN` bind as `cn=Directory Manager` with an **incorrect password** (failed, but the DN lingers in the SASL aux property on the connection).
2. Complete a `SASL ANONYMOUS` bind on the **same connection**.
3. The server grants **Directory Manager authority with no valid credentials**.

A variant replaces step 2 with a *valid low-privileged account's* own successful bind, same result, escalated identity.

Durable operator pattern: **connection-scoped SASL state is not reset across mechanisms.** Auth state that should be per-bind is actually per-connection, so a failed high-priv bind primes a later low-priv/anonymous bind on the same socket. This is a reusable audit question for any SASL/SSO stack:

- *Does a failed bind as an admin DN leave residue (aux properties, cached identities, context objects) that a later different-mechanism bind inherits?*
- Prove with two binds on one connection: fail a Directory Manager PLAIN, then anonymous (or a low-priv account) bind, and check the effective identity of the second. Stop at identity confirmation, do not read directory contents.

## 389 DS, Cockpit 389 Console DN → shell RCE (CVE-2026-19843, GHSA-p34m-7cj2-q64p)

High, CVSS 8.4. The Cockpit 389 Console LDAP editor builds an `ldapsearch` command by **embedding the entry's DN into a shell command string without escaping**. An LDAP user with delegated create/rename rights can craft a DN containing shell metacharacters; when a **Cockpit administrator** later views the entry, the embedded command executes **as root on the directory server host**.

Durable pattern: **low-priv write → admin-read code execution.** The attacker never needs shell access; they only need to write a directory object that a *more-privileged UI consumer* later interpolates into a shell command. Reusable audit checklist for any admin console with a directory/file browser:

- Which objects can a low-priv user create/rename with attacker-controlled names (DNs, filenames, display names)?
- Does any privileged consumer (admin UI, cron, report generator) interpolate those names into shell, SQL, or query strings?
- Prove with a marker DN containing inert metacharacters and confirm escaping at the sink boundary in the lab; do not execute commands on a live server.

## 389 DS, SELFDN ACI empty-DN match (CVE-2026-76560, GHSA-g4xg-g9jg-549h)

High, CVSS 7.5. The SELFDN ACI bind-rule evaluator incorrectly matches an anonymous client's **empty bind DN against an empty stored attribute value**, letting an unauthenticated client satisfy access-control rules that were intended to require a matching authenticated identity. Consequence: anonymous add/modify of entries under SELFDN-protected ACIs.

Durable pattern: **empty-string equivalence at authorization decision points.** Whenever an authorization check is `user_dn == attribute_value`, an empty/missing attribute or an anonymous (empty) bind DN can satisfy it. Reusable audit heuristic: for every equality-based ACI/ACL, enumerate the case where one side is the empty string.

## 389 DS, SASL I/O layer unsigned underflow (CVE-2026-18355, GHSA-r5vv-79fp-2427)

High, CVSS 7.5. In `sasl_io_start_packet()`, the wrapped-record length from the wire is validated only against an **upper bound**. A tiny wire length (0-2) makes `encrypted_buffer_count` fall below the already-consumed `encrypted_buffer_offset`, and the subsequent subtraction in `sasl_io_read_packet()` underflows the unsigned counter, `PR_Recv` then requests ~4 GiB into a 1024-byte heap buffer. Requires a completed SASL bind with integrity protection (SSF > 0); DoS with potential RCE. Distinct from CVE-2026-11774, whose fix guarded only the upper-bound overflow.

Durable pattern: **bounds checks that validate one direction only.** If a parser validates `len <= MAX`, also confirm the downstream arithmetic assumes `len >= consumed`. Underflow-after-validated-overflow is a recurring C-library bug class; it pairs naturally with the stale-identity finding above when scoping 389 DS in an engagement.

## JetBrains, unauth trusted-service superuser + Helpdesk self-asserted email ATO (3 GHSAs)

Three high-value trust-boundary breaks in the JetBrains product family:

- **Hub, unauth trusted-service registration (CVE-2026-86480, GHSA-3hfh-j9g4-36r5, 9.8).** An unauthenticated attacker can register a *trusted service* and gain superuser privileges. Durable pattern: the trusted-service registration endpoint does not authenticate the registrant, "who may register a trusted principal" is an authorization question, not an assumption.
- **YouTrack Helpdesk, self-asserted email ATO (CVE-2026-86478, GHSA-w44j-qc22-m82h, 9.8).** Unauthenticated account takeover via a self-asserted email address: identity is claimed by the caller rather than proven by a verifier. Reusable audit heuristic for any support/Helpdesk flow: *which fields are caller-asserted identity vs. verifier-proven identity?*
- **YouTrack, cross-tenant GitHub App token cache (CVE-2026-86492, GHSA-p8f6-44xp-3cp8, 8.5).** A shared token cache allowed cross-tenant theft of GitHub App installation tokens. Reusable pattern: **cache keys that omit the tenant/principal field**, the same class as the 389 stale-identity bug (state outlives its scope).

Secondary YouTrack items in the same wave (tracked, lower value): iP spoofing via HTTP headers to forge Bitbucket webhooks (CVE-2026-86485), and the generic VCS webhook handler **failing open when its secret is blank** (CVE-2026-86486), the "blank credential disables the check" pattern.

## LibreNMS, numeric token type-coercion auth bypass + graph_title argument injection (CVE-2026-86426 + CVE-2026-86427)

Critical. The REST API token check is vulnerable to **MySQL type coercion**: sending a small integer (0-9) instead of a string token matches token hashes, bypassing authentication on protected endpoints. Reach extends to device credentials and admin features, and RCE is possible through alert templates. Fixed in 26.8.0.

Durable pattern: **string-vs-numeric type confusion at credential-comparison sinks.** When an API parameter is meant to be a string token but the database or ORM accepts a numeric literal, `0`/small-int inputs probe the coercion path. Reusable heuristic: for every token/secret comparison, test the numeric input class and check whether the comparison happens in a typed context (DB column, ORM filter) rather than string equality.

Second LibreNMS finding in the same wave (GHSA-j7jc-m6xg-rrcw / CVE-2026-86427, high): `graph_title` **argument injection**, the value is interpolated into an `rrdtool` command with only double-quote escaping, so an authenticated attacker breaks out to inject arbitrary `DEF`/`LINE` arguments (reading RRD files from unauthorized devices) or uses newline injection to execute arbitrary rrdtool commands, bypassing per-device authorization. Durable pattern: **per-device authorization is only as strong as the tool-invocation layer**, when a UI field becomes arguments to an external tool (`rrdtool`, `awk`, `find`, …), the quote-escaping is the real control.

## MISP, feed-redirect SSRF with credential forwarding (CVE-2026-86419, GHSA-qp9m-r348-236g)

High. MISP's feed retrieval follows redirects **without validating the redirect scheme or destination**, and reuses the original request headers across redirect hops, so API credentials configured for a feed are forwarded to an attacker-influenced redirect host, and redirects can reach internal network resources (SSRF). The TAXII discovery path had a weaker companion issue: its `gethostbyname()`-based check only compared against a few literal addresses, missing `::1`, numeric encodings (`0x7f000001`), and multi-record DNS.

Durable pattern: **credentials travel with redirects until you explicitly strip them.** For any product that does server-side outbound fetches with configured auth (feeds, webhooks, integrations), the audit questions are: what happens to auth headers on a cross-host redirect? Is DNS re-resolved after validation (TOCTOU)? Reusable probe: an owned HTTP peer returning a 302 to a second owned peer; observe which headers arrive at the second hop. Also note the sibling MISP finding (CVE-2026-86452, unauth pre-auth reset-path persistence with no bounds/rate-limit), tracked, lower operator value.

## September 17 follow-up: Overmind statistics legend innerHTML stored XSS (GHSA-rfmv-f8jw-7mhw)

MISP's Overmind theme statistics views built donut-chart legend labels by concatenating user-controllable object names / category keys directly into an `innerHTML` string in `event_general.ctp` and `preview_general.ctp`, no HTML-encoding. Any authenticated user able to create or rename an object (attribute names, event names, server/feed identifiers) plants markup that fires as live HTML/JS in every viewer's browser on the dashboard (session hijack, actions-as-victim). Deterministic, no race.

Durable pattern extension of the same page's dashboard-render class: **aggregate/legend/chart label renderers are the most-missed escaping sink in admin UIs**, the data path is "name field → label string → innerHTML" and it rarely appears in XSS audits that focus on detail views. Audit sweep: grep dashboard/statistics templates for string concatenation into `innerHTML`/`dangerouslySetInnerHTML` fed from rename-able entities, and prove with a renamed object carrying a harmless marker (`<svg onload=...>` on your own lab account), never against shared instances.

New page companion for the same Sept 17 MISP wave: the events/contact → CakePHP `argv` path-switch + `phar://` unauthenticated RCE is covered on the [Sept 17 argv/phar boundary page](2026-09-17-misp-cakephp-argv-phar-rce-sap-cds-mtxs-tenant-credentials-and-android-exported-activity-file-write-ghsa.md).

## October 8 follow-up: two more unauthenticated legs on 389 DS extended operations, boolean-match config oracle and pre-auth stack overflow (CVE-2026-11770 / [GHSA-r7mx-568f-jgg3](https://github.com/advisories/GHSA-r7mx-568f-jgg3), 7.5 · CVE-2026-15722 / [GHSA-5gg4-m865-6qwr](https://github.com/advisories/GHSA-5gg4-m865-6qwr), 7.5)

Same product, same network surface, two new axes the September wave did not cover:

- **Extended-operation filter injection as a boolean config oracle** (r7mx, unauth): the **CleanAllRUV replication status-check extended operation** injects attacker-supplied LDAP search filters into a search performed **against `cn=config` with elevated replication-plugin privileges**, returning only a boolean match. One bit per request, executed as a privileged internal search ⇒ grind out `cn=config` metadata: replication bind DNs, password storage-scheme info. This is the read-verb-never-exists shape: no search result is ever returned, so no one thought to sandbox the filter. Standing check on any LDAP-ish product: enumerate **extended operations (OIDs)** separately from the search/bind path, per-OID handlers routinely run with different privilege and skip filter hygiene. Probe shape (lab): per-OID request battery against an owned 389 DS with synthetic config canaries; binary-search a candidate filter predicate (`(cn=config*(bind_dn=cn=ca*),...)`) and log the boolean flips.
- **Decoding-before-authorization stack overflow** (5gg4, unauth): `get_ruvelement_from_berval()` in `repl5_ruv.c` copies digit characters from a network-supplied RUV berval into a fixed 16-byte stack buffer with no bounds check, a crafted **StartNSDS50ReplicationRequest** extended op with >16 digit characters in the replica-ID field crashes the server **during payload decoding, before any authorization check** (stack protectors cap impact at DoS). Same lesson as the page's upper-bound-only SASL I/O underflow: **replication-protocol decoders are pre-auth parser surface**; digit-length fuzzing per replicated-op OID is the fingerprint.

Operator generalization for directory engagements: the two most under-audited LDAP surfaces are (1) extended operations (no result schema ⇒ no filter/length review) and (2) replication protocol decoders (run before ACL machinery exists). Both legs here were found unauthenticated on the default LDAP port. Validation stays lab-only per this page's existing safety section; the oracle leg proves readability of *your own lab's* synthetic config canaries only.

## Durable operator value

1. **State that outlives its scope is the unifying bug class of this wave.** Stale SASL identity, cross-tenant token cache, and blank-secret fail-open all share one root: an identity/credential/context object persists past the lifetime that should bound it. Audit question: *what state survives a bind/session/tenant boundary, and who can reach it next?*
2. **One-directional bounds checks (upper-only) leave underflow open** in C-network libraries; 389 DS's SASL I/O layer is a textbook example.
3. **Low-priv write → high-priv read is the RCE enabler pattern** (Cockpit DN → root shell). Find the low-priv write surface first; the admin consumer is the sink.
4. **Empty-string and numeric-input equivalence** at auth decision points (SELFDN empty DN, MySQL numeric coercion) are cheap, high-yield differential tests.
5. **Self-asserted vs verifier-proven identity** is a recurring ATO axis in Helpdesk/support flows (YouTrack, and historically reset-link origin trust).

## Safety

- **Authorized scope / lab only.** All of these are network-reachable auth boundaries; treat any successful bind escalation or token read as a confirmed finding and stop there.
- **Do not** read directory contents, extract device credentials, or execute alert templates/Cockpit shell commands on live systems; prove boundaries with identity/permission confirmation in a lab or owner-approved scope.
- **Do not** register trusted services or register accounts on production JetBrains instances; use the endpoint-existence + auth-gate differential instead.
- Keep credentials, tokens, and directory data out of the wiki and out of reports.

---

*Sources: [GHSA-pr87-24g5-hphv](https://github.com/advisories/GHSA-pr87-24g5-hphv) · [Red Hat CVE-2026-18922](https://access.redhat.com/security/cve/CVE-2026-18922) · [GHSA-p34m-7cj2-q64p](https://github.com/advisories/GHSA-p34m-7cj2-q64p) · [Red Hat CVE-2026-19843](https://access.redhat.com/security/cve/CVE-2026-19843) · [GHSA-g4xg-g9jg-549h](https://github.com/advisories/GHSA-g4xg-g9jg-549h) · [Red Hat CVE-2026-76560](https://access.redhat.com/security/cve/CVE-2026-76560) · [GHSA-r5vv-79fp-2427](https://github.com/advisories/GHSA-r5vv-79fp-2427) · [Red Hat CVE-2026-18355](https://access.redhat.com/security/cve/CVE-2026-18355) · [GHSA-w44j-qc22-m82h](https://github.com/advisories/GHSA-w44j-qc22-m82h) · [GHSA-3hfh-j9g4-36r5](https://github.com/advisories/GHSA-3hfh-j9g4-36r5) · [GHSA-p8f6-44xp-3cp8](https://github.com/advisories/GHSA-p8f6-44xp-3cp8) · [JetBrains issues-fixed](https://www.jetbrains.com/privacy-security/issues-fixed) · [GHSA-84cr-xjpw-q9mc](https://github.com/advisories/GHSA-84cr-xjpw-q9mc)*

## October 12 follow-up: LibreNMS six-leg wave, wildcard-username LDAP filter injection to admin, and array-param SQLi to password hashes (fixed 26.9.0)

- **LDAP filter injection, no credentials, admin session** ([GHSA-rx4g-rhf6-xw5x](https://github.com/advisories/GHSA-rx4g-rhf6-xw5x)/CVE-2026-109357, critical): `ldap-authorization`/`ad-authorization` insert usernames **unescaped into LDAP search filters** and auth only checks user *existence*. When `REMOTE_USER` is not forwarded, HTTP Basic `PHP_AUTH_USER` set to `*` (wildcard) matches all users/groups → admin. This is the Sept 7 page's core theme ("string fields crossing trust boundaries unescaped") recurring in the auth-decision filter itself. Replayable: on any LDAP-backed app login form, fuzz the username field with filter metacharacters (`*`, `()`, `)(objectClass=*`, NUL), filter metachars in an identity field are cheap, high-yield differential tests, and *existence-only* bind checks make wildcard matches equivalent to auth bypass. Also sweep the header-vs-form entry-point matrix: the bypass precondition here is the *absence* of proxy-forwarded REMOTE_USER, i.e. the deployment shape is the fingerprint.
- **Array-typed query param defeats scalar escaping → cross-table read of `users.password`** ([GHSA-g9jw-2r94-hwjc](https://github.com/advisories/GHSA-g9jw-2r94-hwjc), high): `notifications.inc.php` takes `notification_id[]` array-valued SQLi; results persist into `notifications_attribs` and read back through the UI, a **persisted second-order read channel** for a blind injection. Rules: type-confusion probes (send array/object where scalar expected) on every parameter, especially in PHP where `addslashes`-style escaping is per-scalar; and when a blind injection has any table that persists results, the readback is a UI walk, not an error oracle.
- Remaining four legs (stored XSS pair, nfsen path traversal, PortsController::purge missing authz) are known classes, recorded, not expanded.

## October 15 06:30Z enrichment wave: FreeIPA/389-ds advisories resurface with full detail, unauth admin-group principal creation, eval-before-ACI ordering, PAC verification, and principal-name equivalence (CVE-2026-76578, CVE-2026-79678, CVE-2026-11861, CVE-2026-13097, CVE-2026-19550)

Red Hat landed descriptions on previously detail-free FreeIPA advisories in the updated feed. Four are durable operator material on this page's directory-services theme:

- **Unauthenticated admin-group principal creation via self-service OTP ACI** (CVE-2026-76578, critical): the self-managed OTP token ACI **requires no authentication and does not restrict which attributes accompany the token entry**; combined with a 389-ds ACI-evaluation flaw (the Sept 7 SELFDN empty-DN lineage), an anonymous LDAP client creates an arbitrary Kerberos principal **already inserted into the administrators group**, genuine domain-level creds, no password needed. Operator rules: (1) **self-service/"no need to authenticate" ACIs are top-of-list targets, check the attribute set, not just the entry class**; an ACI that lets you write your own entry often lets you write *who watches you*; (2) ACI-evaluation bugs in the underlying directory multiply into identity wins at the IPA layer, fingerprint the 389-ds version separately from the IPA version, patched-IPA-on-old-DS is the exploitable shape. Lab proof: owned IPA instance, anonymous `ldapadd` of a token+principal canary, observe group membership; never touch a production directory.
- **Input reaches `eval()` before the LDAP ACI check** (CVE-2026-79678, high): `idp-add --organization/--base-url` passes through a **constrained eval()** *before* the privilege check fires, so any authenticated principal (zero privilege) enumerates server-process environment variables via error/behavior channels plus memory-exhaustion DoS. Two axes: **validation-order ≠ authorization-order**, a permission gate placed *after* an expression evaluator means the evaluator runs as the service for everyone; and **constrained eval is still eval**, `__`-free, builtins-limited Python eval still leaks through object traversal and environment reads. Sweep: every CLI/API parameter documented as a "name/URL" field on an LDAP-ACL-gated object is worth an eval/format probe *from an unprivileged bind* (this also extends the Oct 7 Foreman safemode rule: probe the low-priv path even when the feature is nominally admin-gated).
- **AD-trust PAC verification missing → TGS client-name impersonation** (CVE-2026-11861, critical, trust-configured installs only): IPA services don't verify **PAC (Privilege Attribute Certificate) signatures**, so an authenticated AD user impersonates a client name in the TGS and bypasses authentication to portal/SMB/LDAP. Cross-realm trust = a new identity-injection surface: whenever you find a FreeIPA⇄AD trust, test PAC handling on every IPA service that consumes Kerberos; AD-side creds become IPA-side sessions. Same-page genealogy: identity state outliving its credential.
- **Kerberos principal-name equivalence collision** (CVE-2026-13097, critical): the 389-ds uniqueness constraint on principal-name attributes misses **equivalent representations of the same name**, so an LDAP-write user creates a service principal impersonating an existing privileged one and harvests its service tickets → full-domain impact. This is the Sept 21 FalkorDB/Sept 7 empty-DN "one canonical form" theme in Kerberos land: enumerate the equivalence classes (case, realm suffix, canonicalization spellings) for any identifier with a uniqueness constraint before concluding collisions are impossible.
- **Read-gated command performs privileged writes** (CVE-2026-19550): `trust-fetch-domains` is gated by a *read-only* permission yet triggers a privileged AD trust refresh with **attacker-supplied server + credentials**, writing trusted-domain/ID-range data. Rule: **permission-name vs effect drift**, a command under a "read" ACE that contacts an attacker-named server is a write primitive AND an SSRF/credential-relay; map every operation's *effect* separately from its ACL label.

Adjacent tracked no-publish from the same enrichment: FreeIPA web-UI password-reset DOM-XSS (CVE-2026-18147, known DOM class), `/ipa/migration` + `/ipa/i18n_messages` unbounded-body memory DoS pair (CVE-2026-73197/73198, DoS-only), oauth-proxy `rd` post-login open redirect (CVE-2026-83589, known redirect class), libsoup WebSocket frame pack (CVE-2026-102556..560: fragmented-reassembly size truncation, Pong signal type mismatch GBytes/GByteArray, unlimited-payload length-wrap overflow, client-side library memory-safety, tracked per parser precedent).

## October 23 follow-up: FreeIPA cross-entity certificate retrieval/revocation via CN-string ownership (CVE-2026-115221 / [GHSA-jpcx-58w6-p2v2](https://github.com/advisories/GHSA-jpcx-58w6-p2v2), medium, Red Hat)

An enrolled **host** can retrieve and revoke digital certificates belonging to other users or services: ownership is verified **solely by matching the host name to the certificate's subject Common Name**, with no directory-service ownership confirmation.

Operator axis: **string-matched identity is not ownership.** The authorization predicate `cert.CN == caller.hostname` is satisfied by *claiming* the name, plant a host entry whose name equals a target user's or service's CN (or find one that already collides, cf. this page's Oct 15 principal-name-equivalence leg CVE-2026-13097), and the cert-retrieve/revoke verbs authorize. General rule for every PKI-adjacent management API (certmonger, ACME servers, vault-backed issuance): does the ownership check compare a *verifiable relation* (directory entry reference, SID, UID) or a *string field the caller controls*? Where it's a string, enumerate collision surface (name-creation endpoints, case-insensitivity, suffix handling). Lab rails: owned IPA realm, synthetic users/services/certs, revoke a synthetic canary cert from a planted host entry; never touch production PKI.

## December 1 follow-up: FreeIPA ACI grants unrestricted SEARCH on userPassword and krbPrincipalKey, so any authenticated user reconstructs stored credential verifiers byte-by-byte (CVE-2026-115423 / [GHSA-x85v-9pv3-xhgj](https://github.com/advisories/GHSA-x85v-9pv3-xhgj), medium)

The ACI intended to allow presence-checking on password and Kerberos principal-key attributes grants **unrestricted SEARCH rights** on `userPassword` and `krbPrincipalKey` to all authenticated users. Because 389-ds SEARCH permits any filter type including explicit ordering filters, an ordinary authenticated user reconstructs the stored credential verifiers and encrypted principal-key records byte-by-byte without requiring Virtual List View access.

Operator axis: **presence-check ACI is not a presence-check.** The ACI grants SEARCH, not just existence; the filter grammar is the attack surface. General rule for every ACI/ACL that grants a read verb: enumerate the filter shapes the verb accepts (equality, ordering, presence, substring) and test each; a "presence" ACI that lets you sort by the attribute is a full read. Lab rails: owned IPA realm, synthetic users/services/certs, SEARCH with ordering filter on a canary user's `userPassword`; never touch production directory contents.
