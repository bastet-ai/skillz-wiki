# rConfig wave (5 GHSAs): hostname bypass turns config pulls into Redis RCE on loopback

Source: 2026-11-24T03:31Z coordinated GitHub advisory release. Entries: [GHSA-3x54-whhw-vrq9](https://github.com/advisories/GHSA-3x54-whhw-vrq9) / CVE-2026-135696 (SSRF via hostname loopback bypass, high 7.5, Core <8.2.22), [GHSA-r9vw-7f22-f7fp](https://github.com/advisories/GHSA-r9vw-7f22-f7fp) / CVE-2026-135695 (users API authorization bypass, high 8.8, Core <8.2.13), [GHSA-44qw-x5rc-mccm](https://github.com/advisories/GHSA-44qw-x5rc-mccm) / CVE-2026-135694 (export deny-list bypass, high 6.5, Core <8.2.20), [GHSA-567q-942h-jc5g](https://github.com/advisories/GHSA-567q-942h-jc5g) / CVE-2026-135693 (stored XSS in Config Search View Matches, critical 8.7, Core <8.2.17), [GHSA-j943-j9vp-9gmj](https://github.com/advisories/GHSA-j943-j9vp-9gmj) / CVE-2026-135692 (PHP object injection in EncryptStringCast, high 8.8, Core <8.2.17). Vendor advisories: [rconfig GHSA-p5q7-2wwp-q42f](https://github.com/rconfig/rconfig/security/advisories/GHSA-p5q7-2wwp-q42f), [GHSA-5j22-4wg3-pxvh](https://github.com/rconfig/rconfig/security/advisories/GHSA-5j22-4wg3-pxvh), [GHSA-j6h2-mff2-6gwf](https://github.com/rconfig/rconfig/security/advisories/GHSA-j6h2-mff2-6gwf), [GHSA-vx3w-xf2x-5335](https://github.com/rconfig/rconfig/security/advisories/GHSA-vx3w-xf2x-5335), [GHSA-66q6-ghqr-4cq2](https://github.com/rconfig/rconfig/security/advisories/GHSA-66q6-ghqr-4cq2); fix commits 432f3d9e, 17edf038, 18c0e2dd, 41d96a9a, 444ca7db; releases core-8.2.13/8.2.17/8.2.20/8.2.22 and Pro 8.4.0.

**Wave in one line:** the open-source network configuration management and audit platform shipped five fixes at once where an authenticated low-privilege user can (1) pivot the device-config download engine through a hostname-resolving loopback address and a port-override field into Redis for RCE, (2) reset any administrator's password through the users API, (3) export the explicitly deny-listed tables to harvest decrypted device passwords and API tokens, (4) store XSS that fires when an admin greps attacker-controlled device banner text, and (5) park a serialized PHP gadget chain inside an encrypted device-password field that unserializes when the device list is read.

rConfig (`github.com/rconfig/rconfig`) is a PHP/Laravel appliance-class app commonly deployed on operational networks to poll router/switch configs, which makes it a credential vault: device CLI credentials, decrypted-at-rest secrets, and API tokens all live in one database reachable by any of these five paths. GHSA package version fields are empty across the wave; band the target against the vendor release tags (Core 8.0.0 through 8.2.21 depending on leg, Pro before 8.4.0), five distinct fix commits across four releases = per-CVE branch table as fingerprint.

!!! warning "Authorized validation only"
    Run against a disposable local rConfig instance with synthetic devices, credentials, and users. The Redis leg must target your own lab Redis listener, the gadget-chain leg uses inert marker classes, the XSS uses a benign DOM marker. Never pivot a real deployment's poller at internal services, never export production device credentials, never touch live network devices.

## What changed

| Advisory | Endpoint / sink | Boundary | Operator value |
| --- | --- | --- | --- |
| [GHSA-3x54-whhw-vrq9](https://github.com/advisories/GHSA-3x54-whhw-vrq9) / CVE-2026-135696 | Device create + config download | `DeviceIpIsValid` loopback guard validates the string before resolution; attacker hostname resolves to 127.0.0.1; `device_port_override` 6379 makes the download speak Redis inline commands | SSRF-to-RCE via validator-checks-syntax-not-route plus attacker-chosen destination port |
| [GHSA-r9vw-7f22-f7fp](https://github.com/advisories/GHSA-r9vw-7f22-f7fp) / CVE-2026-135695 | `UserController::update` | Authenticated user sends an administrator's user id + new password; no ownership or role check | One request to full admin ATO; vertical ladder from any account |
| [GHSA-44qw-x5rc-mccm](https://github.com/advisories/GHSA-44qw-x5rc-mccm) / CVE-2026-135694 | `ExportController::export($table)` | Table name taken from the request; `EXCLUDED_TABLES` is a deny list the caller can simply not use | Export of restricted tables returns decrypted device passwords, device credentials, API tokens |
| [GHSA-567q-942h-jc5g](https://github.com/advisories/GHSA-567q-942h-jc5g) / CVE-2026-135693 | Config Search "View Matches" dialog | Config context rendered via Vue `v-html` without escaping | Device banner, interface description, ACL remark, or SNMP location text becomes admin-session script |
| [GHSA-j943-j9vp-9gmj](https://github.com/advisories/GHSA-j943-j9vp-9gmj) / CVE-2026-135692 | `app/Casts/EncryptStringCast.php` | Attributes are decrypted then `unserialize()`d with no `allowed_classes` restriction | Serialized gadget chain stored in an encrypted field (device password) executes as web-server user when `GET /api/devices` reads it |

## Replayable validation boundaries

### 1. The loopback guard runs before DNS, and the port is yours

`DeviceIpIsValid` rejects loopback literals, then the device record accepts a **hostname**; resolution happens later, inside the config-download connector, and `device_port_override` lets the creator set any port. Creating a device whose hostname resolves to 127.0.0.1 (your own DNS record with TTL 0, or a rebinding record) with `device_port_override=6379` makes the poller open a line-oriented TCP session to local Redis and send the "configuration download" payload as the stream. Redis inline commands (newline-delimited, no protocol library needed) then reach `CONFIG SET` / module load / cron-style writes for RCE on the appliance host.

Operator rules:

1. **Validator-checks-syntax-not-route is the first question on any URL/IP guard.** Test the guard's decision moment versus the connector's dial moment: IP literals pass/fail predictably, so enumerate hostname forms (public A record you point at 127.0.0.1 between validation and use, `127.0.0.1.nip.io`-style wildcard resolvers, DNS-rebind A/AAAA alternation). A guard that passes an unresolved name is not a guard.
2. **Port-override fields are protocol-sink selectors.** Any config-managed "device port" or "override port" field turns a fixed-protocol poller into a general TCP client. Battery the standard loopback listeners by port (6379 Redis, 9200 ES, 2375 Docker, 11211 memcached, 5984 CouchDB, internal HTTP) and diff response handling for content or error-shape differences; the poller speaks to whatever is listening.
3. **Redis inline is the no-dependency SSRF-to-RCE carrier.** When the poller echoes attacker data into the stream, the Redis inline syntax means you can craft valid commands with no client library; in your lab, run a plain `nc -l` listener on the "device port", trigger a config download, capture exactly how the request bytes are framed, then hand-craft inline commands against a disposable Redis you own.
4. **Fingerprint the appliance:** rConfig UI markup, `/api/devices`, login-page asset paths. Config-management platforms (rConfig, Oxidized, RANCID, SolarWinds NCM, ManageEngine Network Configuration Manager) are high-value red-team targets because one foothold yields every managed device's CLI credentials; enumerate their listeners during recon before choosing which host to breach.

### 2. Singular update routes and deny lists: the two classic authz misses in one product

`UserController::update` accepted any user id with a new password from any authenticated session (8.8, one request to admin ATO), and `ExportController::export($table)` took the table name directly from the request while the "restriction" was an `EXCLUDED_TABLES` deny list applied only where the developer remembered.

Operator rules:

1. **Run the ID-ownership battery on every singular update/PUT/PATCH route**: as user A, replay user B's (or admin's) update request with B's id and a changed field. Password-reset-style fields are the priority; a writable credential field plus a missing ownership check is instant vertical escalation.
2. **A deny list plus a caller-supplied name is an allow-list bug wearing a disguise.** Enumerate the denied names (source disclosure of `EXCLUDED_TABLES`, or guessing: users, tokens, credentials, api_tokens, config_blobs) and request them explicitly in the export parameter. If the filter lives in the UI or a caller wrapper rather than the sink, the raw route serves restricted data.
3. **Encrypted-at-rest fields exported through the app come back decrypted.** The export path decrypts on read because the app needs plaintext to write config; so harvest proofs should be captured as field-presence plus redacted fragments, and their presence means every DB read primitive in the product is a credential-read primitive.

### 3. Device config text is attacker input, and the viewer renders it as HTML

The Config Search "View Matches" dialog pipes matched config context through `v-html`. The attacker controls the config text by configuring (or having a co-tenant, or physically plugging in) a device whose banner, interface description, ACL remark, or SNMP sysLocation contains markup; the script then runs in the rConfig admin's session when they grep configs.

Operator rules:

1. **Grep/log/config viewers are stored-XSS sinks with a two-hop delivery path**: attacker writes text to device A (banner-of-the-day, `description` line), admin reads text via search. Price the admin-session impact (token theft, forced API calls) and prove with a benign `alert`-free DOM marker in your lab.
2. **Framework escape-opts are per-sink, not per-project:** one `v-html` (or `dangerouslySetInnerHTML`, `|raw`) in a search/preview dialog is independent of every escaped template around it. On Vue/React admin apps, grep the config/log/preview dialogs first.
3. **Devices are payload carriers on managed networks.** In red-team scope, a single reachable switch/AP that the config poller trusts seeds stored XSS into the management plane; check whether the poller's credential scope reaches more hosts than your current foothold.

### 4. Encrypt-then-unserialize is still unserialize

`EncryptStringCast` decrypts stored attributes and `unserialize()`s them with no class restrictions. Any writable field using the cast (device passwords) accepts a serialized gadget chain; it detonates for the web-server user when the row is read back via `GET /api/devices`. The encryption is for storage secrecy only: the attacker is the one who can write the ciphertext because the app encrypts whatever the authenticated user submits.

Operator rules:

1. **"It's encrypted" never means "it's trusted."** Enumerate cast/hydrator layers that decrypt-then-deserialize (PHP `unserialize`, Python `pickle`, Ruby `Marshal`) and ask who can influence the stored value through any write path, including fields that look harmless.
2. **Trigger routes are read routes.** The detonation point here is an ordinary `GET` of the device list, which means no admin action, no cron wait, and your own low-privilege account's view of the page is enough. On engagements, after planting, request the read route yourself and diff latency/response for the execution marker.
3. **Prove inertly:** register a harmless class whose destructor writes a canary file (no reverse shell, no real gadget chain from public lists), plant the payload in your own lab instance's device-password field, hit the read route, and show the marker. Report shape: attacker-controlled stored value to code-exec-as-web-server with exact sink file/line (the advisory names `app/Casts/EncryptStringCast.php`).

## Version fingerprinting

GHSA version fields are empty for all five; band from vendor tags: CVE-2026-135695 fixed in Core 8.2.13, CVE-2026-135692/135693 fixed in 8.2.17, CVE-2026-135694 in 8.2.20, CVE-2026-135696 in 8.2.22 (Pro <8.4.0 across the wave). Five fix commits across four releases means a deployment can be patched for the XSS leg while still vulnerable to the Redis SSRF leg: probe each leg independently, never infer "patched" from the footer version string alone (fetch each fixed release's commit list and check which of the five commits are present via release notes). None of the five CVEs are in CISA KEV as of catalog 2026.11.23; watch open per the appliance-KEV precedent.
