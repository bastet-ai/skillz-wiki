# UniFi OS and Lantronix appliance boundary checks

Source: hourly offensive-security scan, 2026-06-23. Primary entries: CISA KEV [CVE-2025-67038](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), [CVE-2026-34908](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), [CVE-2026-34909](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), and [CVE-2026-34910](https://www.cisa.gov/known-exploited-vulnerabilities-catalog); CVE records for [Lantronix EDS5000](https://cveawg.mitre.org/api/cve/CVE-2025-67038), [UniFi OS access control](https://cveawg.mitre.org/api/cve/CVE-2026-34908), [UniFi OS path traversal](https://cveawg.mitre.org/api/cve/CVE-2026-34909), and [UniFi OS command injection](https://cveawg.mitre.org/api/cve/CVE-2026-34910); Ubiquiti [Security Advisory Bulletin 064](https://community.ui.com/releases/Security-Advisory-Bulletin-064-064/84811c09-4cf4-42ab-bd61-cc994445963b); CISA ICS advisory [ICSA-26-069-02](https://www.cisa.gov/news-events/ics-advisories/icsa-26-069-02).

These KEV additions are worth keeping as operator guidance because they expose repeatable appliance-management boundaries: network-reachable controller services that allow unauthorized state changes, path traversal from management routes into appliance files, command construction from device input fields, and login-failure logging paths that concatenate usernames into privileged shell commands.

## What changed

| Item | Confirmed detail | Operator value |
| --- | --- | --- |
| CVE-2025-67038 | The CVE record says Lantronix EDS5000 2.1.0.0R3 concatenated the failed-login username into an HTTP RPC log-writing shell command, allowing command injection executed with root privileges. | Treat authentication failure handlers and audit logging as command-execution surfaces on embedded devices; validate only with inert username canaries in an owned lab. |
| CVE-2026-34908 | Ubiquiti says UniFi OS devices before fixed releases had improper access control that allowed a network-accessible actor to make unauthorized system changes. | Add role and route-state matrices to UniFi assessments: anonymous, low-privilege, local-network, and admin requests should produce distinct authorization outcomes before any state mutation is attempted. |
| CVE-2026-34909 | Ubiquiti says UniFi OS devices had path traversal that could access underlying-system files and potentially be manipulated to access an underlying account. | Treat management file, backup, support, import/export, and static-download routes as filesystem boundaries; prove only with synthetic canary files on lab appliances. |
| CVE-2026-34910 | Ubiquiti says UniFi OS devices before fixed releases had improper input validation that allowed command injection from network access. | Add appliance input fields that reach diagnostics, shell wrappers, upgrade helpers, or network utilities to command-boundary testing, with marker-only effects. |

## Scope and prerequisites

Validate only against owned lab appliances or customer-approved targets. Required inputs:

- Product and version evidence for UniFi OS Server, UDM, Express, or Lantronix EDS5000.
- Network placement and exposure evidence: internet-facing, management VLAN, VPN-only, or local bench network.
- Approved test roles: anonymous network client, low-privilege UniFi user if available, and administrator for setup/negative controls.
- A pre-created canary plan for any file or command proof. Do not use production configs, backups, databases, logs, keys, or customer traffic.

## Recon workflow

1. **Inventory the appliance surface first.** Record management hostnames, ports, TLS certificate names, UI/API route families, and visible product/version banners from authorized discovery only.
2. **Build an actor matrix.** For every candidate route, capture behavior as unauthenticated network client, low-privilege user, and admin. The useful proof is the unexpected crossing between role and effect.
3. **Identify command-adjacent fields.** Prioritize diagnostics, ping/traceroute, DNS/NTP/syslog settings, firmware/update helpers, backup/restore names, import/export paths, and authentication/logging inputs.
4. **Identify filesystem-adjacent routes.** Prioritize support bundles, backup downloads, uploads, static file handlers, log viewers, and path-like query/body fields.
5. **Use negative controls.** Compare fixed and vulnerable versions when available, denied roles, benign values, canonicalized paths, and inert command markers.

## Non-destructive validation boundaries

### Lantronix EDS5000 failed-login command boundary

- Use only a bench device or lab firmware instance with no production serial devices, credentials, or network dependencies.
- Send failed-login attempts with unique benign username markers first and confirm only that the marker reaches expected logging context.
- If command-boundary proof is explicitly approved, use an inert side effect such as writing a marker into a disposable lab-only temp path. Do not publish payload strings that enable arbitrary root command execution.
- Evidence should show the username value, authentication-failure path, vulnerable version, and marker-only effect. Stop before persistence, configuration changes, or device takeover.

### UniFi OS access-control boundary

- Enumerate route families rather than guessing exploit payloads: system settings, users, sites, device adoption, backup/restore, applications, diagnostics, and local account routes.
- For each route, record expected authorization and observed response as anonymous, low-privilege, and admin clients.
- Positive evidence is limited to route reachability or a harmless disposable object/state marker created in a lab. Do not mutate production networks, device adoption state, firewall rules, VPN settings, or administrator accounts.

### UniFi OS path-traversal boundary

- Create a synthetic canary file only on a lab appliance or disposable test instance at a path pre-approved by the owner.
- Test traversal normalization through file-like parameters and route families that already serve files, bundles, backups, logs, uploads, or static assets.
- Do not read `/etc/shadow`, application databases, backups, SSH keys, tokens, controller configs, or customer files. The proof is a marker file, not secret exposure.
- Capture requested path, normalized path if visible, actor role, route class, and fixed-version behavior.

### UniFi OS command-injection boundary

- Keep command proof to marker-only effects in disposable lab paths, or use a mocked command sink when possible.
- Focus on input fields likely to cross into shell helpers: diagnostics hostnames, network settings, update parameters, import/export names, and backend task arguments.
- Avoid payloads that start services, modify users, alter networking, reboot devices, or retrieve secrets.
- Evidence should name the input field, role, backend action class, and inert marker result.

## Evidence to capture

- Exact product, model, app family, and version/build.
- Network exposure and authorization role used for each request.
- Route family and trust boundary: **auth failure field to shell**, **network actor to system change**, **path selector to appliance file**, or **input field to command wrapper**.
- Canary value and why it was disposable.
- Negative controls from fixed versions, denied users, canonical path rejection, or escaped command arguments.

## Safety constraints

- Do not publish weaponized command-injection strings, arbitrary file-read paths, or exploit chains that enable root access on live appliances.
- Do not read secrets, device databases, backups, controller tokens, SSH keys, VPN configs, customer network data, or logs containing real users.
- Do not change production UniFi adoption, routing, firewall, VPN, identity, update, or backup settings.
- Keep findings scoped to authorized appliance validation and canary-only proof.

## Reporting heuristic

Strong finding titles:

- `Failed-login username reaches privileged EDS5000 shell command boundary`
- `Network-reachable UniFi OS route permits unauthorized system-state change`
- `UniFi OS file route traverses to appliance canary outside intended root`
- `UniFi OS diagnostic input reaches command wrapper without safe argument binding`

In the body, include the affected version range, network reachability, actor role, exact route class, expected boundary, observed canary-only crossing, and negative controls. Avoid claiming broad appliance compromise unless the owner separately authorized a lab exploit chain and supplied non-sensitive evidence.

## September 23 follow-up: OpenEye Apex NVR, an appliance unlock-code design break is a chain blueprint, not a finding

Four-GHSA wave on OpenEye Apex NVR firmware ≤ 3.2.9.376 (design present since ≥ 2.2.3.4, fixed 3.5.4) that reads as a complete physical-to-remote takeover ladder on a camera appliance:

- **Hardcoded undocumented recovery account with shared, unrotatable credential**, unauthenticated entry into the password-reset workflow specifically ([CVE-2026-92928 / GHSA-2h86-6hmv-8f46](https://github.com/advisories/GHSA-2h86-6hmv-8f46), 6.5; advisory explicitly states: not normal admin access, "additional vulnerabilities are required").
- **Password-reset unlock code with no per-device secret or server-side cryptographic material**, offline code forgery from the console workflow ([CVE-2026-92930 / GHSA-g4p9-62qj-r366](https://github.com/advisories/GHSA-g4p9-62qj-r366), 6.2).
- **`X-Forwarded-For` trusted from any client on the non-TLS web interface**, spoof `127.0.0.1` to pass local-connection-only controls and read configuration ([CVE-2026-92929 / GHSA-2jx4-m53c-2mqc](https://github.com/advisories/GHSA-2jx4-m53c-2mqc), 5.3).
- **Backup-area configuration crosses into a shell command**, authenticated-admin cmdi as the `nvr` user via `recbackup` ([CVE-2026-94367 / GHSA-xr8v-x794-fm52](https://github.com/advisories/GHSA-xr8v-x794-fm52), 7.2).

Operator value:

1. **Each CVSS score understates the ladder; the chain is the finding.** Recovery account → forged unlock code → admin password reset → backup-config cmdi = unauthenticated remote to code execution, composed entirely from "low-severity" advisories. When assessing NVR/camera appliances, evaluate GHSA bundles on one product as a composition, not per-CVE.
2. **Unlock/recovery codes must be keyed to per-device secret material.** Same token-authority family as the Lantronix model+clock session tokens (Sept 22 page) and the Cotonti `md5(microtime())` tokens: ask what generator inputs exist on the device and whether any of them are *actually secret to that unit*. A "code" derivable from public/algorithmic inputs is a documentation artifact, not a credential.
3. **Loopback-as-identity on management planes**: `X-Forwarded-For`-to-localhost trust is the appliance twin of the 9router `X-9r-Real-Ip` pattern, the identity check reads a client-supplied header on the *non-TLS* interface; fingerprint whether the "local-only" controls gate on header vs socket peer, with a spoofed-header vs raw-socket positive/negative pair.
4. **Firmware vintage is the posture probe**: the advisories state the design was present "since at least 2.2.3.4", these devices sit unpatched for years; fingerprint build from login page and treat ≤ 3.2.9.x as the chain-live population. Video-surveillance appliances additionally aggregate camera streams and operator credential stores, making them standing lateral-movement targets on internal recon.

## September 23 follow-up: Reachy Mini robot, an unauthenticated app-install endpoint is a package-manager supply-chain sink

The JFrog-documented three-step chain against the Reachy Mini robot appliance landed as two fresh GHSAs plus a referenced third:

- **Unauthenticated RCE via `POST /apps/install`** (CVE-2026-96455 / [GHSA-8w3q-4cmj-h32j](https://github.com/advisories/GHSA-8w3q-4cmj-h32j)): the daemon's app-install endpoint has **no auth dependency at all**, takes a body naming a **Hugging Face Space**, and installs it as a Python package through `uv`/`pip`, package install runs the package's build/setup code, and anyone can publish a public HF Space. The wireless model binds `0.0.0.0` (vendor comment: the robot must be LAN-reachable), so any host on the LAN owns the robot. The vendor's shipped "fix" (1.8.2 replaced wildcard CORS with a localhost/Tauri allowlist) closed only the **browser drive-by leg**, direct HTTP calls were never blocked.
- **Bluetooth shared-authentication flag** (CVE-2026-96456 / [GHSA-w8hv-46m4-pm2j](https://github.com/advisories/GHSA-w8hv-46m4-pm2j)): PIN auth sets a **single shared flag on the service instance**, and the BlueZ `WriteValue(self, value, options)` handler ignores `options` (the calling device's identity), once *any* device authenticates, *every* device in radio range can send commands until reset. No PIN guesswork; an attacker waits in range for a legit user to unlock the session. Referenced legs of the same chain: unrestricted upload in the media-sounds API (CVE-2026-55419) places the script, path traversal in the Bluetooth command handler (CVE-2026-62661) runs it as root.
- Durable axes:
  1. **"Install from marketplace/registry" endpoints are supply-chain RCE by design when unauthenticated**, the attacker picks the package (HF Space, PyPI name, VSIX, MCP registry entry), and *install executes build code*. This is the mcp-atlassian/Open VSX server-side-credential + package-swap family in robotics/IoT form. Sweep every device daemon HTTP API for install/update/load-app routes and check the dependency chain for *any* credential check (this one had literally none, `Depends(get_app_manager)` is not auth).
  2. **CORS fixes ≠ authn fixes.** The vendor's response to an unauthenticated endpoint was tightening CORS. CORS gates only cross-origin *browser* calls; any network-position client bypasses it entirely. When a patch note mentions CORS for an API that should be access-controlled, treat it as a strong signal the endpoint itself is still open, and re-test with curl.
  3. **Per-session auth state must be keyed to the authenticated peer.** A boolean flag on the service object instead of per-connection identity (BlueZ passes the device identity in `options`; the handler drops it) is the embedded twin of the Lantronix session-file and shared-state items, audit question: *which object holds "authenticated", and does the request handler know who is asking?*
- Validation boundary: your own robot/device on an isolated lab RF/network; prove with a package whose `setup.py` writes a marker file, never on shared networks (0.0.0.0 exposure means the lab unit must not sit in a public venue), and Bluetooth legs in controlled airspace only.

## October 27 follow-up: airMAX M wave, CSRF-to-cmdi on the management UI, adjacent-network heap overflow, and stored-XSS privilege ladder ([GHSA-jjjq-27hc-2q7x](https://github.com/advisories/GHSA-jjjq-27hc-2q7x)/CVE-2026-116838, [GHSA-hqgg-6cxc-95g7](https://github.com/advisories/GHSA-hqgg-6cxc-95g7)/CVE-2026-116839, [GHSA-5c39-2376-cxh9](https://github.com/advisories/GHSA-5c39-2376-cxh9)/CVE-2026-116836, [GHSA-wmfj-f5h9-4hfc](https://github.com/advisories/GHSA-wmfj-f5h9-4hfc)/CVE-2026-116837; all high)

Four-GHSA wave on Ubiquiti airMAX M devices, the WISP-CPE twin of this page's UniFi OS entries, and the composition is the lesson:

- **No-CSRF management forms reach command injection** (116838): luring an *authenticated admin* to a malicious page executes cmdi on the device; a sibling leg (116839) turns the same no-CSRF-token form surface into unauthorized config changes + DoS. Rule: **embedded AP/relay UIs routinely omit CSRF tokens on every state-changing endpoint, once confirmed on one route, replay the form format cross-site against every handler, and fuzz which parameters reach shell wrappers (ping/ntp/syslog/dns/diagnostics classes per this page's command-adjacent-field checklist).** The drive-by precondition is real but weak: admin sessions on these appliances are long-lived and the UI is same-origin-served with no Origin/Referer gate.
- **Stored XSS = privilege escalation on the appliance** (116836, adjacent-network precondition): on single-role webadmin UIs, any stored script in the management page *is* admin, device name, comment, or station-list fields persisting markup are root-equivalent, not "medium XSS." Check every field rendered in the admin UI, including ones writable by lower roles or by associated clients.
- **Heap overflow from adjacent network** (116837, airMAX M + LTU + SolarPoint + SolarSwitch): airOS management/airview protocol parsing on the radio plane. Operator value: **these product lines sit in the same firmware family, a memory-safety bug disclosed for one names the test population for all four; fingerprint firmware build from the login page and treat unpatched fleets as the class**, same as this page's OpenEye and UniFi vintage-probe rules.
- Composition rule (repeat of the OpenEye ladder above, now with a second vendor): 116838 (CSRF→cmdi, admin-lure) and 116836 (adjacent stored XSS→admin) are alternate paths to the same device-admin state from different attacker positions; assess the wave as a chain inventory against one firmware build, not four separate CVSS lines.

## November 18 follow-up: Philips Hue Bridge, the HomeKit pairing service on TCP 8080 is the pre-auth attack surface (ZDI quartet, 00:33Z wave)

Four ZDI advisories against Philips Hue Bridge ([GHSA-m2r8-8rcm-pr22](https://github.com/advisories/GHSA-m2r8-8rcm-pr22)/CVE-2026-126977 blank-password Pair-Setup auth bypass, [GHSA-27p9-cxg5-5394](https://github.com/advisories/GHSA-27p9-cxg5-5394)/CVE-2026-126978 `hap_pair_setup_handler` heap overflow, [GHSA-h2pq-29qq-85w9](https://github.com/advisories/GHSA-h2pq-29qq-85w9)/CVE-2026-126979 `chacha20_decrypt` integer underflow, [GHSA-q8rf-5cq4-rh25](https://github.com/advisories/GHSA-q8rf-5cq4-rh25)/CVE-2026-126980 observable-discrepancy info leak), all network-adjacent, all **unauthenticated**, all in the HomeKit Accessory Protocol service listening on TCP 8080 by default:

- **Enrollment/pairing protocols are pre-auth parser surface, not "features."** Pair-Setup runs *before* any identity exists, so every field in a pairing request is unauthenticated input to a fixed-buffer parser. This is the appliance twin of the OIDC/registration-endpoint rule: the endpoint whose whole job is bootstrapping trust typically has the weakest gate because "nobody is authenticated yet" is its design premise. On any IoT/OT target, enumerate pairing/enrollment/claim/commissioning services (HomeKit HAP, Matter commissioning, BLE provisioning beacons, Wi-Fi WPS, mDNS-advertised setup endpoints) and fuzz them with protocol-malformed variants before touching the "real" API.
- **The spec's crypto is not the implementation's crypto.** Two legs are the same handler failing at length handling (fixed-length heap copy without validation; underflow before write in the ChaCha20-Poly1305 decrypt path that HAP mandates). HomeKit's SRP+session-encryption spec is sound; the device's parser of the TLV containers underneath it is the bug site. Test shape (own device on an isolated lab VLAN only): drive HAP Pair-Setup TLVs from a client library (e.g. `homekit` Python controller or a raw-socket harness), then mutate lengths, omit mandatory TLVs, and replay states out of order; the observable-discrepancy leg (126980) tells you response-shape differentials are available as an oracle, so instrument response bytes, not just status.
- **Blank-password acceptance (126977) generalizes to every "setup mode" gate.** Devices that accept pairing while a physical button/blank credential opens a window turn "authentication required" into "wait for the window." Adjacent-network recon on any home/SMB/IoT engagement: scan TCP 8080 (HAP) plus mDNS `_hap._tcp` alongside the HTTP UI, fingerprint firmware build from the paired-setup descriptors, and report unpatched populations as a class, same firmware-family rule as the airMAX legs above.

## November 19 follow-up: UniFi Access application wave, the controller-to-adopted-device trust leg is the prize (7 GHSAs, Security Advisory Bulletin 073)

Seven advisories against the **UniFi Access application on UniFi OS** ([GHSA-q67f-w5x4-xjp3 / CVE-2026-132802](https://github.com/advisories/GHSA-q67f-w5x4-xjp3) improper link resolution before file access = low-priv to **root code execution on the host**; [GHSA-9jf9-r4jx-4wf4 / CVE-2026-132803](https://github.com/advisories/GHSA-9jf9-r4jx-4wf4) series of authenticated SQLi = privilege escalation on the host; [GHSA-7c5c-qrrc-p845 / CVE-2026-132804](https://github.com/advisories/GHSA-7c5c-qrrc-p845) SSRF to privilege escalation within UniFi OS; [GHSA-rpqv-9vr5-8vqc / CVE-2026-132806](https://github.com/advisories/GHSA-rpqv-9vr5-8vqc) authenticated SQLi for disclosure + unauthorized changes; [GHSA-6m7j-cqmc-p88h / CVE-2026-132805](https://github.com/advisories/GHSA-6m7j-cqmc-p88h) **unauthenticated SSRF** on the host device; [GHSA-5676-q49r-865f / CVE-2026-132807](https://github.com/advisories/GHSA-5676-q49r-865f) improper certificate validation, unauthorized changes to and disclosure from an **adopted UniFi Access device**; [GHSA-q5g9-hj2c-8qfv / CVE-2026-132808](https://github.com/advisories/GHSA-q5g9-hj2c-8qfv) incorrect authorization = arbitrary commands on certain adopted devices; per [Security Advisory Bulletin 073](https://community.ui.com/releases/Security-Advisory-Bulletin-073/677d5551-5ad9-4c85-86e9-4cdd9636a1e2), all S:C or host-scope criticals, most PR:L network-adjacent).

Operator value:

1. **On controller+device product lines, the controller is the springboard, not the destination.** Three of the seven legs cross from the UniFi Access application into **adopted door-controller/reader devices** (command execution, cert-validation break, unauthorized change). The controller-to-adopted-device channel is a standing trust leg: whatever the controller can command, an SSRF or authz bug inside the controller re-exposes to every adopted unit. On any UniFi/Brivo/Genetec/Vidyo-style access-control engagement, map controller listeners separately from device listeners and treat controller compromise as fleet-wide device command authority.
2. **Unauthenticated SSRF (132805) in an access-control app is an internal-recon + adoption-channel probe.** Same-page rule as the earlier UniFi OS legs: prove with owned callbacks and route-class decision tables only; the credential-bearing target here is the controller-to-device management plane, which makes even blind SSRF pricing above the CVSS label.
3. **Certificate-validation break against adopted devices (132807) means the controller-to-device TLS leg does not pin what you think.** On lab-approved networks, check whether the controller validates device certs at all (own-device MITM position on an isolated VLAN); this is the management-VLAN twin of the Fortinet HA/forged-TLS-chain family on this wiki.
4. **Wave-shape fingerprint:** four of seven legs start "malicious actor with access to the network and low privileges," meaning one compromised low-priv account (a receptionist-level door-management user is enough on these products) is the assumed entry. Low-privilege credential value on physical-security platforms is higher than the role label suggests; harvest-and-replay of such accounts should be scored against the controller's root-RCE legs, not the door UI.
5. Validation boundary: owned UniFi Access hardware or customer-approved lab only; marker-file root proofs outside controller config/credential paths, synthetic SQLi canaries returning marker values, owned SSRF callbacks, and never actuate locks, credentials, or door schedules on production systems.

## November 24 follow-up: the phone companion app is an embedded appliance web server, any WiFi client owns the device API (Acer companion-app wave, 8 GHSAs, CVE-2026-128791..128798 + CVE-2026-9790)

A coordinated advisory set for an Acer device companion app (`com.acer.android.m3.webserver`) documents the full anatomy of the embedded-web-server trust break: the admin panel binds port 8080 to **all interfaces including public IPv6** with no firewall (CVE-2026-128797), **any connected WiFi client** reads device info and meeting-recording metadata without credentials (CVE-2026-128798, critical) and deletes recordings with an unauthenticated `HTTP DELETE /meeting-recording/delete` (CVE-2026-128791), unauthenticated routes expose SIM/network state (`/user/hasSimCard`, `/api/device-info`, CVE-2026-9790), an authenticated-only-looking `/user/getNetworkStatus` discloses the SIM phone number and cell-tower ID, i.e. geolocation (CVE-2026-128795), `/user/resetPasswordFlagTest` is reachable pre-auth and forces the next admin login into a password-change prompt (CVE-2026-128793, a login-interception assist), the admin password sits **plaintext** in `shared_prefs/userInfo.xml` (CVE-2026-128794), and a system service exposes raw Binder transactions (`antaiuiserver` transaction 14 `sendMyATCmd`) so **any app on the device** drives the modem for arbitrary AT commands: IMEI/IMSI/ICCID reads and SMS management with no `READ_PHONE_STATE` or `SEND_SMS` permission (CVE-2026-128796).

Operator rules:

- **Enumerate embedded companion-app servers from the network side, not the app side.** If a product ships a phone app that "connects" to the device, fingerprint the device's listening ports from LAN (and WAN, per the public-IPv6 bind here): 8080/8090-style admin panels with no auth challenge are the norm, not the exception. Route battery per discovered server: (1) anonymous GET of every route visible in decompiled app code or the vendor's cloud API docs, (2) DELETE/PUT on GET routes (the delete-route-skips-auth pattern here), (3) "gate helper" routes that *change* auth state (`*Test`, `reset*Flag*` shapes) reached pre-auth, (4) authenticated routes re-checked anonymously for fields they should never return (phone number, tower ID = geolocation).
- **Binder/XPC services are local IPC web APIs with no caller check.** On rooted/test devices, enumerate exported services and their transaction codes (`service list`, `dumpsys`, `service call <name> <code>`) and probe high-numbered transactions: the privileged-vendor-command-behind-default-transaction-code pattern means any app can reach modem/telephony primitives without runtime permissions. Report as a permission-model bypass with the AT-command proof bounded to identity reads (IMEI) on your own device; never demonstrate SMS sending.
- **Plaintext credential storage + forced-reset gate = the ATO pair.** Plaintext admin creds in app-private storage require root/file access, but pair it with the unauthenticated reset-flag route and the chain becomes: intercept the next admin login (which the forced prompt guarantees), replay harvested creds from any WiFi client. Test companion-app "reset test" and "first login" flags as attacker-settable state.
- Validation boundaries: your own device and paired test phone on a lab WiFi; AT-command proofs limited to `AT+CGSN`-class identity reads; never bind-attack third-party devices.
