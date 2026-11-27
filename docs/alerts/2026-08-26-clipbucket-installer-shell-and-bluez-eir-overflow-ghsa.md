# ClipBucket V5 web-installer `php_cli_filepath` shell execution and BlueZ crafted-EIR stack overflow

Source: GitHub Security Advisories, 2026-08-26 hourly scan: [GHSA-h7wf-mrfw-7fxq](https://github.com/advisories/GHSA-h7wf-mrfw-7fxq) / [CVE-2026-80138](https://nvd.nist.gov/vuln/detail/CVE-2026-80138) (critical) and [GHSA-f784-6479-v89p](https://github.com/advisories/GHSA-f784-6479-v89p) / [CVE-2026-80186](https://nvd.nist.gov/vuln/detail/CVE-2026-80186) (high). Two distinct, reusable operator primitives: an **unauthenticated web-installer parameter that reaches shell execution**, and a **wireless in-range protocol-stack overflow via a crafted Bluetooth Extended Inquiry Response (EIR)**.

## What changed

### ClipBucket V5 web installer (CVE-2026-80138, critical)

ClipBucket V5's web installer fails to properly validate or escape the `php_cli_filepath` parameter before passing it to shell execution. An unauthenticated attacker can submit a crafted `POST` to the installer with a malicious `php_cli_filepath` value to execute arbitrary commands as the web server user.

The reusable pattern is the classic **installer-time config parameter -> shell execution** boundary: installers routinely accept paths to runtime binaries (`php`, `python`, `node`) so they can verify the environment, and that path flows into a shell command. It is the same family as the 3X-UI log-path import chain and the `php_cli`/`php_binary` installer parameters seen across PHP app installers.

### BlueZ crafted EIR stack overflow (CVE-2026-80186, high)

A stack-based buffer overflow in BlueZ, the Linux Bluetooth protocol stack. A remote user within Bluetooth radio range can send a specially crafted Extended Inquiry Response (EIR) packet that overflows a stack buffer when the target device performs Bluetooth discovery. This can crash the `bluetoothd` service (DoS) and may allow arbitrary code execution.

The reusable pattern is a **wireless in-range protocol-parser overflow**: an unauthenticated, radio-range attacker sends a crafted advertisement/inquiry-response that the local stack parses into a fixed-size stack buffer. EIR parsing is a classic target because the payload is fully attacker-controlled and unauthenticated.

## Operator triage

### ClipBucket
1. **Fingerprint the installer.** Identify externally reachable ClipBucket V5 installers: the installer route, the `php_cli_filepath` form field, and version markers. An exposed installer on a live host is the pre-condition; most real deployments complete installation, so this is highest-value on partially configured / reinstallable instances.
2. **Confirm the shell sink.** The impact ceiling is the web server user. If the app runs as `www-data`/`apache`/`nginx` worker, the command execution is that user.
3. **Scope the primitive as unauthenticated RCE.** No login, no upload, no CSRF, a single crafted `POST` field. This is a top-tier finding on an in-scope target.

### BlueZ
1. **Fingerprint Bluetooth stack and exposure.** Confirm the target runs BlueZ (`bluetoothd`) and that the host performs Bluetooth discovery (inquiry), a phone/desktop with Bluetooth enabled in a Bluetooth range. The overflow fires during *discovery*, so the target must be actively inquiring or accept inquiry responses.
2. **Confirm in-range.** This is a physical / wireless proximity primitive. Value is highest in shared-physical-space red-team work (office, venue, device-in-warehouse) rather than remote bug-bounty.
3. **Prioritize by impact.** DoS (crash `bluetoothd`) is the reliable result; code execution is possible but unproven in the advisory. Report DoS as the confirmed primitive and RCE as the ceiling, and prove whichever you can in a lab.

## Replayable validation boundaries

Validate on authorized, disposable hardware / VMs only. Do not target production hosts, shared wireless infrastructure, or devices you do not control. Do not crash services on a live host, do not exfiltrate data, and do not run payloads against unowned devices.

### ClipBucket lab
- A disposable ClipBucket V5 instance in an incomplete-install state, on a VM/container you own.
- Craft the `POST` to the installer with a `php_cli_filepath` value that is a canary shell command (a marker script that writes a canary file), not a real payload.
- Confirm the command executes as the web server user and the canary file is created. Record the exact field, the value, the process user, and the canary effect. On a patched/control build, confirm the value is rejected or escaped.
- Do not run destructive commands; the proof is the canary write plus process-user confirmation.

### BlueZ lab
- A disposable BlueZ host (VM/container with a virtual Bluetooth adapter, or dedicated test hardware) and a second controlled BLE/BT device within range.
- Use a controlled Bluetooth radio to emit a crafted EIR with an oversized/edge-case field that overflows the stack buffer during the host's discovery.
- Confirm DoS: the host's `bluetoothd` crashes / restarts, with the crash signature (assert/segfault, core) captured. Record the crafted EIR bytes, the crash signature, and the pre/post state.
- If pursuing code execution, prove it only on the isolated lab host with a controlled stack canary/controlled return; do not attempt exploitation on shared or production hardware.
- Keep all radio traffic within your controlled lab airspace; never transmit test beacons in a shared venue or against unowned devices.

## Reporting heuristics
- **ClipBucket:** frame as **unauthenticated web-installer `php_cli_filepath` -> shell execution as web server user**. Record the route, the exact crafted value, the process user, and the canary effect. State the version (V5) and note the unauthenticated pre-condition.
- **BlueZ:** frame as **in-range crafted EIR -> BlueZ `bluetoothd` stack overflow during discovery -> DoS (and possible RCE)**. Record the crafted EIR structure, the crash signature, the radio-range pre-condition, and the DoS/RCE split.
- Keep the two as distinct findings (different products, different attack surfaces) but group them on this page as a "reusable installer-parameter-shell + wireless-protocol-overflow" pairing.

## November 19 follow-up: JTL-Shop web installer stays live after install, state-changing tasks ungated, self-service takeover to code execution ([GHSA-2f69-qhmw-ww6m](https://github.com/advisories/GHSA-2f69-qhmw-ww6m) / CVE-2026-123058, critical)

JTL-Shop's web installer runs its state-changing installation tasks **without checking whether the shop is already installed**, and the installer directory is **not removed or locked after installation**. An unauthenticated remote attacker who reaches the installer directory supplies their own database credentials, creates administrator and synchronisation accounts, and overwrites the shop configuration, escalating to full shop takeover including code execution on the server.

This is the sharper sibling of the ClipBucket leg above. ClipBucket's exposure is a partially configured instance; JTL-Shop's exposure is a **completed** production shop whose installer never closed. Operator rules:

- **Fingerprint installers as a permanent attack surface, not a first-run artifact.** On any PHP/e-commerce target, enumerate conventional installer routes (`/install`, `/setup`, `/admin/install`, vendor-specific paths) *after* the app is clearly operational. A 200 with a form on a live shop is the finding; the re-run-the-installer path is unauthenticated account creation plus config overwrite.
- **State-changing installer tasks need an installed-state gate, and the gate is the probe.** Decision table per installer route: fresh-install (expect functional), post-install without session (the JTL-Shop bug: expect rejection, got takeover), post-install with valid admin session (expect reconfigure or lockout). The absent middle check is the class; grep any installer code path for `is_installed`/lockfile consultation before task dispatch.
- **Bring-your-own-database-credentials is the escalation leg.** An installer that accepts DB credentials re-points the app at attacker-controlled MySQL: every subsequent query, including session and payment data, flows to you, and admin account creation completes the takeover. When proving this on an approved target, stop at form reachability plus the version marker; the credential-swap is lab-only against your own disposable DB.
- Same-product tracked without publication: JTL-Shop delivery-address ID taken from the session into the order without owner verification, sequential IDs enumerate other customers' names/addresses into your order confirmation (gr33/125060, high, IDOR-plus-enumeration on checkout); failed-login limiter keyed to client-controlled `X-Forwarded-For` lets a few spoofed requests permanently block JTL-Wawi order sync (fcwx/22311, high, XFF-as-identity DoS class); JTL PayPal Checkout customer-name stored XSS fires in the admin open-orders page via entity-encoded name on an abandoned PayPal order, escalating to admin-account creation (7m3m/125061, high; the guest path double-encodes, so register first, a free self-registration gate).

## November 24 follow-up: Drupal Core installer stays reachable on live sites, KEV'd with confirmed exploitation within a day of disclosure ([CVE-2026-132165](https://nvd.nist.gov/vuln/detail/CVE-2026-132165) / [SA-CORE-2026-017](https://www.drupal.org/sa-core-2026-017), highly critical 20/25, KEV 2026-11-24)

Drupal Core ships `install.php`, and under specific conditions an unauthenticated attacker can drive it to **attempt a reinstall of a live site**, leading to site takeover or remote code execution. The advisory reports exploitation on live sites as early as 2026-11-19 19:00 UTC, one day after the Nov 18 advisory, affected bands `<10.6.22 || >=11.0.0 <11.3.22 || >=11.4.0 <11.4.13`, and notes that **some but not all exploit paths are mitigated when the web server cannot write to or change permissions on `settings.php`**. Discovered by Anthropic's OSS Scanner (ANT-2026-GMRPK0BU). This is the JTL-Shop rule validated on the highest-volume CMS in the KEV catalog: the installer is a permanent attack surface unless it is removed, and "the app is obviously operational" says nothing about installer reachability.

Operator rules this leg adds to the page:

- **Probe `install.php` (and the `core/install.php` variant) as a permanent recon item on every Drupal target**, not just on fresh installs. The observable classes are distinct and reportable: installer form renders on a live site (this CVE's precondition), installer redirects to the site (properly locked), or 404 (removed by host). Rendering alone is the finding; you never need to complete a reinstall on a third-party host.
- **State-gate audit generalizes beyond Drupal.** An installer that performs state-changing tasks without consulting installed-state is the same bug shape as JTL-Shop's missing `is_installed` check. On any PHP/CMS target, enumerate installer/setup routes (`/install`, `/core/install.php`, `/setup`, `/admin/install`) *after* confirming the app is live, and record which route returns a functional form. The reinstall path's real power is bring-your-own-database-credentials plus admin account creation: every subsequent query, including session and payment data, would flow to attacker-controlled MySQL.
- **Write-permission posture on config files is an exploit-path discriminator you can sometimes observe externally.** The vendor states writability of `settings.php` splits exploit paths; version-marker timing, error text leakage, and which install steps respond are passive tells. Keep proof to route reachability plus version evidence (`/core/misc/drupalSettingsLoader.js`, `CHANGELOG.txt`, meta generator); the actual reinstall is lab-only against your own disposable site in the affected band.
- **KEV-to-exploitation lag on this class is days, not weeks.** ITW reported one day post-advisory means a dark-window probe window is real on unpatched estate recon: enumerate the version band first, and treat a reachable installer inside that band as a critical, KEV-backed finding.

Validation boundary: lab Drupal 11.3.x in the affected range with a disposable DB; prove the reinstall flow reaches the database-credentials form against your own MySQL; never submit installer state changes at a production site you do not own.

## November 27 follow-up: Drupal installer takeover survives SA-CORE-2026-017 in unusual install states, KEV'd with forensic triage ([CVE-2026-136716](https://nvd.nist.gov/vuln/detail/CVE-2026-136716) / [SA-CORE-2026-019](https://www.drupal.org/sa-core-2026-019), highly critical 21/25, KEV 2026-11-27 due 11-30)

One week after SA-CORE-2026-017, Drupal shipped SA-CORE-2026-019: **sites in unusual or incomplete installation states, including production sites, remain takeable-over through `install.php` even after the previous fix**. Bands `<10.6.23 || >=11.0.0 <11.3.23 || >=11.4.0 <11.4.14`. Three operator-critical properties the advisory states explicitly: (1) **the vulnerable state is not visible in the UI**, so "the site looks normal" rules nothing out; (2) **already-compromised sites may no longer be in the vulnerable state**, so absence of the precondition is itself a compromise indicator; (3) the fix needs `update.php`, a post-upgrade state-change step, meaning patch-the-files alone leaves the state unfixed. Any site that left its installer reachable during the SA-CORE-2026-017 window may already be owned: check user 1 activity and email ownership. Durable rules this adds: **incomplete-fix residual-state classes need their own probe battery after each advisory** (render `install.php`, record which of renders/redirects/404 you get, diff before/after the vendor's claim of full coverage); when a vendor says "already secured the installer = not vulnerable," the *secured* and *unsecured-but-abnormal* states are distinct test targets; and a fix that requires a separate update step is a fingerprint for partial-patch estates, check version marker vs schema version mismatch where observable. Same validation boundary as above: your own lab site in band only.

## Safety
- **Authorized, in-scope targets only.** Both require lab mirrors; never test a production installer or a live Bluetooth host you do not own.
- **Canary payloads only.** Use marker writes / controlled crashes; do not deploy real payloads, do not exfiltrate, and do not touch production state.
- **Controlled radio airspace only.** BlueZ testing must be in a controlled, owned wireless environment; never transmit test beacons in a shared venue or against unowned devices.
- **No destructive DoS on live systems.** Confirm the crash on a disposable host, not a production one.
