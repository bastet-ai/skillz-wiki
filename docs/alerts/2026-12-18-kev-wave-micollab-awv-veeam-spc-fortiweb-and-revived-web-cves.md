---
title: "KEV wave (35 CVEs): MiCollab AWV, Veeam SPC, FortiWeb, and revived web CVEs"
---

# KEV wave (35 CVEs): MiCollab AWV, Veeam SPC, FortiWeb, and revived web CVEs

**Wave in one line:** CISA's catalog moved from 1826 entries on 2026-12-12 to 1861 entries on 2026-12-18. The 35 additions are a 35-entry ITW signal with three operator themes: an eight-CVE MiCollab Audio, Web and Video Conferencing (AWV) cluster, a broad identity and edge appliance authentication-bypass cluster, and a retroactive KEV stamping of old web CVEs that many estates still run unpatched.

Source: CISA Known Exploited Vulnerabilities catalog, version 2026.12.18, 1861 entries, cveID-set sha `3ade934b` (short), 35 entries added 2026-12-15 through 2026-12-18. Required actions in this catalog use CISA BOD 26-04 risk-based update guidance and the forensics triage requirement; some older cloud entries retain BOD 22-01 language. This page is the operator reading, not a full vendor advisory. Previous sweep: [2026-12-12 KEV entry](cisa-kev.md).

## Mitel MiCollab AWV eight-CVE cluster

Mitel's MiCollab and MiVoice Business Solution Virtual Instance entries arrived as a single block. Two legs require no authentication, several need an authenticated user, and the AWV component dominates the set.

- **CVE-2026-146888** (MiCollab OS command injection, AWV): unauthenticated remote attacker executes arbitrary commands due to insufficient validation of attacker-controlled input. Highest priority in the block for internet-exposed MiCollab.
- **CVE-2026-146879** (hard-coded credentials, AWV): unauth attacker reuses embedded service-account credentials to reach conferencing functionality, create and schedule conferences, and read conference metadata.
- **CVE-2026-155111** (insecure default, AWV): insecure web server configuration lets an unauthenticated attacker execute pre-staged malicious content as the web server.
- **CVE-2026-146868** (unrestricted dangerous-file upload, Client Service): authenticated attacker uploads a crafted file and executes code as the web server.
- **CVE-2026-146859** (OS command injection, AWV): authenticated administrative attacker executes arbitrary commands.
- **CVE-2026-155112** (OS command injection, AWV): authenticated attacker executes arbitrary commands through insufficient parameter sanitization.
- **CVE-2026-146857** (SQL injection, AWV): authenticated administrative attacker injects SQL and escalates to arbitrary operating system commands.
- **CVE-2026-155117** (untrusted search path, NPM component): authenticated local attacker loads an attacker-controlled configuration file and executes commands with elevated privileges.

The earlier MiCollab five-pack watch is now closed by this block: the November open list (137721, 137723, 137724 and siblings) is superseded by these 2026-CVE AWV entries. MiCollab remains a standing perimeter target with a long-lived unauth RCE pattern; fingerprint the exact build and the exposed AWV/NPM services before choosing a leg.

## Identity, edge, and management-plane cluster

These are the KEV additions where an unauthenticated or low-privilege request crosses directly into administrator, agent, or system authority:

- **Veeam Service Provider Console CVE-2026-58073**: authentication bypass through an alternate path or channel; unauth attacker impersonates a managed agent and obtains that agent's credentials. Companion **CVE-2026-58072**: path traversal in the same product allows arbitrary file writes on the management server, which the catalog notes can become remote code execution. The agent-credential leg and the write leg compose into a management-plane chain.
- **Fortinet FortiWeb CVE-2026-142383**: GUI path traversal lets an unauthenticated remote attacker bypass authentication and execute requests as an administrator.
- **Barracuda Email Security Gateway CVE-2026-151754**: unauthenticated web-interface OS command injection with root-level access to the appliance.
- **Drupal Core CVE-2026-154269**: JSON:API missing authorization; an unauthenticated attacker reads and discloses data that should be restricted. The JSON:API surface is the boundary, not the web UI.
- **Ping Identity PingAM CVE-2026-133146**: incomplete disallowed-input list lets an attacker register a username matching a reserved identity and gain temporary unintended elevated access. The advisory scope is default, unhardened self-hosted deployments with self-service registration exposed in the top-level realm, including PingIDM and ForgeOps deployments.
- **SAP NetWeaver AS ABAP and ABAP Platform CVE-2026-120017**: improper cryptographic-signature verification can let an unauthenticated attacker bypass authentication and impersonate users, including privileged accounts, under certain configurations.
- **ONLYOFFICE Workspace CVE-2026-142119**: on Linux deployments running on Mono, the authentication page does not validate ViewState integrity, so an unauthenticated attacker executes arbitrary commands with the ONLYOFFICE service account.
- **Broadcom VMware vCenter Server CVE-2026-123903**: vmdir improper authentication; an unauthenticated attacker with network access bypasses authentication and performs privileged directory operations, potentially creating an administrator account and reading vCenter SSO information.
- **Claris FileMaker Server CVE-2026-86934**: an extended-privilege header bypasses the disabled Custom Web Publishing with XML setting and reaches the XML Web Publishing interface.
- **Zyxel USG, ZyWALL, USG FLEX, ATP, VPN, and NSG CVE-2022-0342**: CGI program lacks a proper access-control mechanism; an unauthenticated attacker bypasses web authentication and obtains administrative access.
- **F5 BIG-IP CVE-2026-41225**: iControl REST incorrect use of privileged APIs lets a highly privileged authenticated attacker (at least the Manager role) create configuration objects that run arbitrary commands.
- **Cisco Secure Firewall ASA and FTD CVE-2026-131524**: unauthenticated remote heap-based buffer overflow allowing arbitrary code execution.
- **Microsoft Windows HTTP.sys CVE-2026-145705**: unauthenticated remote out-of-bounds read discloses sensitive memory through crafted HTTP requests.
- **Adobe Experience Manager CVE-2025-54249**: low-privileged attacker SSRF manipulates server-side requests, bypasses controls, and obtains unauthorized read access.
- **Acronis Backup plugin for cPanel & WHM CVE-2026-152070 and CVE-2026-152079**: local privilege escalation through improper authorization in system log collection and OS command injection in the same plugin. Host-local legs, useful after a shared-hosting or cPanel shell.

## Revived web CVEs: retroactive KEV stamping

The rest of the wave is old but newly KEV-listed. That means finding the product is not enough: check the exact version and the configuration conditions in the vendor advisory, then test the route family the CVE names. These are high-value because unpatched legacy instances are common and exploitation is known.

- **Next.js CVE-2025-29927**: improper authorization when the application relies on Next.js middleware to enforce access control. Test the middleware skip path (`x-middleware-subrequest` class of request header) against protected routes and compare the response with and without it. Confirm the exact Next.js version and whether middleware is the only authorization gate.
- **Grafana CVE-2025-4123**: client-side path traversal XSS plus open redirect to an attacker-hosted frontend plugin. When the Grafana Image Renderer plugin is installed, the open redirect also yields SSRF and unauthorized resource reads. Test renderer and redirect paths separately; the frontend-plugin redirect is the browser trigger.
- **Liferay Portal and DXP CVE-2025-4576, CVE-2025-4388, CVE-2024-25608**: reflected XSS in the blogs cover-image caption, reflected XSS in Marketplace App Manager, and open redirect bypassing redirect validation. All three are unauthenticated browser-side legs; the first two need the legitimate page context.
- **Apache HTTP Server CVE-2024-38474**: mod_rewrite improper encoding or escaping can expose scripts in directories that are not directly URL reachable or disclose CGI source. Exploitability depends on the rewrite rules, so enumerate them from behavior and look for the misleading rewrite path.
- **Apache Tomcat CVE-2023-45648**: invalid HTTP trailer header causes Tomcat to treat one request as multiple requests. This is the trailer-based request-smuggling leg; validate in front of a reverse proxy with a single connection and raw bytes.
- **Argo CD CVE-2024-37152**: improper authentication on `/api/v1/settings` exposes the `passwordPattern` setting unauthenticated. Use as an unauthenticated fingerprinting and configuration oracle, then map the exposed Argo CD instance.
- **ADOdb CVE-2025-46337**: SQL injection when an application connects to PostgreSQL and passes user data to `pg_insert_id()`. Check legacy PHP applications using ADOdb with PostgreSQL; the method name is the code-search anchor.
- **Apple CVE-2022-32793, CVE-2022-26771 and Google Chromium CVE-2024-3157**: GPU-driver and IOSurfaceAccelerator memory-corruption legs, plus a Chromium Compositing out-of-bounds write that can escape the GPU-process sandbox after a GPU-process compromise. These are host-side and browser-chain prerequisites, not remote web checks.

## Operator rules

- **KEV retro-stamping means old CVEs become priority recon.** Re-scan estate inventories for the exact product and version, and test the named route family behind the actual patch boundary rather than treating the CVE as historical.
- **The 35-entry wave is a target-selection shortcut.** MiCollab AWV, Veeam Service Provider Console, FortiWeb, Barracuda ESG, and the PingAM self-registration path are the ones where an unauthenticated request reaches administrator or agent authority.
- **Compose product-level legs.** Veeam SPC agent impersonation plus the path-traversal write is a two-CVE management-plane chain; Grafana's open redirect plus Image Renderer is a browser-to-SSRF chain. Report both steps explicitly.
- **Do not publish blue-team response steps as the finding.** For each target record the route, version evidence, configuration precondition, and a reversible proof. Leave mitigation guidance to the vendor advisory.
- **Fingerprint the KEV version state, not just the banner.** Zyxel and Claris legs hinge on configuration toggles or alternate interfaces; the version alone does not prove reachability.

!!! warning "Authorized validation only"
    Use owned or explicitly scoped lab deployments and synthetic accounts. For MiCollab, Veeam, FortiWeb, Barracuda, and vCenter, never change production configuration, create live administrator accounts, or run destructive command payloads. For browser legs, use one owned browser profile and an owned callback domain. Never test old CVEs against third-party infrastructure without a written scope.

## December 22 KEV update: ServiceNow unsafe reflection and Apple MobileBackup SQL injection

The 2026-12-22 catalog adds two entries (1863 total, sha `9fd2c80e`, dateAdded 2026-12-22, remediation due 2026-12-25):

- **ServiceNow AI Platform, CVE-2026-138442 (CWE-470 unsafe reflection)**. An unauthenticated attacker selects a class or code path through externally controlled input and bypasses the script sandbox to execute arbitrary JavaScript on the instance. Operator checks: unauthenticated bootstrap endpoints that accept class names, `JSUtil`/`GlideSystem` script-include parameters, and record-bound script conditions that deserialize before authorization. Validate on an owned PDI with a marker script that writes a canary record; do not change production scripts, workflows, or system properties. This is the highest-value KEV addition of the cycle.
- **Apple iOS and iPadOS, CVE-2026-145459 (CWE-89 SQL injection)**. A crafted SQLite backup file reaches SQL injection in MobileBackup handling and leads to arbitrary code execution on the device. Validate only on an owned test device with a disposable backup and a marker file; do not send crafted backups to production devices.
