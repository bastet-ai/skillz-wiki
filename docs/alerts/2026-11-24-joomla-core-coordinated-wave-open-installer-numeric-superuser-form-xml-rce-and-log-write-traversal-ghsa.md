# Joomla core wave (59 GHSAs): installed sites keep a usable web installer

Source: 2026-11-24T18:30-18:31Z coordinated GitHub advisory release (Joomla CNA IDs 20261101-20261158, bands 1.5.0/1.6.0 through 5.4.10 and 6.0.0-6.2.0 depending on leg). The wave is dominated by two clusters that fold into known classes (~20 admin-panel stored-XSS legs in component title/name fields, ~15 per-action ACL-coverage drift legs) plus a DoS quartet and an information-disclosure octet, all tracked without publication. The legs below carry new or sharpened operator axes.

**Wave in one line:** a fully installed Joomla site still runs its web installer if the `installation/` directory survives, a numeric username can match the emergency root user through a loose comparison, media custom-field parameters escape into the generated form XML to reach RCE, a request-supplied language parameter selects the included file, and scheduled-task log file names write entries outside the log folder.

Core advisories on this page: [GHSA-2x8j-jjx8-5jrm / CVE-2026-123214](https://github.com/advisories/GHSA-2x8j-jjx8-5jrm) (missing authentication in web installer, critical), [GHSA-724v-fx9x-78j8 / CVE-2026-129371](https://github.com/advisories/GHSA-724v-fx9x-78j8) (improper root user check, high), [GHSA-mf75-79r6-mp6p / CVE-2026-129393](https://github.com/advisories/GHSA-mf75-79r6-mp6p) (RCE through media custom field parameters, critical), [GHSA-44h7-3mwh-66rp / CVE-2026-126045](https://github.com/advisories/GHSA-44h7-3mwh-66rp) (local file inclusion through language parameter, critical), [GHSA-f5hj-ppwq-p43g / CVE-2026-127297](https://github.com/advisories/GHSA-f5hj-ppwq-p43g) (race condition in formatted text logger, critical), [GHSA-pr4w-43p5-vwpg / CVE-2026-129394](https://github.com/advisories/GHSA-pr4w-43p5-vwpg) (path traversal in com_scheduler task log file name, high), [GHSA-c65w-jmgc-r834 / CVE-2026-123210](https://github.com/advisories/GHSA-c65w-jmgc-r834) (insufficient extension checks in com_media rename/copy, high), [GHSA-j9gf-8mjv-4g6c / CVE-2026-129373](https://github.com/advisories/GHSA-j9gf-8mjv-4g6c) (password reset token not invalidated on password change, medium), [GHSA-c45j-jm5x-hxq4 / CVE-2026-129381](https://github.com/advisories/GHSA-c45j-jm5x-hxq4) (CSRF token leak in install from web, high), [GHSA-2f48-78jm-gjgj / CVE-2026-129388](https://github.com/advisories/GHSA-2f48-78jm-gjgj) (path traversal in com_media search, medium), [GHSA-rvr8-5ghg-x358 / CVE-2026-129370](https://github.com/advisories/GHSA-rvr8-5ghg-x358) (missing authentication in com_privacy request form, medium), [GHSA-78vf-c578-vj88 / CVE-2026-129425](https://github.com/advisories/GHSA-78vf-c578-vj88) (Sourcerer cross-fragment PHP execution, high, Regular Labs extension, folded on the [July 28 Regular Labs page](2026-07-28-joomla-regular-labs-extension-boundaries-ghsa.md)).

!!! warning "Authorized validation only"
    Disposable Joomla installs only. The installer leg is destructive against a live site (it rewrites `configuration.php`), so on customer production prove route reachability with GET evidence and never drive the install form. Use synthetic articles, users, fields, tasks, and files. The log-write legs write files: prove with marker names inside a lab document root you own. No production admin panels, no real user data.

## 1. The installer that never closed (CVE-2026-123214, critical)

The web installer remains usable on an installed site **as long as the `installation/` folder exists**: unauthenticated users can drive it to rewrite the site configuration. Deployment scripts that omit the post-install deletion step (or restore backups that re-add the folder) leave a full-config takeover endpoint on the public internet. This is the same defect family as the Drupal `install.php` KEV exploited within a day of disclosure (see the [August 26 installer shell page](2026-08-26-clipbucket-installer-shell-and-bluez-eir-overflow-ghsa.md)) and the ClipBucket installer shell: installers ship guard logic that assumes a stateful ritual (delete the folder) instead of checking "already installed" on every request.

Operator rules:

1. **Fingerprint `/installation/` (or `install.php`, `setup/`, `install/`) on every self-hosted web app, not just Joomla.** A 200 with a form on a running site is a critical finding before you touch it.
2. **State-check audit (white-box):** the guard must be a runtime database/config check, not folder existence. Folder-existence guards fail-open the moment any restore, rsync, or CI deploy re-creates the path.
3. **Report framing:** reachability plus config-rewrite proof in a lab clone, with the production evidence limited to the route decision table (GET `/installation/` = form, POST never sent). Quantify blast radius: config rewrite is site takeover, and on some CMSes it chains to code execution through database-credential fields pointing at attacker MySQL.

## 2. Loose comparison turns a numeric username into the super user (CVE-2026-129371, high)

The emergency root user check compares the configured root account **against the username with a loose comparison**, so an account with a numeric username matches without ever holding the real credentials path. PHP `==` between an integer-ish username and the configured value (or `0`-family coercion edge cases) hands super-user privileges to a self-registered or attacker-created account named e.g. `1`.

Operator rules:

1. **Identity comparisons get the type-juggling battery:** numeric strings, `0`, `"0e..."` hashes, arrays, booleans, whitespace-padded digits, and unicode-digit lookalikes. Compare-equals (not identical-equals) anywhere near "is this the super user / owner / admin" is a privilege grant.
2. **Enumerate the product's special accounts first** (root user, recovery account, system user, `admin`-named built-ins). The loose comparison only pays off when a known name or id exists; the config table tells you which.
3. **White-box grep:** `== \$user`, `== $username`, `in_array($x, ...)` without strict flag on the privilege decision path. Black-box shape: register numeric-named lab accounts and diff capability surfaces; on production, registration is usually closed, so price this as a lab-proven class and check usernames of existing low-priv accounts you own.

## 3. Form XML built from field parameters is a code-execution sink (CVE-2026-129393, critical)

Media custom field parameters were inadequately escaped **in the generated form XML**; manipulating the form definition led to RCE. The shape: a field-type parameter string is interpolated into XML that the framework later *interprets as instructions* (form definitions drive rendering, filtering, and field-type dispatch), so the parameter is not data, it is a second-order injection into an executable descriptor.

Operator rules:

1. **Any user-controlled string that lands in generated XML/JSON/YAML that the same framework then interprets is an injection sink**, even when the CRUD layer is perfectly parameterized. Grep for string concatenation into `simpleXML`/`SimpleForm`/schema generation fed by field parameters.
2. **Field parameters are attacker-reachable through any role allowed to create custom fields** (often manager+, not admin). The custom-field editor is an XML injection surface before it is a configuration surface.
3. Validation boundary: in a lab, craft a field parameter that closes the attribute and adds a field-type node the form renderer executes (e.g., a callable/script-capable type from the same allowlist family). Prove with an inert marker evaluated at form render; do not deploy a real payload.

## 4. Language parameter selects the included file (CVE-2026-126045, critical)

The `lang`/language request parameter is used to build the path of included language files **without validation**. Locale parameters exist on every multilingual app and are usually fuzzed last because "it only picks a translation."

Operator rules:

1. **Run the LFI battery on every locale-shaped parameter** (`lang`, `language`, `locale`, `tpl`, `theme`, `view`): traversal (`../../etc/passwd%00`-era and stream-wrapper variants), path-prefix tricks (`../`, `....//`), and remote-include probes where `allow_url_include` might be on.
2. Translation-file inclusion often restricts extension (`.ini`, `.xml`, `.php` appended) but not directory: pair traversal with a file you already uploaded (avatar, media, log) whose bytes parse as the expected format to get code execution through PHP-parseable upload content.
3. Fingerprint first: response language switching (`lang=fr` changes markup) proves the parameter reaches a loader; that is the cheap positive control before any traversal bytes.

## 5. Log writes are code-delivery writes: filename traversal and header-strip race (CVE-2026-129394, CVE-2026-127297)

Two legs make the log file the target: the scheduler's task log **file name** was inadequately validated, letting log entries be written **outside the log folder**, and a race in the formatted-text logger can **recreate a log file without its protective header**. Joomla's log files carry a header line (`.php` wrapper / `defined('_JEXEC') or die` style) that neutralizes direct execution; racing the recreation strips exactly that.

Operator rules:

1. **Every log-configuration field that accepts a filename is a path-traversal write target.** Scheduler/cron/job UIs that let you name the log file (`task.log`) go through the same containment audit as upload paths. Prove with a marker filename one directory up, then stop.
2. **Log "protection" that is one header line is raceable.** Any defense implemented as "write a preamble when creating the file" must be tested under concurrent writers: hammer the log rotation/creation path from parallel requests, then fetch the log over HTTP. This generalizes to every app whose log hardening is a preamble or an `.htaccess` sibling.
3. Chain thinking: traversal write (leg 1) puts bytes where the header race (leg 2) does not protect them; both legs need only a mid-privilege account with scheduler or content-edit rights.

## 6. Final-extension-only validation in media rename/copy (CVE-2026-123210, high)

The local media adapter's rename and copy actions **validate only the final file extension**, so a blocked extension earlier in the name survives (`payload.php.jpg` stored and served per server parsing, or renamed later back to the dangerous form by a second rename).

Operator rules:

1. **Validate-target vs stored-name mismatch by parameter pair**: the guard reads the last dot, the filesystem stores every dot. Run the double-extension battery (`x.php.jpg`, `x.jpg.php`, `x.phP`, `x.php%00.jpg`, `x.php.jpg%20`) through rename *and* copy actions separately, they frequently diverge.
2. Sibling-action parity again (the rename action, the copy action, and the upload action each get their own validator): patch coverage is per-action, so audit all three verbs on the same adapter.

## 7. Lifecycle and token hygiene legs

- **Reset tokens survive password change** ([CVE-2026-129373](https://github.com/advisories/GHSA-j9gf-8mjv-4g6c)): a previously issued reset link still works after the user changed their password. Operator rule: the invalidation battery for every credential-family token (reset, invite, magic link, API key) is "change or rotate the underlying secret, then replay the old token." A pending reset token is a persistence primitive on an account you briefly controlled (email-only compromise, forgotten link).
- **Install-from-web ships the admin CSRF token to a third-party host** ([CVE-2026-129381](https://github.com/advisories/GHSA-c45j-jm5x-hxq4)): the feature submitted the administrator's CSRF token to third-party sites during package download. Any page or URL the install-from-web feature fetches learns a valid admin token. Operator rule: sweep every feature where an admin session fetches an attacker-selectable URL (install-from-URL, feed import, webhook test, oEmbed, media-from-URL); the outbound leg is a token exfil channel and a SSRF channel at once. Prove with your own listener logging received query strings; never collect real tokens from live sites.
- **Guest privacy-request spam** ([CVE-2026-129370](https://github.com/advisories/GHSA-rvr8-5ghg-x358)): the com_privacy request form has no authentication and needs no email identity, creating request records plus admin notifications. Not a headline bug, but a reusable signal: unauthenticated record-creating forms with admin-notification side effects are phishing-delivery channels (admin receives an email that appears to come from the system).

## 8. The tracked clusters (no separate publication)

- **~20 admin-panel stored XSS legs** (module titles, component item names: banners, contacts, newsfeeds, finder, associations, guided tours, scheduler titles, installer changelog, joomla-dialog header, note custom field, form-field `showon` attribute, module positions): one class, "every administrator-view title/name field is a stored-XSS sink in the admin session." The `showon`-attribute leg is the notable variant (attribute-injection into generated form markup, sibling of the September Svelte attribute-spread rule). Report one leg per component with execution evidence if you find one live; do not expect five findings per site.
- **~15 ACL-coverage drift legs** (publishing dates in com_menus/com_contact, com_fields, com_workflow stages, com_media file create/overwrite, webservice endpoint families, com_login logout, com_content vote): per-action ACL registration is the defect, the CRUD path is gated and the alternate verb (publish-date edit, delete via alternate controller, webservice verb) is not. The per-action coverage battery from the September 21 precedence page applies unchanged: enumerate every task verb per component and diff the ACL table.
- **Webservice information-disclosure octet** (com_config webservice, global SMTP + OAuth2 settings, mail-template SMTP/OAuth2, com_content tag filter, Schema.org plugin, mod_articles_popular, com_contact associations): authenticated low-privilege reads of configuration secrets. Treat `webservice`/REST alternate entry points as a distinct authz surface from the UI (known class), and treat SMTP credential reads as pivot fuel for the mail channels above.
- **DoS quartet** (InputFilter tag cleaning + punycode conversion, com_finder query, email cloaking plugin): availability-only, tracked.

## What to report

A live Joomla target where `/installation/` renders its form on an installed site is a critical, one-line, screenshot-grade finding. The root-check and form-XML legs need lab reproduction (disposable install, inert markers) before reporting; state the precondition precisely (numeric-username registration open or an existing numeric account; custom-field creation role). Log-traversal proofs must be marker files in lab installs; on customer production, capture request/response framing only.

## Related pages

- [August 26 installer shell and BlueZ page](2026-08-26-clipbucket-installer-shell-and-bluez-eir-overflow-ghsa.md) (installer re-exposure family, Drupal KEV sibling)
- [July 28 Regular Labs extension boundaries](2026-07-28-joomla-regular-labs-extension-boundaries-ghsa.md) (Sourcerer two-author matrix, extended this wave)
- [October 5 Joomla extension wave](2026-10-05-joomla-extension-token-existence-public-controller-and-task-trigger-ghsa.md) (extension-level authz drift)
- [September 21 auth-precedence page](2026-09-21-auth-method-precedence-http-verb-allowlists-and-acl-tiebreak-drift-ghsa.md) (per-action ACL coverage battery)
