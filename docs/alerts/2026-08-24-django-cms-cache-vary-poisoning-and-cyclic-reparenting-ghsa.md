# django CMS page-cache Vary poisoning and plugin-tree cyclic-reparenting DoS

Source: GitHub Security Advisories REST `published` feed, 2026-08-24: [GHSA-fwjf-m4qw-9f2x](https://github.com/advisories/GHSA-fwjf-m4qw-9f2x) / [CVE-2026-54625](https://nvd.nist.gov/vuln/detail/CVE-2026-54625) and [GHSA-8jj7-4v57-frf5](https://github.com/advisories/GHSA-8jj7-4v57-frf5) / [CVE-2026-54623](https://nvd.nist.gov/vuln/detail/CVE-2026-54623). Fixed in `django-cms` `5.0.8` ([commit](https://github.com/django-cms/django-cms/commit/8758714b865ffa79c6bcd0e5c503958ea48885aa), [5.0.8 release](https://github.com/django-cms/django-cms/releases/tag/5.0.8)).

This batch is durable because it captures two reusable CMS testing patterns: a **cache-key / `Vary`-header differential** where the CMS emits a `Vary` response header but does not fold the varied request header into its own cache key (poisonable shared cache), and a **recursive-CTE traversal without a cycle guard** that an authenticated low-priv user can weaponize into a worker-stalling DoS. Both are directly replayable on any django CMS 5.x deployment below 5.0.8 and generalize to any framework that separates "emit `Vary`" from "key the cache on the varied value".

## What changed

- **Page cache ignores plugin-declared `Vary` headers (CVE-2026-54625, medium).** `_page_cache_key` keys only on cache prefix, site, language, path, and timezone. `set_page_cache` collects a plugin's `get_vary_cache_on()` headers and calls `patch_vary_headers` (so the *response* `Vary` header is correct), but stores and retrieves the page under a header-agnostic key. `get_page_cache` therefore returns whichever variant was cached first.
  - **Information disclosure:** when a plugin varies output on a request header (e.g. `Country-Code`), the variant rendered for the first anonymous visitor is served to everyone until the entry expires.
  - **Cache poisoning:** an unauthenticated attacker can prime the anonymous page cache with content rendered from attacker-chosen header values, which is then served to subsequent visitors.
  - Applies only when `CMS_PAGE_CACHE` is enabled and at least one plugin implements `get_vary_cache_on()`.
- **`move_plugin` allows cyclic reparenting (CVE-2026-54623, high).** The admin `move_plugin` endpoint accepts a `plugin_parent` POST parameter and, for an in-placeholder move, sets the plugin's parent to the target with no cycle/ancestor check. Reparenting a plugin under its own descendant creates a cycle in the plugin tree; the `WITH RECURSIVE` descendant/ancestor CTEs (`_get_descendants_cte` / `_get_ancestors_cte`) have no cycle clause or depth limit, so they recurse indefinitely (PostgreSQL/SQLite) or error at the recursion limit (MySQL). Any subsequent render/copy/delete on that subtree hangs and consumes application workers.

## Operator triage

1. **Fingerprint django CMS:** look for `cms/` static assets, `django-cms` version markers, `/admin/cms/` routes, and the presence of `CMS_PAGE_CACHE`. Capture version evidence below `5.0.8`.
2. **Find plugin-declared `Vary`:** identify plugins (or custom plugins) that call `get_vary_cache_on()`. The poisoning vector only exists where a varied plugin is rendered on a cached, anonymously-served page.
3. **Locate the move endpoint:** the cyclic-reparenting DoS needs an authenticated staff user with plugin-change permission on at least one placeholder. Map who holds that permission.
4. **Check the CTE dialect:** PostgreSQL/SQLite recurse indefinitely; MySQL errors at the recursion limit. The effect (worker stall vs. loud error) differs, but the corrupted tree is the durable artifact.

## Replayable validation boundaries

### Cache-key / `Vary` differential check

- **Confirm the cache is live and a plugin varies:** send two requests to the same anonymous page differing only on the varied header (e.g. `Country-Code: US` vs `GB`) and record that the response carries the expected `Vary: Country-Code` but the body is the *first* cached variant for both.
- **Prove poisoning with a canary:** with an unauthenticated session, prime the anonymous page cache by requesting the page once with an attacker-chosen varied header value that renders a benign, distinguishable marker (a canary string the plugin echoes). Then request the same page with a different header value and confirm the attacker-primed variant is still served.
- **Stop at the canary:** do not attempt to exfiltrate real user data or inject script payloads into the cached page. The proof is the *cross-visitor variant reuse*, not an XSS.
- **Pair with the `Vary` header:** the report should show the response advertises `Vary` while the body is header-agnostic, that mismatch is the reusable signal for other frameworks.

### Cyclic-reparenting DoS check

- **Use a disposable placeholder in a lab:** with an authorized low-priv staff account that can change plugins, move a plugin under one of its own descendants via the `move_plugin` endpoint.
- **Prove the hang safely:** observe that a subsequent render/copy/delete on the affected subtree stalls (indefinite on Postgres/SQLite) or errors at the recursion limit (MySQL). Capture the recursive-CTE query and the worker-stall timing.
- **Bound the blast radius:** report which workers/requests are affected and that the tree is left in a corrupted state. Do not attempt to stall a production worker pool or affect real users.

## Reporting heuristics

- For the cache issue, frame it as a **cache-key / `Vary` differential**: the framework emits the correct `Vary` header but keys its own cache without the varied value, so the shared anonymous cache is poisonable. Include the cache key composition, the plugin, the varied header, and the canary cross-visitor proof.
- For the DoS, frame it as a **missing cycle guard on a recursive CTE** reachable through a user-controlled tree mutation. Include the `move_plugin` payload, the resulting `parent_id` cycle, the recursive-CTE query, and the DB dialect behavior.
- State the fixed version (`5.0.8`) and the exact affected range (`< 5.0.8`).
- Separate the two findings in the report: the cache issue is unauthenticated (poisoning/disclosure) while the cyclic-reparenting issue is authenticated (staff + plugin-change permission).

## Safety

- **Authorized, in-scope targets only.** django CMS sites are often production marketing/content platforms; cache poisoning can affect real visitors. Coordinate with the asset owner and prefer lab replay.
- **No production data exfiltration.** Use canary markers, not real user data or script injection, to prove the cache differential.
- **No production worker stall.** Prove the cyclic-reparenting DoS on a lab instance with a disposable placeholder; never stall a live worker pool.
- **No RCE assumption.** Neither finding reaches code execution. The cache issue is disclosure/poisoning; the DoS is availability. Do not extrapolate to RCE or SQLi.

## Reviewed but not promoted here

- No KEV entry and no active-exploitation status attached to either CVE at scan time.
- The django CMS `5.0.8` release bundles both fixes; this page documents the pre-fix operator pattern rather than the patch.

## December 8 follow-up: django CMS page-tree permission wave, cross-site parent, view-restriction loss, page-type source, and site-less permission cache (GHSA-ppqv-h89f-6q9p / GHSA-976q-w6ch-6w82 / GHSA-7fqg-chmv-c89g / GHSA-m7hp-ffpv-6jhv, medium/medium/low/medium, django CMS 5.1.2 and 5.2.0dev1, no fixed version at advisory time)

Four coordinated page-tree permission defects in the same `CMS_PERMISSION=True` family. All four are the same shape: a permission check that authorizes the wrong object, the wrong site, or the wrong page-type source.

- **Cross-site parent (ppqv, medium):** the add-page wizard accepts an origin page from another Django Site. An authenticated staff user with `cms.add_page` + `cms.change_page` and a `GlobalPagePermission` granting add/change only on Site 1 can create a Site 1 page whose parent belongs to Site 2, despite having no permission to add children to that parent on Site 2. Rule: for any page-tree mutation, authorize the parent, not the new page. Grep fingerprint: `AddPageForm`, `clean_parent_page`, `has_add_permission`, and any `parent_page` in the form/view.
- **View-restriction loss on copy/duplicate/move (976q, medium):** three page-tree operations relocate pages without preserving the view restrictions that protected them. Copy: an authenticated delegated editor who can view a source page and add pages at a destination can copy descendants they cannot view; when permission copying is disabled, copied descendants lose their source PagePermission records and become anonymously readable at an unrestricted destination. A separate defect ignores `copy_permissions` for the copied root: even when the operator selects Copy permissions, the root's own PagePermission records are omitted. Duplicate: the single-page Duplicate creates the new page with no PagePermission records at all (the editor must be able to view the source since GHSA-6x92-6vx4-5fwr, so this is publication rather than disclosure to the editor). Move: moving a page out of a restricted branch discards the view restrictions it and its descendants inherited from the ancestors they leave behind. Rule: for any page-tree mutation, re-check the destination's view restrictions and the copied/moved root's PagePermission records; a copy that drops the root's own records is a disclosure. Grep fingerprint: `copy_permissions`, `PagePermission`, `duplicate`, `move`, and any `page_permissions` in the copy/duplicate/move handlers.
- **Page-type source unvalidated (7fqg, low):** the add-page form's Page type field accepts any page type in the database, on any site, including ones the requesting user is not allowed to view. `AddPageForm.source` is declared as `forms.ModelChoiceField(queryset=Page.objects.filter(is_page_type=True))` with no permission filter; `__init__` narrows `source_field.choices` to the page types below the current site's page-type root, but a `ModelChoiceField` validates its value against the *queryset*, not against the choices. When fewer than two choices exist the widget is additionally swapped for a `HiddenInput`, which does not restrict the value either. `source` is therefore a client-controlled field whose accepted values are every `is_page_type=True` row in the database. The chosen page type's placeholders, plugins and extensions are copied into the new page, and the copy is created without the view restrictions that protected the source. Rule: for any form field backed by a `ModelChoiceField`, validate against the queryset, not the choices; the choices widget is cosmetic. Grep fingerprint: `AddPageForm`, `source_field`, `is_page_type=True`, and any `ModelChoiceField` with a `choices` narrowing.
- **Site-less permission cache (m7hp, medium):** `cms.cache.permissions.get_cache_key` builds its key from the cache prefix, the user id and the action name only (`"%s:permission:%d:%s"`), with no site component. The value stored under that key comes from `cms.utils.permissions.get_page_actions_for_user(user, site)`, which filters `PagePermission` rows by `page__site=site`. `_get_page_permission_tuples_for_action` reads and writes the cache through the site-less key, so the per-site result of one site is returned for another. `user_can_change_at_least_one_page` returns `perm_tuples == GRANT_ALL_PERMISSIONS or bool(perm_tuples)` — a non-empty list is enough. A list warmed from site A is non-empty, so the gate passes for site B even though none of its entries can match a site-B page. The "may change at least one page" gate on the page tree, the page changelist and the page-link autocomplete then passes for sites the user has no rights on, and those endpoints list the pages of that site — titles, slugs, URLs and tree structure — to a user who cannot otherwise see them. Rule: for any per-user permission cache, the cache key must include the site/tenant; a cache key that omits the tenant serves the wrong tenant's permission result. Grep fingerprint: `get_cache_key`, `CACHE_PREFIX`, `get_page_actions_for_user`, and any `cache` call in the permission path.

Validation boundary: lab django CMS with `CMS_PERMISSION=True`, two sites, synthetic pages, disposable accounts; never touch production pages or real user data.
