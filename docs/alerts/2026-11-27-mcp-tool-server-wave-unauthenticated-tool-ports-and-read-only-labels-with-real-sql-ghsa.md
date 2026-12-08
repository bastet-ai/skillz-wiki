# MCP tool-server wave (8 GHSAs): unauthenticated tool ports and read-only labels with real SQL

Source: 2026-11-27T21:31Z coordinated GitHub advisory wave. Entries: [GHSA-wg5w-425h-9fvm](https://github.com/advisories/GHSA-wg5w-425h-9fvm) / CVE-2026-138034 (high, bigcommerce-api-mcp before 1.0.1), [GHSA-ch93-chgh-635m](https://github.com/advisories/GHSA-ch93-chgh-635m) / CVE-2026-138026 (medium, @cryptoapis-io/mcp-* before 0.4.0, mcp-blockchain-events/fees/broadcast/prepare-transactions before 0.5.0, mcp-aml before 0.2.0), [GHSA-mr6x-63r6-x7hf](https://github.com/advisories/GHSA-mr6x-63r6-x7hf) / CVE-2026-138030 (low, SylphxAI pdf-reader-mcp 2.4.1-3.0.14, 3.0.16, 3.1.2-3.1.4), [GHSA-cgcg-8wfv-474p](https://github.com/advisories/GHSA-cgcg-8wfv-474p) / CVE-2026-138033 (high, mcp-video-analyzer 0.2.0 before 0.10.1), [GHSA-x3qr-4c9c-9j64](https://github.com/advisories/GHSA-x3qr-4c9c-9j64) / CVE-2026-138029 (medium, Wazuh-MCP-Server before 2bbfe12), [GHSA-rv9x-jh6w-58xh](https://github.com/advisories/GHSA-rv9x-jh6w-58xh) / CVE-2026-138032 (medium, WhoDB 0.88.0 before 0.132.0), [GHSA-xrqm-r82m-j847](https://github.com/advisories/GHSA-xrqm-r82m-j847) / CVE-2026-138027 (high, Bagel before 2.5.5), [GHSA-7xxf-5gcm-m2mv](https://github.com/advisories/GHSA-7xxf-5gcm-m2mv) / CVE-2026-138028 (high, Bagel before 2.5.5).

**Wave in one line:** eight MCP tool servers fail at the three places an agent-stack audit should poke: the transport routes that skip the auth middleware entirely (`/sse` + `/messages`, `/mcp` on `0.0.0.0`), the URL validators that check a string while the fetcher dials something else (DNS rebinding through a resolve-then-revalidate gap, extension-suffix gates, hostname-tolerant guards), and the "read-only" safety labels that are keyword denylists missing the exact verbs that write files and hit the network (`INTO OUTFILE`, `COPY TO`, `httpfs`, rsync `-e/--rsh`).

This is one coordinated release across unrelated vendors, which means the failure modes are framework-culture problems, not single-developer mistakes: every leg is the same three questions answered wrong. Who can call the tools, what does the URL validator actually see, and is the safety gate a classifier or a capability boundary.

!!! warning "Authorized validation only"
    Disposable MCP servers you run yourself, owned redirect/DNS endpoints, and lab-internal canary services only. No live operator API keys, no real payment/blockchain accounts, no production database hosts. File-write proofs go into a scratch directory you planted; never shell profiles, keys, or app config.

## 1. Transport-route auth gaps: the SSE/messages split and the 0.0.0.0 default are where the middleware never landed

[GHSA-wg5w-425h-9fvm](https://github.com/advisories/GHSA-wg5w-425h-9fvm) / CVE-2026-138034 (high): bigcommerce-api-mcp before 1.0.1 skipped its `authenticateRequest` middleware on exactly the two routes that matter, `/sse` and `/messages`. An unauthenticated attacker opens `/sse`, collects the session id it hands out, and POSTs JSON-RPC `tools/call` bodies to `/messages`, pulling store product, order, and customer records through the operator's BigCommerce API key. The middleware existed; it was simply not wired to the transport route family.

[GHSA-ch93-chgh-635m](https://github.com/advisories/GHSA-ch93-chgh-635m) / CVE-2026-138026 (medium, seven packages): the Crypto APIs MCP server family (`@cryptoapis-io/mcp-*`, mcp-blockchain-events/fees/broadcast/prepare-transactions, mcp-aml), when started with Streamable HTTP transport plus `--api-key`, binds `0.0.0.0` and serves `/mcp` with **no authentication at all**. Attackers consume the operator's paid credits, read account data, redirect blockchain event subscriptions, and delete HD wallet xPubs. The `--api-key` flag configures the *upstream* API key, not an inbound auth gate, and the name invites exactly that confusion.

Operator rules:

1. **Fingerprint the transport, then hit every route in it.** MCP over HTTP is not one endpoint: SSE transport is a two-route protocol (`GET /sse` for the event stream, `POST /messages?session_id=...` for JSON-RPC), streamable HTTP uses `/mcp`, and some servers add `/sse/:id` or per-group variants (`POST /mcp/:group`, the ruflo lesson from the Nov 25 page). Run `tools/list` unauthenticated against every discovered route; any server that answers is missing middleware on that route family, whatever auth code exists elsewhere.
2. **Middleware-registration-site audit is the grep.** The bigcommerce bug is the router-registration asymmetry rule again (Nginx UI Oct 9: five routers wrapped, sibling missed): locate the auth middleware, then enumerate every route/registration call and diff. A guard that wraps the "main" API but not the transport routes is the standard shape.
3. **Flag-name is not function.** On any MCP server binary, check what each credential flag actually gates: upstream provider key vs inbound listener auth. `--api-key` pointing at the vendor API while the socket binds `0.0.0.0` unauthenticated is a shipped-default fail-open; enumerate running MCP/agent sidecars in scoped environments and banner-grab `/sse`, `/messages`, `/mcp` on every port.
4. **Capability pricing for these two:** the BigCommerce key reads PII (product/order/customer records), the Crypto APIs relay burns paid credits and *deletes wallet xPubs*, so "unauthenticated tool invoke" here is data-theft plus financial-impact, not a theoretical bypass. Report with a redacted `tools/list` plus one read-side call.

## 2. URL-fetch tools where the validator and the fetcher look at different things

Three legs, three different validate-vs-connect divergences, one battery.

[GHSA-mr6x-63r6-x7hf](https://github.com/advisories/GHSA-mr6x-63r6-x7hf) / CVE-2026-138030 (low, pdf-reader-mcp): the PDF URL loader **validates the resolved address but does not pin it for `fetch()`**, so a DNS zone you control answers the check with a public A record and the connection-time query with an internal one. Classic rebinding through a check-time/connect-time gap: an advisory that admits the validator resolved correctly still leaves the connection unvalidated.

[GHSA-cgcg-8wfv-474p](https://github.com/advisories/GHSA-cgcg-8wfv-474p) / CVE-2026-138033 (high, mcp-video-analyzer): `get_frames` and friends accept **any http(s) URL ending in a video extension**; the suffix gate is the whole policy. Loopback, private ranges, and cloud metadata are reachable directly or via redirect, and the tool helpfully **writes responses to disk or returns rendered screenshots**, so even non-video responses leak through the save path or a rendered error page.

[GHSA-x3qr-4c9c-9j64](https://github.com/advisories/GHSA-x3qr-4c9c-9j64) / CVE-2026-138029 (medium, Wazuh-MCP-Server): `blueteam_check_webshell` passes `WebshellCheckInput.validate_url`, which **accepts DNS hostnames without resolving them**, then shells out to `curl` on the validated string. A hostname that resolves (or redirects) to loopback/private/link-local reaches internal services and metadata, and response details leak back through the tool output.

Operator rules:

1. **Classify each validator by the layer it inspects** before fuzzing: string grammar only (Wazuh: syntax plus suffix tolerance), resolved-IP checked but unpinned (pdf-reader: rebinding survives), or shape gate only (video-analyzer: extension suffix). The fix for each is different, and only the third class is killed by an IP blocklist. Probe accordingly: owned-domain rebinding (TTL-0 A-record swap) for class 2, redirect-to-internal for all three, IPv6 transition literals and zone-ID shapes per the July 30 URL policy page battery on every leg.
2. **Extension-suffix gates are not allowlists.** Any `endswith('.mp4')`-style policy ignores case variants, query-string tails (`movie.mp4?x=1`), double extensions, and redirect legs. Put the internal-IP through the redirect chain and let the server fetch it for you.
3. **The save/render sink is the second bug.** When the fetch tool writes the response to disk or renders a screenshot, SSRF becomes file disclosure even for parsers that "don't understand" the response. Ask of every fetch tool: where does the body go when parsing fails? Prove with an owned callback whose body is a marker string, then check the server's output directory and screenshot returns.
4. **Prompt injection replaces the UI.** These tools have no operator typing URLs; the advisory language for mcp-video-analyzer explicitly names prompt injection as the steering mechanism. An attacker-controlled page, ticket, or video description that names `http://169.254.169.254/...latest/...mp4` is the input channel. Report the injection-to-fetch chain end to end with an owned callback (markdownify-mcp sibling, Nov 26 follow-up on the July 30 page).

## 3. Safety labels as keyword denylists: read-only modes missing the verbs that actually write

[GHSA-rv9x-jh6w-58xh](https://github.com/advisories/GHSA-rv9x-jh6w-58xh) / CVE-2026-138032 (medium, WhoDB): the MCP `whodb_query` tool gates statements with the `sqlguard` keyword classifier, which **omits `INTO`, `OUTFILE`, and `DUMPFILE`**. Prompt-injected MCP clients run `SELECT ... INTO OUTFILE` (MySQL) or `lo_export` (PostgreSQL) to create files on the database host, bypassing both confirmation prompts and read-only mode.

[GHSA-xrqm-r82m-j847](https://github.com/advisories/GHSA-xrqm-r82m-j847) / CVE-2026-138027 (high, Bagel): the `query_messages` tool is annotated **read-only** but executes raw DuckDB SQL with `read_csv_auto`, `COPY TO`, and the `httpfs` extension available, so prompt-injected log/topic content drives file reads, file writes, and SSRF from the server process.

[GHSA-7xxf-5gcm-m2mv](https://github.com/advisories/GHSA-7xxf-5gcm-m2mv) / CVE-2026-138028 (high, Bagel): `RsyncFilesToLocalDirectory` rejects only the `--quiet` and `--log-format` values, leaving every other rsync option injectable; `run_pipeline` invoked with `-e/--rsh` or `--rsync-path` executes attacker commands as the Bagel server process.

Operator rules:

1. **A keyword classifier is a bypass inventory.** For every read-only/confirmation gate, enumerate the *capability verbs* per backend dialect, not the obvious DML keywords. MySQL: `INTO OUTFILE`, `INTO DUMPFILE`, `LOAD_FILE`, `LOAD DATA INFILE`, `sys_exec` UDF; PostgreSQL: `lo_export`, `COPY ... TO`, `pg_read_file`, `pg_ls_dir`; SQLite: `readfile`, `writefile`, `file://` URI ATTACH; DuckDB: `read_csv_auto`, `read_parquet`, `COPY TO`, `httpfs`, `INSTALL`/`LOAD` extensions. Omission of any one verb family (here: exactly the file-write trio) is the finding.
2. **"Read-only" annotations are claims, not boundaries.** Tool annotations (`readOnlyHint`, doc-comment "safe" labels) exist to suppress client-side confirmation prompts. A tool whose annotation says read-only while the backend can write is both a bug and a social-engineering multiplier: the client won't warn the human. Test annotated tools with write-side canaries (a marker file the annotation says should be unreachable).
3. **Option denylists on command-builder tools invert the burden.** Rejecting two options means everything else is injectable: test long-option forms, `--opt=value` vs `--opt value` splits, and per-tool option manuals for the exec-capable flags (`-e/--rsh`, `--rsync-path`, `--upload-file file://` class equivalents on curl-based tools). Genealogy: the Nov 23 leading-dash flag-injection page and the ToolJet `dnsLookup`-wiring lesson from the Nov 26/27 waves; this adds *value-position* injection (options the tool never thought to reject because they were never typed by a human).
4. **The prompt-injection path is the delivery, not the bug.** All three legs were reachable through content the driving LLM ingests (recorded logs, topics, page content). For reporting, show the poisoned input, the tool call it induced, and the sink artifact (marker file listing, callback hit), and stop there.

## Tracked without publication

- ntty-class web push allow-list divergences promoted separately as an ntfy fold (regex-vs-parser host mismatch, see Sept 4 parse-vs-connect page).
- pam/libeconf relative-vendor-directory config load (mfg6/137898): cwd-relative PAM config pickup feeding a privileged command run from a world-writable dir is local class (cwd-relative config loading is a known family; sibling of the July 28 extraction and dotfile pages), tracked no-publish.
- MemberPress Discord Addon privilege assignment (q569/136115, vuldb boilerplate, no sink detail), Hello Clever WooCommerce gateway SQLi (9fwv/136113, no parameter detail), WP XSS cluster (g53m/x7pv/wxjw/hwcp/3mqf: Shipment Tracker, Solid Affiliate pair, VikBooking, LiteSpeed Cache): known thin-single classes per the vuldb-wave rule.
- GIMP Levels channel enum (f8xm/137941), Dell SCGW fourth-pack re-listings, FOG Project info disclosure (rwgg/137995): no new operator axis.

## Reporting heuristics

1. Unauthenticated transport routes: capture the raw `GET /sse` session-id response and one `tools/list` result with secrets redacted; state the exact route strings that skipped auth and the ones that enforced it.
2. Rebinding SSRF: include the owned-domain TTL-0 A-record timeline (check-time answer vs connect-time answer) and the callback hit; never show real metadata bodies.
3. Classifier bypass: show the gate's accepted/rejected keyword decision table (why `SELECT` passed and `INTO OUTFILE` should have been the boundary), plus the marker file outside the intended tree. For command-builder legs, inert `touch`-style markers only.

## December 3 follow-up: WhoDB unauthenticated host file read through forged profile trust (GHSA-2mwr-p8j5-rm33 / CVE-2026-142651, high, WhoDB < 0.131.0)

WhoDB accepted a client-controlled `IsProfile` flag from legacy Bearer and `Token` cookie credentials. Setting this flag to `true` allowed an unauthenticated requester to pass arbitrary advanced MySQL connection options, including `allowAllFiles=true`, to `go-sql-driver/mysql`. An attacker who can reach WhoDB and operate a MySQL server reachable from the WhoDB host can make the driver answer a `LOAD DATA LOCAL INFILE` request with a file from the WhoDB host. Files are limited to those readable by the WhoDB process, and their contents are sent to the attacker-controlled MySQL server. This is a bypass of the trust boundary introduced while remediating CVE-2025-24787 / GHSA-c7w4-9wv8-7x7c. It has a distinct root cause and affected-version range, so it is tracked separately.

Operator rules:

1. **Client-supplied trust flags are a standing bypass.** The legacy credential middleware decoded attacker-supplied JSON directly into `Credentials`, including `IsProfile`. Inline credentials skipped server-side profile resolution, so the attacker-supplied trust flag survived. The fix clears client-supplied `IsProfile` before any credential processing and restores profile trust only through server-side saved-profile resolution. Audit rule: on any MCP/tool server with a legacy Bearer/Token credential path, grep the credential middleware for client-supplied trust flags (`IsProfile`, `Trusted`, `Verified`) and confirm they are cleared before any profile resolution.
2. **The `allowAllFiles=true` option is the sink.** When the flag survives, the MySQL driver accepts `LOAD DATA LOCAL INFILE` requests from the server, so an attacker-controlled MySQL server can read any file readable by the WhoDB process. Battery: unauthenticated Bearer credential with `IsProfile: true` and `allowAllFiles: true`, then a controlled MySQL server that requests a chosen local file and receives its contents byte-for-byte.
3. **Validation boundary:** lab WhoDB instance, synthetic MySQL server, marker-only canary files; never validate production data.

## December 4 03:1xZ follow-up: greptimedb-mcp-server read-only mode bypass via comment markers in SQL string literals (CVE-2026-144452 / [GHSA-f634-6rhm-8j48](https://github.com/advisories/GHSA-f634-6rhm-8j48), medium, greptimedb-mcp-server before 0.6.2)

greptimedb-mcp-server's `security_gate` read-only mode is bypassed by hiding write statements behind comment markers inside SQL string literals. Attackers influencing model-generated SQL, such as through prompt injection, can stack `INSERT`, `DELETE`, or `DROP` statements via `execute_sql` to modify or destroy data. The read-only gate inspects the SQL text for statement boundaries, but the comment-marker handling inside string literals lets a write statement hide inside a string that the classifier does not recognize as a statement boundary.

Operator rules:

1. **Read-only gates that inspect SQL text are bypass inventories.** The greptimedb-mcp-server gate is a keyword/boundary classifier, not a capability boundary. Battery: prompt-injected SQL with `INSERT`/`DELETE`/`DROP` hidden inside string literals and comment markers; the gate passes, the server executes.
2. **Prompt injection is the delivery.** The advisory names prompt injection as the steering mechanism; the attacker does not type SQL, the model does. Report the poisoned input, the tool call it induced, and the sink artifact (marker row, marker file), and stop there.
3. **The fix shape is the checklist.** The fix presumably re-parses the SQL properly (or uses a real parser) rather than a keyword classifier; diff any read-only gate against a real SQL parser.
4. Validation: lab greptimedb-mcp-server instance, synthetic marker rows, no production data.

## December 7 follow-up: Nextcloud MCP Server unauthenticated cross-user scope tampering (GHSA-x88r-fhx7-52h6 / CVE-2026-62970, high, nextcloud_mcp_server v0.126.3)

The management endpoints `PATCH /api/v1/users/{user_id}/scopes` and `GET /api/v1/users/{user_id}/access` authenticate via `_extract_basic_auth`, which validates **only that the Basic-auth username equals the `{user_id}` path segment, the password is never checked**. An attacker who knows a victim's username (not a secret) sends `Authorization: Basic ***"victim:ANYTHING")` and can: **rewrite the victim's stored MCP app-password scopes** (grant `files.write`/`contacts.write`/... to escalate, or strip them to deny the victim access), and **read the victim's provisioned scopes, loginName and metadata**.

The real credential validator `_validate_nextcloud_credentials` (an OCS auth round-trip) exists and is used by `provision_app_password` / `delete_app_password`, but is **not** called by these handlers. The asymmetry proves the omission is a bug, not by-design. The routes are mounted on the **main** app (`app.py:2466-2476`); `AuthenticationMiddleware` is added **only** to the separate `browser_app` (`app.py:2701-2703`, mounted at `/app`), NOT the main app. The main app's `BasicAuthMiddleware` (`app.py:623`) is pure pass-through (docstring: credentials are "passed through directly"; it only base64-decodes then `await self.app(...)`, never validates/rejects). So the endpoints are reachable with any / no valid password; the sole gate is the `username == path` string compare.

Operator rules extending this page's unauthenticated-route family:

1. **Username-equals-path is not authentication.** The only gate is a string compare of the Basic-auth username against the path segment. Battery: send `Authorization: Basic ***"victim:WRONGPASSWORD")` and a benign body; if the endpoint returns 200, the password is never checked. The control case (username != path) returns 403, confirming the sole guard.
2. **The real validator exists but is not called.** `_validate_nextcloud_credentials` (an OCS `/cloud/user` auth call) IS invoked by `provision_app_password` and `delete_app_password`, but NOT by the scope-management handlers. Audit rule: on any MCP/tool server with a real credential validator, grep the handler call sites for the validator; the asymmetry (validator exists, not called) is the finding.
3. **The middleware is not the gate.** `AuthenticationMiddleware` is added only to the separate `browser_app` (mounted at `/app`), not the main app. The main app's `BasicAuthMiddleware` is pure pass-through. Battery: confirm the middleware stack on the main app; if it is pass-through, the only gate is the handler-level string compare.
4. **Cross-user scope tampering is the impact.** An attacker who knows a victim's username can grant the victim `files.write`/`contacts.write`/... (escalate) or strip them (deny). Report the exact route, the exact Basic-auth header, the exact scopes body, and the before/after scope list.
5. **Validation boundary:** lab Nextcloud MCP Server instance, synthetic users and scopes; never target production users or real scopes.
