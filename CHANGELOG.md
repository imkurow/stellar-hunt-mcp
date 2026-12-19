# Changelog

## 0.4.0 — 2026-12-19
### New: ransomware hunting (toolset `hunt`)
- `ransomware_sweep`: one aggregation over 19 ransomware precursor behaviours (catalogue in `behaviors.yaml`, mapped to ATT&CK and kill-chain stage) with hits, hosts, first/last seen and top hosts; `priority_hosts` lists hosts seen in two or more stages; `host=` gives one host's behaviour in time order.
- `hunt_behavior`: events behind one behaviour; `behavior="list"` shows the catalogue and its Lucene.
- `process_tree`: ancestors, descendants and per-process activity from Sysmon ProcessGuid.
- `lateral_fanout`: sources reaching many hosts over SMB/RPC/RDP/WinRM/SSH.
- `mass_file_activity`: file create/rename/delete bursts per host with peak rate, responsible processes and ransom-note names.
- `brute_force`: Windows logon failures by source IP, workstation and account with NTSTATUS meanings, plus successful logons from the same sources.
- Catalogue and field names can be tuned per profile under `hunt:` in `<profile>.fields.yaml`.

### Privacy
- `DOMAIN\user` detection no longer fires inside paths with spaces (`C:\Program Files\Microsoft Office\...` masked "Microsoft" as a user, and then everywhere in free text) or on GUID folder names.
- User names in profile paths (`C:\Users\<name>`, `/home/<name>`) are masked in strict mode; `Public` and `Default` stay readable.

### Maintenance
- Dependencies refreshed (`uv lock --upgrade`): fastmcp 4.2.10, mcp 2.4.0, cryptography 51.0.1, starlette 1.11.1, uvicorn 0.58.0, sse-starlette 4.0.1, ruff 0.17.8 and other transitive updates. No code changes; tests and a stdio handshake pass.
- CI: `astral-sh/setup-uv` 10.4.2.

## 0.3.0 — 2026-12-01
### New: `team` toolset
- `list_users`: platform users with role, privilege profile, MFA, last login, failed logins and lock state; flags admins without MFA, never-logged-in and inactive accounts.
- `analyst_activity`: per-user alert status changes (counted per alert, from the user activity log), case status changes, assignments and comments (from case history), logins and API calls. Optional `user` filter.

### Fixes
- The cases API returns only a small recent slice without a `FROM~`/`TO~` range. `list_cases`, `my_queue`, `sla_at_risk`, `case_stats`, `shift_handover` and ticket lookup now send a window, filter status server side (case-sensitive names are normalised) and page past 500.
- Case `assignee` is a user_id: assignee filters and `my_queue` match email, login name, display name or user_id; summaries show `assignee_name`.
- `acknowledged` and `closed` are epoch-ms timestamps and are shown as ISO times; `shift_handover` uses `closed` for "closed in window".
- Known-value masking in free text skips common words (`add`, `edit`, `test`, ...) that logs sometimes carry as user names; those values are still masked in their own fields.
- Per-call request budget is shared safely with worker threads; tools can declare a larger budget.
- Startup probe checks `users` and `user_activities`.

## 0.2.0 — 2026-11-30
Production-readiness audit (privacy, guardrails, tenant isolation, tool logic, config).

### Privacy
- PII fields match on every dotted suffix: nested `winlog.event_data.TargetUserName`, `_source.user.name`, `host.name`, `office365.UserId` are masked.
- Values restored from tokens are re-masked in that call's output (also short or numeric ones) and join the known-values pass.
- Lucene restore depends on position: whole phrase, inside a phrase, next to a wildcard, or bare term. Case variants of a token are OR-ed.
- Unknown or expired tokens are rejected (`guardrail`) instead of being sent to Stellar as text.
- Token `last_seen` is refreshed on use; expired tokens are purged hourly. Concurrent processes share `pii.db` safely (`INSERT OR IGNORE`).
- State folder is chmod 700; `pii.db` and audit files are created 0600 with no permission window.
- Private IPs are an explicit list (RFC1918, CGNAT, link-local, ULA). Documentation/benchmark ranges are public.
- External FQDNs in `*_host` (paired with a public IP) stay visible as IOCs; known values no longer rewrite domains (`acme` vs `acme.com`).
- `alert_context` pivot values and composite aggregation keys are masked.
- Secret redaction no longer eats prose such as `token: cannot refresh`.

### Guardrails
- `raw_query` aggregations: per-type parameter allowlist, `significant_terms` and `min_doc_count: 0` on terms rejected, list/shard/precision caps, at most 3 levels and 10,000 buckets per branch, `date_histogram` gets `hard_bounds`.
- `raw_query` top-level keys are allowlisted (no `knn`, `rescore`, `suggest`, `pit`, ...). Terms lookups, `wrapper`, `percolate`, `more_like_this`, `indexed_shape` and join queries are rejected.
- Searches are not retried after a timeout or 504. Each tool call may make at most 30 API requests. `ioc_sweep` takes up to 1000 IOCs (batches of 200).
- Histogram intervals: zero/negative rejected; `fixed_interval` and `calendar_interval` validated separately.

### Tenant isolation
- With `STELLAR_TENANT_LOCK`, every REST result (cases, tenants, tenant groups, sensors, connectors, saved queries) is filtered locally and fails closed.

### Tool fixes
- `silent_sources` works (raw epoch values from min/max aggregations); `rare_values` first/last too.
- `agg_field` probes once per (index, field) on a short window and does not cache guesses. Numeric-name detection is anchored.
- Preset search tools take `fields` and return preset-specific fields (command lines, logon fields, email sender/recipient/subject, O365/AWS fields).
- `entity_timeline` paginates. Related entities cover source and destination fields.
- `ioc_sweep` accepts defanged IOCs, URLs (by host), `ip:port` and CIDR ranges.
- `stack_count` lists the rare tail first. `my_queue` sorts by score; queue and SLA tools note the 500-case cap.
- `shift_handover` uses `closed_at` when present and survives a sensor API error. `truncated` is set only when a full page came back.
- Sensor heartbeats in epoch seconds are understood; `connector_health` ignores numeric/boolean "error" keys.

### Config and operations
- Startup probe hides tools only on 401/403/404; transient errors register tools as `unverified`. Probes use a 10 s timeout without retry.
- Out-of-range `STELLAR_MAX_DAYS`, `STELLAR_MAX_SIZE`, `STELLAR_DEFAULT_*` and `STELLAR_RATE_PER_SEC` stop startup with a clear message. Unused `STELLAR_ALLOW_RESPONSE` removed.
- An unwritable profile without a salt is a config error instead of a crash.
- `--check` output is redacted and masked. The MCP server reports its version.
- Audit log purges daily in long-running servers.
- CI: gitleaks rule for real `*.stellarcyber.cloud` host names; `.env.example` uses `example.invalid`.

## 0.1.0 — 2026-11-30
- First release, read-only (fase 1).
- Per-user scoped API key auth (JWT exchange, refresh every 9 minutes).
- Startup capability probe: toolsets the user's Stellar role cannot reach are not registered.
- 50 tools: meta, triage, alerts, entity, logs, hunt, ops, report.
- Built on fastmcp 4.2.6 (no known advisories at release time).
- PII pseudonymization (strict/standard/off) with reversible tokens and a local mapping.
- Secret redaction, including connector `configuration`.
- Guardrails: time bounds (24h default, 90d max), size caps, ES timeout, script rejection, `aella-*` index allowlist, tenant lock.
- Killswitch: env, local MODE file and team URL (fail-closed), strictest wins.
- Local JSONL audit log (90-day retention).
- Tested live against a Stellar Cyber 7.0.xs SaaS instance: all 50 tools return data.

### Security fixes before release (independent review)
- Restored token values are no longer echoed back in clear text; a second masking pass hides every known PII value in any string or dict key.
- Aggregation bucket keys are masked by the PII category of the aggregated field (including `raw_query` aggregations).
- Stellar error messages are redacted and masked.
- Free-text masking covers Windows event key/value lines, sshd user names and values seen in structured fields.
- ID-like keys are skipped only by exact name.
- Path traversal in case/tenant ids rejected. Tenant lock is enforced on `get_case`, `get_tenant`, sensors and connectors.
- `raw_query`: aggregation allowlist (no `global`, `scripted_metric`, `*_script`), `top_hits` and histogram caps, `from` rejected.
- Masking no longer mangles Windows paths or hashes. Secret keys are matched by exact name.
- Tokens are 64-bit with collision detection.
- Restored values inside Lucene strings are emitted as escaped phrases.
- `search_logs`/`lucene_query` return a compact field set by default. FQDNs also search host fields. Range filters no longer send `format`.

### Fixes from live testing
- `_search` uses GET with a JSON body (Stellar's passthrough rejects POST).
- Index mapping follows the real `aella-<family>-*` aliases: network flows are `aella-adr-*`; `list_indices` reports alias names; `stellar-index-v1-*` patterns are accepted.
- A public IP that Stellar copies into `*_host` stays visible instead of being masked as a host.
- Aggregation-only queries and entity investigations report exact totals; capped totals carry `total_is_lower_bound`.
- More PII fields mapped (hostip_*, agent/host names, Windows event_data, Office 365 user/IP fields).
- Sensor host names and sensor IPs are masked in `sensor_status`, `list_sensors` and `shift_handover`; staleness also uses `last_stats_time`.
