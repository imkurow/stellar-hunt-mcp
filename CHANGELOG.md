# Changelog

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
