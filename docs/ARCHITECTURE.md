# Architecture

`stellar-hunt` is a local MCP server (stdio). Each analyst runs their own copy, with their own Stellar Cyber scoped API key, one process per Stellar instance (customer).

```
Claude Code ──stdio──> stellar-hunt --profile <name>
                         config.py      profile ~/.config/stellar-hunt/<name>.env (chmod 600 enforced)
                         auth.py        scoped API key -> short-lived access token, refreshed before expiry
                         client.py      httpx, TLS verify on, retry (reads; searches not after timeout), rate limit, 30 requests/call
                         capability.py  startup probe: which endpoints this key may call
                         app.py         tool wrapper (pipeline below), registration by toolset/capability
                         guards.py      time bounds, size caps, query/aggregation allowlist, tenant lock
                         privacy.py     secret redaction + reversible PII pseudonymization
                         mode.py        killswitch: env / MODE file / team URL, strictest wins
                         audit.py       local JSONL audit trail
                         fields.yaml    concept -> Stellar field mapping (override per profile)
                         behaviors.yaml ransomware precursor catalogue for ransomware_sweep (override under hunt:)
                         tools/         meta, triage, alerts, entity, logs, hunt, ransomware, ops, report, team
                       ──HTTPS──> https://<stellar-host>/connect/api/...
```

## Request pipeline

Every tool call goes through `App._wrap`:

1. **Killswitch** (write tools only): refuse unless the effective mode is `update`.
2. **De-tokenize inputs**: privacy tokens (`USER_…`, `HOST_…`, `IP_…`) are replaced with real values. Inside Lucene strings they become escaped phrases.
3. **Run the tool**. Every data-lake query is built by `guards.build_search` or wrapped by `guards.enforce_time_filter`, so it always carries a time range, the tenant lock, a size cap and a timeout.
4. **Redact secrets**: credential-like keys, bearer tokens, JWTs and connector configuration.
5. **Pseudonymize PII** in two passes. First, values in known PII fields are tokenized. Then every string and dict key is scanned with regexes and for any value already known to be PII. Errors are masked too.
6. **Truncate** long strings, then **audit** (parameters are masked).

Failures in any step come back as structured `{"error": ...}` objects, never as tracebacks. If masking itself fails, the call fails closed.

## Registration

At startup the server probes a few read endpoints with the user's key. Toolsets whose endpoint returns 401/403/404 are not registered, and `health_check` lists them with the reason. Timeouts and 5xx during the probe keep the tools registered as `unverified`. Write tools (none in 0.1) are registered only in `update` mode.

## Privacy model

- Tokens: `CATEGORY_` + 16 hex characters of HMAC-SHA256 (per-profile salt, category, normalized value). Collisions are detected and resolved by lengthening.
- The token map lives in `~/.local/state/stellar-hunt/<profile>/pii.db` (0600, 30-day retention) and never leaves the machine.
- Public IPs, domains, hashes, process names and MITRE IDs are kept, because they are needed for threat analysis. Built-in identities such as `SYSTEM` are kept as well.

## Extending

- New tool: add a function in the right `tools/*.py` module under `@app.tool("<toolset>")`. Use `app.window()`, `app.size()` and `build_search()` so the guardrails apply.
- New PII field or index for a customer: put it in `~/.config/stellar-hunt/<profile>.fields.yaml`, or in `fields.yaml` if it applies to everyone.
- Tests: `uv run pytest`. Use fake data only. Never copy real customer values into fixtures.
