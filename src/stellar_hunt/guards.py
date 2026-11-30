"""Guardrails that keep queries bounded and safe for production clusters."""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from typing import Any

from .config import Profile

FORBIDDEN_KEYS = ("script", "script_score", "script_fields", "runtime_mappings", "scripted_metric", "global",
                  "inner_hits", "stored_fields", "docvalue_fields")
ALLOWED_AGGS = {"terms", "significant_terms", "rare_terms", "date_histogram", "auto_date_histogram", "range",
                "date_range", "filter", "filters", "missing", "cardinality", "min", "max", "avg", "sum", "stats",
                "extended_stats", "percentiles", "value_count", "top_hits", "composite", "nested",
                "reverse_nested", "bucket_sort"}
MAX_TOP_HITS = 20
_CAL_MS = {"minute": 60_000, "1m": 60_000, "hour": 3_600_000, "1h": 3_600_000, "day": 86_400_000,
           "1d": 86_400_000, "week": 604_800_000, "1w": 604_800_000, "month": 2_592_000_000,
           "1M": 2_592_000_000, "quarter": 7_776_000_000, "1q": 7_776_000_000, "year": 31_536_000_000,
           "1y": 31_536_000_000}
_FIXED_RE = re.compile(r"^(\d+)(ms|s|m|h|d)$")
_FIXED_MS = {"ms": 1, "s": 1000, "m": 60_000, "h": 3_600_000, "d": 86_400_000}
TRACK_TOTAL_HITS = 10000
ES_TIMEOUT = "30s"
MAX_TERMS_SIZE = 500
MAX_BUCKETS = 1000
_REL_RE = re.compile(r"^(?:now-)?(\d+)\s*([smhdw])$")
_UNITS = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days", "w": "weeks"}
_INDEX_PART_RE = re.compile(r"^(aella-|stellar-index-v1-)[A-Za-z0-9_.*-]*$")


class GuardError(ValueError):
    """Request rejected by a guardrail. Message is safe to show to the model."""


def parse_time(value: str, now: datetime) -> datetime:
    v = value.strip().lower()
    if v == "now":
        return now
    m = _REL_RE.match(v)
    if m:
        return now - timedelta(**{_UNITS[m.group(2)]: int(m.group(1))})
    try:
        dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError as exc:
        raise GuardError(f"cannot parse time {value!r}; use ISO 8601 or relative like 24h, 7d, now-2h") from exc
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def _ms(dt: datetime) -> int:
    return int(dt.timestamp() * 1000)


def time_range(start: str | None, end: str | None, profile: Profile,
               now: datetime | None = None) -> tuple[int, int]:
    now = now or datetime.now(UTC)
    end_dt = parse_time(end, now) if end else now
    start_dt = parse_time(start, now) if start else end_dt - timedelta(hours=profile.default_hours)
    if start_dt >= end_dt:
        raise GuardError("start must be before end")
    if end_dt - start_dt > timedelta(days=profile.max_days):
        raise GuardError(f"time range exceeds the {profile.max_days} days limit; narrow it")
    return _ms(start_dt), _ms(end_dt)


def clamp_size(size: int | None, profile: Profile) -> int:
    if size is None:
        return profile.default_size
    return max(0, min(int(size), profile.max_size))


def lint_query(body: Any) -> None:
    if isinstance(body, dict):
        for key, value in body.items():
            if key in FORBIDDEN_KEYS or key.endswith("script"):
                raise GuardError(f"'{key}' is not allowed in queries")
            lint_query(value)
    elif isinstance(body, list):
        for item in body:
            lint_query(item)


def check_index(index: str) -> str:
    parts = [p.strip() for p in (index or "").split(",")]
    if not parts or any(not p or not _INDEX_PART_RE.match(p) for p in parts):
        raise GuardError("index must be one or more comma-separated patterns starting with 'aella-' "
                         "(e.g. aella-ser-*, aella-adr-*, aella-wineventlog-*); see list_indices")
    return ",".join(parts)


def build_search(*, query: str | None, start_ms: int, end_ms: int, size: int,
                 time_field: str = "timestamp", filters: list[dict] | None = None,
                 aggs: dict | None = None, sort_desc: bool = True, source: list[str] | None = None,
                 tenant_field: str = "tenantid", tenant: str | None = None,
                 search_after: list | None = None) -> dict[str, Any]:
    flt: list[dict] = [{"range": {time_field: {"gte": start_ms, "lte": end_ms}}}]
    if tenant:
        flt.append({"term": {tenant_field: tenant}})
    flt.extend(filters or [])
    boolq: dict[str, Any] = {"filter": flt}
    if query and query.strip() and query.strip() != "*":
        boolq["must"] = [{"query_string": {"query": query, "analyze_wildcard": True}}]
    body: dict[str, Any] = {
        "query": {"bool": boolq},
        "size": size,
        # Aggregation-only queries scan everything anyway; count exactly so totals are real.
        "track_total_hits": True if size == 0 else TRACK_TOTAL_HITS,
        "timeout": ES_TIMEOUT,
        "sort": [{time_field: {"order": "desc" if sort_desc else "asc", "unmapped_type": "long"}}, "_doc"],
    }
    if source:
        body["_source"] = source
    if aggs:
        body["aggs"] = aggs
    if search_after:
        body["search_after"] = search_after
    lint_query(body)
    return body


def enforce_time_filter(body: dict[str, Any], start_ms: int, end_ms: int, time_field: str = "timestamp",
                        tenant_field: str = "tenantid", tenant: str | None = None) -> dict[str, Any]:
    """Wrap a caller-supplied DSL query so it is always time-bounded (and tenant-locked)."""
    lint_query(body)
    original = body.get("query") or {"match_all": {}}
    flt: list[dict] = [{"range": {time_field: {"gte": start_ms, "lte": end_ms}}}]
    if tenant:
        flt.append({"term": {tenant_field: tenant}})
    out = dict(body)
    out["query"] = {"bool": {"must": [original], "filter": flt}}
    out.setdefault("track_total_hits", TRACK_TOTAL_HITS)
    out["timeout"] = ES_TIMEOUT
    return out


def _interval_ms(spec: dict) -> int:
    for key in ("fixed_interval", "calendar_interval", "interval"):
        v = spec.get(key)
        if v is None:
            continue
        v = str(v)
        if v in _CAL_MS:
            return _CAL_MS[v]
        m = _FIXED_RE.match(v)
        if m:
            return int(m.group(1)) * _FIXED_MS[m.group(2)]
        raise GuardError(f"unsupported histogram interval {v!r}")
    raise GuardError("date_histogram needs fixed_interval or calendar_interval")


def cap_aggs(aggs: Any, span_ms: int) -> dict[str, Any]:
    """Validate caller-supplied aggregations against an allowlist and clamp their sizes."""
    if not isinstance(aggs, dict):
        raise GuardError("aggs must be an object")
    out: dict[str, Any] = {}
    for name, spec in aggs.items():
        if not isinstance(spec, dict):
            raise GuardError(f"aggregation {name!r} must be an object")
        spec = dict(spec)
        sub = spec.pop("aggs", None) or spec.pop("aggregations", None)
        spec.pop("meta", None)
        for agg_type, body in spec.items():
            if agg_type not in ALLOWED_AGGS:
                raise GuardError(f"aggregation type {agg_type!r} is not allowed")
            body = dict(body or {})
            if agg_type in ("terms", "significant_terms"):
                body["size"] = min(int(body.get("size", 10)), MAX_TERMS_SIZE)
            elif agg_type == "composite":
                body["size"] = min(int(body.get("size", 10)), MAX_BUCKETS)
            elif agg_type == "top_hits":
                body["size"] = min(int(body.get("size", 3)), MAX_TOP_HITS)
                body.pop("from", None)
            elif agg_type == "auto_date_histogram":
                body["buckets"] = min(int(body.get("buckets", 10)), MAX_BUCKETS)
            elif agg_type == "date_histogram":
                if span_ms / max(1, _interval_ms(body)) > MAX_BUCKETS:
                    raise GuardError("date_histogram would exceed 1000 buckets; use a larger interval")
            spec[agg_type] = body
        if sub:
            spec["aggs"] = cap_aggs(sub, span_ms)
        out[name] = spec
    lint_query(out)
    return out


def truncate(obj: Any, max_len: int = 4096) -> Any:
    if isinstance(obj, str):
        return obj if len(obj) <= max_len else obj[:max_len] + "…[truncated]"
    if isinstance(obj, dict):
        return {k: truncate(v, max_len) for k, v in obj.items()}
    if isinstance(obj, list):
        return [truncate(v, max_len) for v in obj]
    return obj
