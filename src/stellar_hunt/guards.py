"""Guardrails that keep queries bounded and safe for production clusters."""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from typing import Any

from .config import Profile

FORBIDDEN_KEYS = ("script", "script_score", "script_fields", "runtime_mappings", "scripted_metric", "global",
                  "inner_hits", "stored_fields", "docvalue_fields",
                  # query types that read other indices/documents, run vector search or hide DSL from linting
                  "wrapper", "percolate", "more_like_this", "knn", "indexed_shape", "has_child", "has_parent",
                  "significant_terms", "significant_text", "background_filter")
# Per aggregation type: the parameters a caller may set. Anything else is rejected, so new or
# expensive options (extended_bounds, shard_min_doc_count, collect_mode, ...) never reach the cluster.
AGG_PARAMS: dict[str, set[str]] = {
    "terms": {"field", "size", "order", "missing", "include", "exclude", "min_doc_count", "shard_size",
              "value_type", "show_term_doc_count_error"},
    "rare_terms": {"field", "max_doc_count", "missing", "include", "exclude"},
    "date_histogram": {"field", "fixed_interval", "calendar_interval", "format", "time_zone", "offset",
                       "min_doc_count", "order", "missing", "keyed"},
    "auto_date_histogram": {"field", "buckets", "format", "time_zone", "minimum_interval", "missing"},
    "range": {"field", "ranges", "keyed", "missing"},
    "date_range": {"field", "ranges", "format", "time_zone", "keyed", "missing"},
    "filter": None,      # body is a query; checked with lint_query
    "filters": {"filters", "other_bucket", "other_bucket_key"},
    "missing": {"field"},
    "cardinality": {"field", "precision_threshold", "missing"},
    "min": {"field", "missing", "format"}, "max": {"field", "missing", "format"},
    "avg": {"field", "missing", "format"}, "sum": {"field", "missing", "format"},
    "value_count": {"field", "missing", "format"},
    "stats": {"field", "missing", "format"}, "extended_stats": {"field", "missing", "format", "sigma"},
    "percentiles": {"field", "percents", "keyed", "missing"},
    "top_hits": {"size", "sort", "_source"},
    "composite": {"size", "sources", "after"},
    "nested": {"path"}, "reverse_nested": {"path"},
    "bucket_sort": {"sort", "from", "size", "gap_policy"},
}
ALLOWED_AGGS = set(AGG_PARAMS)
_COMPOSITE_SOURCE_PARAMS = {
    "terms": {"field", "missing_bucket", "order"},
    "histogram": {"field", "interval", "missing_bucket", "order"},
    "date_histogram": {"field", "fixed_interval", "calendar_interval", "format", "time_zone", "missing_bucket",
                       "order"},
}
RAW_TOP_LEVEL = {"query", "aggs", "size", "sort", "_source", "search_after", "track_total_hits", "timeout",
                 "post_filter"}
MAX_TOP_HITS = 20
MAX_AGG_DEPTH = 3
MAX_BUCKET_PRODUCT = 10_000
MAX_SHARD_SIZE = 1000
MAX_LIST_ITEMS = 50          # ranges, filters, percents, composite sources
MAX_PRECISION = 40_000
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
            if key in ("terms", "terms_set") and isinstance(value, dict) and any(
                    isinstance(v, dict) and {"index", "id", "path"} & set(v) for v in value.values()):
                raise GuardError("terms lookup (reading values from another index) is not allowed")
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
    """Wrap a caller-supplied DSL query so it is always time-bounded (and tenant-locked).
    Only known top-level keys pass, so options such as ``knn``, ``rescore``, ``suggest`` or
    ``pit`` cannot ride along outside the time filter."""
    extra = set(body) - RAW_TOP_LEVEL
    if extra:
        raise GuardError(f"top-level keys {sorted(extra)} are not allowed; use {sorted(RAW_TOP_LEVEL)}")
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


def interval_ms(spec: dict) -> int:
    """Bucket width of a date_histogram spec. fixed_interval takes N + ms/s/m/h/d, calendar_interval
    takes one calendar unit (1m, 1h, 1d, 1w, 1M, 1q, 1y or the word form), as Elasticsearch does."""
    if "interval" in spec:
        raise GuardError("'interval' is deprecated; use fixed_interval (e.g. 30m) or calendar_interval (e.g. 1d)")
    if "fixed_interval" in spec:
        v = str(spec["fixed_interval"])
        m = _FIXED_RE.match(v)
        if not m or int(m.group(1)) <= 0:
            raise GuardError(f"fixed_interval {v!r} must be a positive number followed by ms, s, m, h or d")
        return int(m.group(1)) * _FIXED_MS[m.group(2)]
    if "calendar_interval" in spec:
        v = str(spec["calendar_interval"])
        if v not in _CAL_MS:
            raise GuardError(f"calendar_interval {v!r} must be one unit: 1m, 1h, 1d, 1w, 1M, 1q or 1y")
        return _CAL_MS[v]
    raise GuardError("date_histogram needs fixed_interval or calendar_interval")


def _int_param(body: dict, key: str, default: int, lo: int, hi: int, agg: str) -> int:
    try:
        v = int(body.get(key, default))
    except (TypeError, ValueError) as exc:
        raise GuardError(f"{agg}.{key} must be an integer") from exc
    if v < lo:
        raise GuardError(f"{agg}.{key} must be >= {lo}")
    return min(v, hi)


def _check_list(body: dict, key: str, agg: str) -> int:
    items = body.get(key) or []
    if not isinstance(items, list | dict):
        raise GuardError(f"{agg}.{key} must be a list")
    if len(items) > MAX_LIST_ITEMS:
        raise GuardError(f"{agg}.{key} has more than {MAX_LIST_ITEMS} entries")
    return max(1, len(items))


def _cap_one(agg_type: str, body: dict, span_ms: int, bounds: tuple[int, int] | None) -> tuple[dict, int]:
    """Validate one aggregation body. Returns the clamped body and its worst-case bucket count."""
    allowed = AGG_PARAMS[agg_type]
    if allowed is None:                                    # filter: body is a query
        lint_query(body)
        return body, 1
    unknown = set(body) - allowed
    if unknown:
        raise GuardError(f"{agg_type} does not allow {sorted(unknown)}; allowed: {sorted(allowed)}")
    body = dict(body)
    buckets = 1
    if agg_type == "terms":
        body["size"] = _int_param(body, "size", 10, 1, MAX_TERMS_SIZE, agg_type)
        if "min_doc_count" in body:
            body["min_doc_count"] = _int_param(body, "min_doc_count", 1, 1, 1_000_000, agg_type)
        if "shard_size" in body:
            body["shard_size"] = _int_param(body, "shard_size", body["size"], body["size"], MAX_SHARD_SIZE,
                                            agg_type)
        buckets = body["size"]
    elif agg_type == "rare_terms":
        body["max_doc_count"] = _int_param(body, "max_doc_count", 1, 1, 100, agg_type)
        buckets = MAX_TERMS_SIZE
    elif agg_type == "composite":
        body["size"] = _int_param(body, "size", 10, 1, MAX_BUCKETS, agg_type)
        _check_list(body, "sources", agg_type)
        for src in body.get("sources") or []:
            if not isinstance(src, dict) or len(src) != 1:
                raise GuardError("composite.sources entries must be {name: {terms|histogram|date_histogram: ...}}")
            inner = next(iter(src.values()))
            if not isinstance(inner, dict) or len(inner) != 1:
                raise GuardError("composite source must have exactly one type")
            st, sb = next(iter(inner.items()))
            if st not in _COMPOSITE_SOURCE_PARAMS or not isinstance(sb, dict):
                raise GuardError(f"composite source type {st!r} is not allowed")
            bad = set(sb) - _COMPOSITE_SOURCE_PARAMS[st]
            if bad:
                raise GuardError(f"composite {st} source does not allow {sorted(bad)}")
            if st == "date_histogram":
                interval_ms(sb)
        buckets = body["size"]
    elif agg_type == "top_hits":
        body["size"] = _int_param(body, "size", 3, 0, MAX_TOP_HITS, agg_type)
    elif agg_type == "auto_date_histogram":
        body["buckets"] = _int_param(body, "buckets", 10, 1, MAX_BUCKETS, agg_type)
        buckets = body["buckets"]
    elif agg_type == "date_histogram":
        step = interval_ms(body)
        buckets = int(span_ms / step) + 1
        if buckets > MAX_BUCKETS:
            raise GuardError("date_histogram would exceed 1000 buckets; use a larger interval")
        if "min_doc_count" in body:
            body["min_doc_count"] = _int_param(body, "min_doc_count", 0, 0, 1_000_000, agg_type)
        if bounds:
            # Empty buckets (min_doc_count 0) never extend past the query window.
            body["hard_bounds"] = {"min": bounds[0], "max": bounds[1]}
    elif agg_type in ("range", "date_range"):
        buckets = _check_list(body, "ranges", agg_type)
    elif agg_type == "filters":
        buckets = _check_list(body, "filters", agg_type)
        lint_query(body.get("filters"))
    elif agg_type == "percentiles":
        _check_list(body, "percents", agg_type)
    elif agg_type == "cardinality" and "precision_threshold" in body:
        body["precision_threshold"] = _int_param(body, "precision_threshold", 3000, 0, MAX_PRECISION, agg_type)
    elif agg_type == "bucket_sort":
        if "size" in body:
            body["size"] = _int_param(body, "size", 10, 0, MAX_BUCKETS, agg_type)
        if "from" in body:
            body["from"] = _int_param(body, "from", 0, 0, MAX_BUCKETS, agg_type)
    return body, buckets


def cap_aggs(aggs: Any, span_ms: int, bounds: tuple[int, int] | None = None,
             _depth: int = 1, _product: int = 1) -> dict[str, Any]:
    """Validate caller-supplied aggregations: allowlisted types and parameters, clamped sizes, at most
    MAX_AGG_DEPTH levels and MAX_BUCKET_PRODUCT buckets along any branch."""
    if not isinstance(aggs, dict):
        raise GuardError("aggs must be an object")
    if _depth > MAX_AGG_DEPTH:
        raise GuardError(f"aggregations may nest at most {MAX_AGG_DEPTH} levels")
    out: dict[str, Any] = {}
    for name, spec in aggs.items():
        if not isinstance(spec, dict):
            raise GuardError(f"aggregation {name!r} must be an object")
        spec = dict(spec)
        sub = spec.pop("aggs", None) or spec.pop("aggregations", None)
        spec.pop("meta", None)
        if len(spec) != 1:
            raise GuardError(f"aggregation {name!r} must have exactly one type")
        agg_type, body = next(iter(spec.items()))
        if agg_type not in ALLOWED_AGGS:
            raise GuardError(f"aggregation type {agg_type!r} is not allowed")
        if not isinstance(body, dict):
            raise GuardError(f"aggregation {name!r} body must be an object")
        body, n = _cap_one(agg_type, body, span_ms, bounds)
        product = _product * n
        if product > MAX_BUCKET_PRODUCT:
            raise GuardError(f"aggregation {name!r} could return {product} buckets (limit {MAX_BUCKET_PRODUCT}); "
                             "lower the sizes or nesting")
        new = {agg_type: body}
        if sub:
            new["aggs"] = cap_aggs(sub, span_ms, bounds, _depth + 1, product)
        out[name] = new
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
