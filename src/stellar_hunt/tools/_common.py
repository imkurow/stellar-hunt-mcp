"""Helpers shared by tool modules."""

from __future__ import annotations

import ipaddress
import re
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from ..client import StellarError

if TYPE_CHECKING:
    from ..app import App

_LUCENE_SPECIAL = re.compile(r'([\\"])')
_FAMILY_RE = re.compile(r"(-\d{4}[.-]\d{2}[.-]\d{2}.*|-\d{10,}.*|-\d{6,}.*)$")
_STELLAR_INDEX_RE = re.compile(r"^stellar-index-v1-([a-z_]+)-")
# Fields known to be numeric/keyword already (no .keyword sub-field). Anchored to the end of the
# name so "account" or "transport_name" are not mistaken for numbers.
NUMERIC_HINT = re.compile(r"(?:^|[._])(?:event_score|score|fidelity|bytes|count|duration|severity|event_id|"
                          r"timestamp|srcport|dstport|port)$|_time$|_ms$", re.I)
PROBE_WINDOW_MS = 24 * 3_600_000


_SAFE_ID = re.compile(r"^[A-Za-z0-9_-]{1,128}$")


def safe_id(value: str, what: str = "id") -> str:
    """Reject ids that could alter the request path (``../connector``)."""
    from ..guards import GuardError
    v = str(value).strip()
    if not _SAFE_ID.match(v):
        raise GuardError(f"invalid {what}: only letters, digits, '-' and '_' are allowed")
    return v


def quote(value: str) -> str:
    return '"' + _LUCENE_SPECIAL.sub(r"\\\1", str(value)) + '"'


def any_field(fields: list[str], values: list[str]) -> str:
    vals = " OR ".join(quote(v) for v in values)
    inner = f"({vals})" if len(values) > 1 else vals
    return "(" + " OR ".join(f"{f}:{inner}" for f in fields) + ")"


def and_all(*parts: str | None) -> str | None:
    parts_ = [p for p in parts if p and p.strip() and p.strip() != "*"]
    if not parts_:
        return None
    return " AND ".join(f"({p})" for p in parts_)


def iso(ms: Any) -> str | None:
    try:
        return datetime.fromtimestamp(int(ms) / 1000, tz=UTC).isoformat(timespec="seconds")
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def family(index_name: str) -> str:
    """Map a concrete index to its queryable alias family, e.g.
    stellar-index-v1-adr-<org>-<id>-2026.11.16-000102 -> aella-adr."""
    m = _STELLAR_INDEX_RE.match(index_name or "")
    if m:
        return f"aella-{m.group(1)}"
    return _FAMILY_RE.sub("", index_name or "") or index_name


def detect_kind(value: str) -> str:
    v = value.strip()
    try:
        ipaddress.ip_address(v)
        return "ip"
    except ValueError:
        pass
    if re.fullmatch(r"[A-Fa-f0-9]{32}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64}", v):
        return "hash"
    if "@" in v or "\\" in v or v.startswith("USER_") or v.startswith("EMAIL_"):
        return "user"
    if v.startswith("HOST_"):
        return "host"
    if re.fullmatch(r"(?=.{4,253}$)([A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,63}", v):
        return "domain"
    return "host_or_user"


def agg_field(app: App, index: str, field: str, start_ms: int, end_ms: int) -> str:
    """Pick ``field`` or ``field.keyword`` for terms aggregations.

    One probe per (index, field): a terms agg on ``field.keyword`` over the last 24h of the window
    (the whole window only if those 24h hold no such field). Buckets mean the keyword sub-field
    exists; documents without buckets mean ``field`` itself is aggregatable. Only a definite
    answer is cached, so a field with no data yet is probed again later."""
    cache: dict[tuple[str, str], str] = app.__dict__.setdefault("_agg_field_cache", {})
    key = (index, field)
    if key in cache:
        return cache[key]
    if NUMERIC_HINT.search(field) or field.endswith(".keyword"):
        cache[key] = field
        return field
    from ..guards import build_search
    windows = [(max(start_ms, end_ms - PROBE_WINDOW_MS), end_ms)]
    if end_ms - start_ms > PROBE_WINDOW_MS:
        windows.append((start_ms, end_ms))
    for s, e in windows:
        body = build_search(query=f"_exists_:{field}", start_ms=s, end_ms=e, size=0,
                            time_field=app.fields.time_field, tenant_field=app.fields.tenant_field,
                            tenant=app.tenant, aggs={"t": {"terms": {"field": f"{field}.keyword", "size": 1}}})
        body["track_total_hits"] = 1
        try:
            resp = app.search(index, body)
        except StellarError:
            return field
        if ((resp.get("aggregations") or {}).get("t") or {}).get("buckets"):
            cache[key] = f"{field}.keyword"
            return cache[key]
        hits = (resp.get("hits") or {}).get("total")
        if (hits.get("value") if isinstance(hits, dict) else hits):
            cache[key] = field
            return field
    return field


def case_summary(c: dict[str, Any]) -> dict[str, Any]:
    keys = ("_id", "ticket_id", "name", "status", "severity", "score", "assignee", "assignee_name",
            "modified_by_name", "tags", "cust_id", "tenant_name", "size", "alert_count")
    out = {k: c[k] for k in keys if k in c}
    # Stellar stores acknowledged/closed as epoch-ms timestamps (0 = not yet).
    for k in ("created_at", "modified_at", "acknowledged", "closed", "closed_at", "acknowledged_at"):
        v = c.get(k)
        if isinstance(v, bool) or not v:
            continue
        # Small numbers are flags (1 = yes) on some versions, not timestamps.
        out[k] = (iso(v) or v) if isinstance(v, int | float) and v > 10**11 else v
    return out
