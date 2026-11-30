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
NUMERIC_HINT = re.compile(r"(score|fidelity|port|bytes|count|_time|timestamp|duration|_id$|severity)", re.I)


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
    """Pick ``field`` or ``field.keyword`` for terms aggregations; cached per field."""
    cache: dict[str, str] = app.__dict__.setdefault("_agg_field_cache", {})
    if field in cache:
        return cache[field]
    if NUMERIC_HINT.search(field) or field.endswith(".keyword"):
        cache[field] = field
        return field
    from ..guards import build_search
    for candidate in (f"{field}.keyword", field):
        body = build_search(query=f"_exists_:{field}", start_ms=start_ms, end_ms=end_ms, size=0,
                            time_field=app.fields.time_field, tenant_field=app.fields.tenant_field,
                            tenant=app.tenant, aggs={"t": {"terms": {"field": candidate, "size": 1}}})
        body["track_total_hits"] = True
        try:
            resp = app.search(index, body)
        except StellarError:
            continue
        if (resp.get("aggregations") or {}).get("t", {}).get("buckets"):
            cache[field] = candidate
            return candidate
    cache[field] = field
    return field


def case_summary(c: dict[str, Any]) -> dict[str, Any]:
    keys = ("_id", "ticket_id", "name", "status", "severity", "score", "assignee", "tags", "cust_id",
            "tenant_name", "acknowledged", "closed", "size", "alert_count")
    out = {k: c[k] for k in keys if k in c}
    for k in ("created_at", "modified_at", "closed_at", "acknowledged_at"):
        if c.get(k):
            out[k] = iso(c[k]) or c[k]
    return out
