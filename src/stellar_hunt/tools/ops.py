"""SOC operations: sensor/connector health and log-source silence."""

from __future__ import annotations

import time
from typing import Any

from ..app import App, buckets, total_of
from ..guards import build_search
from ._common import agg_field, iso

OFFLINE_WORDS = ("offline", "disconnect", "down", "inactive", "error", "unreachable")
STALE_MS = 15 * 60_000
ERROR_KEYS = {"error", "errors", "last_error", "error_message", "error_msg", "error_detail", "error_reason"}


def sensor_offline_reason(s: dict[str, Any], now_ms: float) -> str | None:
    for key in ("status", "connection_status", "state", "health"):
        v = s.get(key)
        if isinstance(v, str) and any(w in v.lower() for w in OFFLINE_WORDS):
            return f"{key}={v}"
    for key in ("online", "is_online", "connected"):
        if s.get(key) is False:
            return f"{key}=false"
    for key in ("last_stats_time", "last_seen", "last_heartbeat", "last_update", "last_active", "last_reported"):
        v = s.get(key)
        if isinstance(v, bool) or not isinstance(v, int | float) or v <= 1e9:
            continue
        ms = v if v > 1e12 else v * 1000          # epoch seconds or milliseconds
        if now_ms - ms > STALE_MS:
            return f"{key} {iso(ms)}"
    return None


def _tenant_filter(app: App, rows: list[dict], tenant: str | None) -> list[dict]:
    """The API may ignore cust_id; enforce the tenant filter locally as well."""
    return app.tenant_rows(rows, tenant)


def fetch_sensors(app: App, tenant: str | None = None) -> list[dict]:
    params = {"cust_id": app.tenant or tenant} if (app.tenant or tenant) else None
    rows = list((app.client.get("/connect/api/v1/data_sensors", params=params) or {}).get("sensors") or [])
    return _tenant_filter(app, rows, tenant)


def fetch_connectors(app: App, tenant: str | None = None) -> list[dict]:
    params = {"cust_id": app.tenant or tenant} if (app.tenant or tenant) else None
    rows = list((app.client.get("/connect/api/v1/connector", params=params) or {}).get("connectors") or [])
    return _tenant_filter(app, rows, tenant)


def silent(app: App, hours: int, baseline_days: int) -> list[dict]:
    f = app.fields
    s, e = app.window(f"{max(1, int(baseline_days))}d", None)
    field = agg_field(app, f.index("all"), f.alert("source"), s, e)
    body = build_search(query=None, start_ms=s, end_ms=e, size=0, time_field=f.time_field,
                        tenant_field=f.tenant_field, tenant=app.tenant,
                        aggs={"src": {"terms": {"field": field, "size": 500},
                                      "aggs": {"last": {"max": {"field": f.time_field}}}}})
    rows = []
    cutoff = e - int(hours) * 3_600_000
    for b in buckets(app.search(f.index("all"), body), "src"):
        last = b.get("last")
        if isinstance(last, int | float) and last < cutoff:
            rows.append({"source": b["value"], "last_event": iso(last),
                         "silent_hours": round((e - last) / 3_600_000, 1), "events_in_baseline": b["count"]})
    return sorted(rows, key=lambda r: -r["silent_hours"])


def register(app: App) -> None:
    @app.tool("ops", requires="sensors")
    def list_sensors(tenant: str | None = None) -> dict[str, Any]:
        """All data sensors with status, version, resource usage and tenant."""
        sensors = fetch_sensors(app, tenant)
        return {"count": len(sensors), "sensors": sensors}

    @app.tool("ops", requires="sensors")
    def sensor_status(offline_only: bool = True, tenant: str | None = None) -> dict[str, Any]:
        """Sensors that look offline or stale (status flags or no heartbeat for 15 minutes)."""
        now = time.time() * 1000
        rows = []
        for s in fetch_sensors(app, tenant):
            reason = sensor_offline_reason(s, now)
            if reason or not offline_only:
                # Sensor names are customer host names: keep them under a PII-mapped key.
                rows.append({"hostname": s.get("hostname") or s.get("name"),
                             "sensor_id": s.get("sensor_id"),
                             "tenant": s.get("cust_name") or s.get("cust_id"), "offline": bool(reason),
                             "reason": reason, "version": s.get("version") or s.get("sw_version")})
        return {"count": len(rows), "sensors": rows}

    @app.tool("ops", requires="connectors")
    def list_connectors(tenant: str | None = None) -> dict[str, Any]:
        """All data connectors (credentials in their configuration are always redacted)."""
        conns = fetch_connectors(app, tenant)
        return {"count": len(conns), "connectors": conns}

    @app.tool("ops", requires="connectors")
    def connector_health(tenant: str | None = None) -> dict[str, Any]:
        """Connectors that are inactive or report an error."""
        conns = fetch_connectors(app, tenant)
        bad = []
        for c in conns:
            issues = []
            if c.get("active") is False:
                issues.append("inactive")
            for k, v in c.items():
                kl = k.lower()
                is_error_key = kl in ERROR_KEYS or kl.endswith(("_error", "_error_message", "_error_msg"))
                if is_error_key and isinstance(v, str | list | dict) and v:
                    issues.append(f"{k}={str(v)[:200]}")
                bad_state = isinstance(v, str) and any(w in v.lower() for w in OFFLINE_WORDS)
                if k.lower() in ("status", "state") and bad_state:
                    issues.append(f"{k}={v}")
            if issues:
                bad.append({"name": c.get("name"), "category": c.get("category"), "type": c.get("type"),
                            "tenant": c.get("cust_name") or c.get("cust_id"), "issues": issues})
        return {"total": len(conns), "unhealthy": len(bad), "connectors": bad}

    @app.tool("ops", requires="data")
    def silent_sources(hours: int = 6, baseline_days: int = 7) -> dict[str, Any]:
        """Log sources that sent data in the baseline window but nothing in the last N hours (blind spots)."""
        rows = silent(app, hours, baseline_days)
        return {"silent_for_hours": hours, "baseline_days": baseline_days, "count": len(rows), "sources": rows}

    @app.tool("ops", requires="data")
    def ingestion_volume(start: str | None = None, end: str | None = None, by: str = "msg_origin.source",
                         top: int = 50) -> dict[str, Any]:
        """Event volume per log source (or another field) in the window, plus total."""
        f = app.fields
        s, e = app.window(start, end)
        field = agg_field(app, f.index("all"), by, s, e)
        body = build_search(query=None, start_ms=s, end_ms=e, size=0, time_field=f.time_field,
                            tenant_field=f.tenant_field, tenant=app.tenant,
                            aggs={"v": {"terms": {"field": field, "size": max(1, min(int(top), 500))}}})
        resp = app.search(f.index("all"), body)
        return {"by": field, "total": total_of(resp), "rows": buckets(resp, "v", field)}
