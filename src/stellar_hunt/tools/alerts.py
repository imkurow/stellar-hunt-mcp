"""Alert triage tools (L1/L2) over the alerts index (aella-ser-*)."""

from __future__ import annotations

from typing import Any

from ..app import App, buckets, hits_of, page, total_of
from ..client import StellarError
from ..guards import build_search
from ._common import agg_field, and_all, any_field, iso, quote


def _alert_source(app: App) -> list[str]:
    f = app.fields
    names = [f.time_field, f.tenant_field, "tenant_name"]
    for key in ("name", "tactic", "technique", "severity", "fidelity", "status", "source", "uuid"):
        names.extend(f.alert_list(key))
    for kind in ("ip", "user", "host"):
        names.extend(f.entity(kind))
    names.extend(["srcport", "dstport", "proto", "action", "xdr_event.display_name", "xdr_event.description"])
    return sorted(set(names))


def find_alert(app: App, alert_id: str) -> dict[str, Any]:
    s, e = app.window(f"{app.profile.max_days}d", None)
    uuid_field = app.fields.alert("uuid")
    body = build_search(query=f"_id:{quote(alert_id)} OR {uuid_field}:{quote(alert_id)}", start_ms=s, end_ms=e,
                        size=1, time_field=app.fields.time_field, tenant_field=app.fields.tenant_field,
                        tenant=app.tenant)
    docs = hits_of(app.search(app.fields.index("alerts"), body))
    if not docs:
        raise StellarError(404, "/connect/api/data", f"alert {alert_id} not found in the last "
                                                     f"{app.profile.max_days} days")
    return docs[0]


def register(app: App) -> None:
    f = app.fields
    alerts_index = f.index("alerts")

    @app.tool("alerts")
    def list_alerts(query: str | None = None, min_severity: int | None = None, tactic: str | None = None,
                    technique: str | None = None, tenant: str | None = None, start: str | None = None,
                    end: str | None = None, size: int | None = None,
                    cursor: list | None = None) -> dict[str, Any]:
        """Search alerts (security events). query is Lucene (e.g. 'srcip:10.0.0.5 AND xdr_event.name:*brute*').
        min_severity filters on the event score (0-100). tactic/technique take MITRE IDs (TA0006, T1110).
        Pass next_cursor from a previous result as cursor to page."""
        s, e = app.window(start, end)
        q = and_all(query,
                    f"{f.alert('severity')}:>={int(min_severity)}" if min_severity is not None else None,
                    f"{f.alert('tactic')}:{quote(tactic)}" if tactic else None,
                    f"{f.alert('technique')}:{quote(technique)}" if technique else None)
        n = app.size(size)
        body = build_search(query=q, start_ms=s, end_ms=e, size=n, time_field=f.time_field,
                            tenant_field=f.tenant_field, tenant=app.tenant or tenant,
                            source=_alert_source(app), search_after=cursor)
        return page(app.search(alerts_index, body), n)

    @app.tool("alerts")
    def get_alert(alert_id: str) -> dict[str, Any]:
        """Full alert document by _id or stellar_uuid."""
        return {"untrusted_log_content": find_alert(app, alert_id)}

    @app.tool("alerts")
    def get_alert_raw_log(alert_id: str) -> dict[str, Any]:
        """The raw log line(s) that triggered an alert (first 4 KB)."""
        doc = find_alert(app, alert_id)
        raw = {k: doc[k] for k in f.alert_list("raw") if doc.get(k)}
        return {"alert_id": alert_id, "untrusted_log_content": raw or "no raw message field on this alert"}

    @app.tool("alerts")
    def alert_context(alert_id: str, minutes: int = 15, size: int | None = None) -> dict[str, Any]:
        """Events from any index within ±minutes of an alert that share its IPs, hosts or users."""
        doc = find_alert(app, alert_id)
        ts = int(doc.get(f.time_field) or 0)
        if not ts:
            return {"error": "alert has no timestamp"}
        span = max(1, min(int(minutes), 720)) * 60_000
        values: dict[str, set] = {}
        for kind in ("ip", "host", "user"):
            vals = {str(doc[k]) for k in f.entity(kind) if isinstance(doc.get(k), str | int) and doc.get(k)}
            if vals:
                values[kind] = vals
        if not values:
            return {"alert_id": alert_id, "note": "alert carries no IP/host/user to pivot on"}
        q = " OR ".join(any_field(f.entity(k), sorted(v)) for k, v in values.items())
        n = app.size(size)
        body = build_search(query=q, start_ms=ts - span, end_ms=ts + span, size=n, time_field=f.time_field,
                            tenant_field=f.tenant_field, tenant=app.tenant, sort_desc=False,
                            filters=[{"bool": {"must_not": [{"ids": {"values": [doc["_id"]]}}]}}])
        result = page(app.search(f.index("all"), body), n)
        cats = {"ip": "IP", "user": "USER", "host": "HOST"}
        result["pivot"] = {k: sorted(app.privacy.mask_as(x, cats[k]) if k in cats else x for x in v)
                           for k, v in values.items()}
        result["alert_time"] = iso(ts)
        return result

    @app.tool("alerts")
    def alert_stats(start: str | None = None, end: str | None = None, tenant: str | None = None,
                    top: int = 10) -> dict[str, Any]:
        """Alert volume broken down by alert name, MITRE tactic, log source, source IP and host."""
        s, e = app.window(start, end)
        top = max(1, min(int(top), 100))
        dims = {"by_name": f.alert("name"), "by_tactic": f.alert("tactic"), "by_source": f.alert("source"),
                "by_srcip": "srcip", "by_host": f.entity("host")[0]}
        resolved = {k: agg_field(app, alerts_index, v, s, e) for k, v in dims.items()}
        aggs = {k: {"terms": {"field": v, "size": top}} for k, v in resolved.items()}
        body = build_search(query=None, start_ms=s, end_ms=e, size=0, time_field=f.time_field,
                            tenant_field=f.tenant_field, tenant=app.tenant or tenant, aggs=aggs)
        resp = app.search(alerts_index, body)
        out: dict[str, Any] = {"total": total_of(resp)}
        out.update({k: buckets(resp, k, resolved[k]) for k in dims})
        return out

    @app.tool("alerts")
    def noisy_rules(start: str | None = None, end: str | None = None, top: int = 20) -> dict[str, Any]:
        """Alert rules generating the most alerts, with how many distinct source IPs they hit and their
        status breakdown (closed-as-false-positive share shows tuning candidates). Default window 7 days."""
        s, e = app.window(start or "7d", end)
        name = agg_field(app, alerts_index, f.alert("name"), s, e)
        status = agg_field(app, alerts_index, f.alert("status"), s, e)
        aggs = {"rules": {"terms": {"field": name, "size": max(1, min(int(top), 200))},
                          "aggs": {"distinct_srcip": {"cardinality": {"field": agg_field(app, alerts_index,
                                                                                         "srcip", s, e)}},
                                   "status": {"terms": {"field": status, "size": 10}}}}}
        body = build_search(query=None, start_ms=s, end_ms=e, size=0, time_field=f.time_field,
                            tenant_field=f.tenant_field, tenant=app.tenant, aggs=aggs)
        return {"rules": buckets(app.search(alerts_index, body), "rules", name, {"status": status}),
                "note": "status breakdown is empty when analysts do not set alert status in Stellar"}
