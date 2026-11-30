"""Entity investigation tools (L2)."""

from __future__ import annotations

from typing import Any

from ..app import App, buckets, hits_of, page, total_of
from ..guards import build_search
from ..privacy import _is_private_ip
from ._common import agg_field, any_field, detect_kind, family, iso

RELATED = {"ip": ("host", "user"), "host": ("ip", "user"), "user": ("ip", "host"),
           "domain": ("ip", "host"), "hash": ("host", "user")}
RELATED_FIELDS = 2


def _related(resp: dict, rel_fields: dict[str, tuple[str, str]]) -> dict[str, list]:
    """Merge per-field related buckets by kind; each row keeps its field name as the key so
    PII masking still knows the category."""
    out: dict[str, list] = {}
    for name, (rk, fld) in rel_fields.items():
        out.setdefault(rk, []).extend(buckets(resp, name, fld))
    for rows in out.values():
        rows.sort(key=lambda r: -(r.get("count") or 0))
    return out


def entity_fields(app: App, kind: str) -> list[str]:
    if kind == "host_or_user":
        return app.fields.entity("host") + app.fields.entity("user")
    if kind == "domain":  # an FQDN may be a host name (ws01.corp.local) or a web/DNS domain
        return app.fields.entity("domain") + app.fields.entity("host")
    return app.fields.entity(kind)


def investigate(app: App, kind: str, value: str, start: str | None, end: str | None) -> dict[str, Any]:
    f = app.fields
    s, e = app.window(start or "7d", end)
    q = any_field(entity_fields(app, kind), [value])
    all_index, alerts_index = f.index("all"), f.index("alerts")
    tf = f.time_field

    rel_aggs: dict[str, Any] = {
        "families": {"terms": {"field": "_index", "size": 100}},
        "first": {"min": {"field": tf}}, "last": {"max": {"field": tf}},
    }
    rel_fields: dict[str, tuple[str, str]] = {}   # agg name -> (related kind, field)
    for rk in RELATED.get(kind, ("ip", "host", "user")):
        # Source and destination side (srcip/dstip, srcip_host/dstip_host, ...): first two fields.
        for n, fld in enumerate(f.entity(rk)[:RELATED_FIELDS]):
            name = f"related_{rk}_{n}"
            rel_fields[name] = (rk, agg_field(app, all_index, fld, s, e))
            rel_aggs[name] = {"terms": {"field": rel_fields[name][1], "size": 10}}
    body = build_search(query=q, start_ms=s, end_ms=e, size=10, time_field=tf, tenant_field=f.tenant_field,
                        tenant=app.tenant, aggs=rel_aggs)
    body["track_total_hits"] = True  # the aggregations scan every match anyway
    resp = app.search(all_index, body)
    aggs = resp.get("aggregations") or {}
    fams: dict[str, int] = {}
    for b in buckets(resp, "families"):
        key = family(str(b["value"])) + "-*"
        fams[key] = fams.get(key, 0) + (b["count"] or 0)

    name_f = agg_field(app, alerts_index, f.alert("name"), s, e)
    tactic_f = agg_field(app, alerts_index, f.alert("tactic"), s, e)
    a_aggs = {"names": {"terms": {"field": name_f, "size": 15}},
              "tactics": {"terms": {"field": tactic_f, "size": 10}},
              "max_score": {"max": {"field": f.alert("severity")}}}
    a_body = build_search(query=q, start_ms=s, end_ms=e, size=0, time_field=tf, tenant_field=f.tenant_field,
                          tenant=app.tenant, aggs=a_aggs)
    a_resp = app.search(alerts_index, a_body)

    out: dict[str, Any] = {
        "entity": value, "kind": kind, "window": {"start": iso(s), "end": iso(e)},
        "events_total": total_of(resp),
        "first_seen": iso((aggs.get("first") or {}).get("value")),
        "last_seen": iso((aggs.get("last") or {}).get("value")),
        "by_index": dict(sorted(fams.items(), key=lambda kv: -kv[1])),
        "alerts": {"total": total_of(a_resp),
                   "max_score": ((a_resp.get("aggregations") or {}).get("max_score") or {}).get("value"),
                   "top_names": buckets(a_resp, "names", name_f), "tactics": buckets(a_resp, "tactics", tactic_f)},
        "related": _related(resp, rel_fields),
        "recent_events": {"untrusted_log_content": hits_of(resp)},
    }
    if kind == "ip":
        out["internal"] = _is_private_ip(value)
    return out


def register(app: App) -> None:
    def make(kind: str, doc: str):
        def tool(value: str, start: str | None = None, end: str | None = None) -> dict[str, Any]:
            return investigate(app, kind, value, start, end)
        tool.__name__ = f"investigate_{kind}"
        tool.__doc__ = doc
        app.tool("entity")(tool)

    make("ip", "Investigate an IP: event volume per data source, first/last seen, alerts and MITRE tactics, "
               "related hosts and users, internal vs external. Default window 7 days.")
    make("host", "Investigate a host: events per source, alerts, related IPs and users, first/last seen. "
                 "Default window 7 days.")
    make("user", "Investigate a user account: events per source, alerts, IPs and hosts used, first/last seen. "
                 "Default window 7 days.")
    make("domain", "Investigate a domain: DNS/HTTP activity, requesting hosts, alerts. Default window 7 days.")
    make("hash", "Investigate a file hash (MD5/SHA1/SHA256): hosts and users where seen, alerts. "
                 "Default window 7 days.")

    @app.tool("entity")
    def entity_timeline(value: str, start: str | None = None, end: str | None = None,
                        size: int | None = None, cursor: list | None = None) -> dict[str, Any]:
        """Chronological events (oldest first) across all indices mentioning an IP, host, user, domain or hash.
        Pass next_cursor back as cursor for the next page."""
        f = app.fields
        kind = detect_kind(value)
        s, e = app.window(start, end)
        n = app.size(size)
        src = sorted({f.time_field, "_index", f.alert("name"), "msg_class", "event_id", "action", "process_name",
                      *f.entity("ip"), *f.entity("host"), *f.entity("user"), *f.entity("domain")})
        body = build_search(query=any_field(entity_fields(app, kind), [value]), start_ms=s, end_ms=e, size=n,
                            time_field=f.time_field, tenant_field=f.tenant_field, tenant=app.tenant,
                            sort_desc=False, source=src, search_after=cursor)
        out = page(app.search(f.index("all"), body), n)
        for d in out["untrusted_log_content"]:
            d["time"] = iso(d.get(f.time_field))
        return {"entity": value, "kind": kind, **out}

    @app.tool("entity")
    def first_last_seen(value: str, days: int = 30) -> dict[str, Any]:
        """When an entity was first and last seen in the last N days (max per profile), and total events."""
        f = app.fields
        kind = detect_kind(value)
        s, e = app.window(f"{max(1, int(days))}d", None)
        body = build_search(query=any_field(entity_fields(app, kind), [value]), start_ms=s, end_ms=e, size=0,
                            time_field=f.time_field, tenant_field=f.tenant_field, tenant=app.tenant,
                            aggs={"first": {"min": {"field": f.time_field}}, "last": {"max": {"field": f.time_field}}})
        resp = app.search(f.index("all"), body)
        aggs = resp.get("aggregations") or {}
        return {"entity": value, "kind": kind, "days": days,
                "events": total_of(resp),
                "first_seen": iso((aggs.get("first") or {}).get("value")),
                "last_seen": iso((aggs.get("last") or {}).get("value"))}
