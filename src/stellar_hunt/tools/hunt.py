"""Threat hunting tools (L3)."""

from __future__ import annotations

from typing import Any

from ..app import App, buckets, page, total_of
from ..guards import MAX_BUCKETS, GuardError, build_search, cap_aggs, check_index, enforce_time_filter
from ._common import agg_field, any_field, detect_kind, iso
from .logs import run_search

INTERVAL_MS = {"m": 60_000, "h": 3_600_000, "d": 86_400_000}
MAX_IOCS = 5000
IOC_BATCH = 100


def _interval_ms(interval: str) -> int:
    try:
        return int(interval[:-1]) * INTERVAL_MS[interval[-1]]
    except (KeyError, ValueError, IndexError) as exc:
        raise GuardError("interval must look like 5m, 1h or 1d") from exc


def _mask_agg_keys(app: App, resp_aggs: dict, req_aggs: dict) -> dict:
    """Mask bucket keys of raw aggregations using the PII category of the aggregated field."""
    out = {}
    for name, value in resp_aggs.items():
        spec = req_aggs.get(name) or {}
        field = next((b.get("field") for t, b in spec.items() if isinstance(b, dict) and "field" in b), None)
        sub = spec.get("aggs") or {}
        if isinstance(value, dict) and isinstance(value.get("buckets"), list):
            new_buckets = []
            for b in value["buckets"]:
                nb = dict(b)
                if "key" in nb:
                    nb["key"] = app.privacy.mask_value(nb["key"], field)
                nb.pop("key_as_string", None) if isinstance(nb.get("key"), str) else None
                nb.update(_mask_agg_keys(app, {k: v for k, v in b.items() if k in sub}, sub))
                new_buckets.append(nb)
            value = {**value, "buckets": new_buckets}
        out[name] = value
    return out


def register(app: App) -> None:
    f = app.fields

    def bounded(index: str, query: str | None, start: str | None, end: str | None, aggs: dict) -> dict:
        s, e = app.window(start, end)
        body = build_search(query=query, start_ms=s, end_ms=e, size=0, time_field=f.time_field,
                            tenant_field=f.tenant_field, tenant=app.tenant, aggs=aggs)
        return app.search(index, body)

    @app.tool("hunt")
    def lucene_query(index: str, query: str, start: str | None = None, end: str | None = None,
                     size: int | None = None, fields: list[str] | None = None,
                     cursor: list | None = None) -> dict[str, Any]:
        """Run a Lucene query against an index pattern (e.g. aella-wineventlog-*). Always time-bounded
        (default 24h, max per profile). Use describe_fields first to get real field names."""
        return run_search(app, index, query, start, end, size, fields, cursor)

    @app.tool("hunt")
    def raw_query(index: str, body: dict, start: str | None = None, end: str | None = None) -> dict[str, Any]:
        """Run a full Elasticsearch DSL body (query + aggs) against an index. The server always adds a time
        filter (default 24h), tenant lock, size cap and timeout; scripts are rejected."""
        index = check_index(index)
        s, e = app.window(start, end)
        body = dict(body or {})
        if body.pop("from", 0):
            raise GuardError("'from' paging is not allowed; use search_after via next_cursor")
        body["size"] = app.size(body.get("size"))
        aggs_in = body.pop("aggregations", None) or body.pop("aggs", None)
        if aggs_in:
            body["aggs"] = cap_aggs(aggs_in, e - s)
        safe = enforce_time_filter(body, s, e, f.time_field, f.tenant_field, app.tenant)
        resp = app.search(index, safe)
        out = page(resp, safe["size"])
        if resp.get("aggregations"):
            out["aggregations"] = _mask_agg_keys(app, resp["aggregations"], safe.get("aggs") or {})
        return out

    @app.tool("hunt")
    def aggregate(index: str, field: str, agg: str = "terms", query: str | None = None, start: str | None = None,
                  end: str | None = None, size: int = 20, interval: str = "1h") -> dict[str, Any]:
        """Aggregate a field without writing DSL. agg: terms (top values), date_histogram (event count over
        time; use interval like 5m/1h/1d), cardinality (distinct count), stats (min/max/avg/sum),
        percentiles."""
        index = check_index(index)
        s, e = app.window(start, end)
        label = field
        if agg == "terms":
            label = agg_field(app, index, field, s, e)
            spec = {"terms": {"field": label, "size": max(1, min(int(size), 500))}}
        elif agg == "date_histogram":
            step = _interval_ms(interval)
            if (e - s) / step > MAX_BUCKETS:
                raise GuardError(f"too many buckets; use a larger interval than {interval}")
            spec = {"date_histogram": {"field": field if field else f.time_field, "fixed_interval": interval,
                                       "min_doc_count": 0}}
        elif agg == "cardinality":
            spec = {"cardinality": {"field": agg_field(app, index, field, s, e)}}
        elif agg in ("stats", "percentiles"):
            spec = {agg: {"field": field}}
        else:
            raise GuardError("agg must be one of terms, date_histogram, cardinality, stats, percentiles")
        resp = bounded(index, query, start, end, {"a": spec})
        a = (resp.get("aggregations") or {}).get("a") or {}
        result: Any = buckets(resp, "a", label if agg == "terms" else None) if "buckets" in a else a
        return {"index": index, "field": field, "agg": agg, "matched": total_of(resp), "result": result}

    @app.tool("hunt")
    def stack_count(index: str, field: str, by: str, query: str | None = None, start: str | None = None,
                    end: str | None = None, size: int = 50) -> dict[str, Any]:
        """Stack counting: for each value of `field`, how many events and how many distinct `by` values
        (e.g. field=process_name, by=srcip_host shows processes running on few hosts)."""
        index = check_index(index)
        s, e = app.window(start, end)
        fld, byf = agg_field(app, index, field, s, e), agg_field(app, index, by, s, e)
        aggs = {"v": {"terms": {"field": fld, "size": max(1, min(int(size), 500))},
                      "aggs": {"distinct_by": {"cardinality": {"field": byf}},
                               "top_by": {"terms": {"field": byf, "size": 5}}}}}
        rows = buckets(bounded(index, query, start, end, aggs), "v", fld, {"top_by": byf})
        rows.sort(key=lambda r: (r.get("distinct_by") or 0, r.get("count") or 0))
        return {"index": index, "field": fld, "by": byf, "rows": rows,
                "note": "sorted by fewest distinct 'by' values first (rarest spread)"}

    @app.tool("hunt")
    def rare_values(index: str, field: str, query: str | None = None, start: str | None = None,
                    end: str | None = None, size: int = 20) -> dict[str, Any]:
        """Least frequent values of a field in the window (e.g. rare processes, user agents, domains).
        Counts are approximate on very large datasets."""
        index = check_index(index)
        s, e = app.window(start or "7d", end)
        fld = agg_field(app, index, field, s, e)
        aggs = {"v": {"terms": {"field": fld, "size": max(1, min(int(size), 500)), "order": {"_count": "asc"}},
                      "aggs": {"first": {"min": {"field": f.time_field}}, "last": {"max": {"field": f.time_field}}}}}
        rows = buckets(bounded(index, query, start or "7d", end, aggs), "v", fld)
        for r in rows:
            r["first"], r["last"] = iso(r.get("first")), iso(r.get("last"))
        return {"index": index, "field": fld, "rows": rows}

    @app.tool("hunt")
    def ioc_sweep(iocs: list[str], days: int = 30, index: str = "aella-*") -> dict[str, Any]:
        """Sweep a list of IOCs (IPs, domains, hashes, users, hosts) across the data lake for the last N days.
        Returns hit count and first/last seen per IOC. Up to 5000 IOCs."""
        index = check_index(index)
        clean = list(dict.fromkeys(i.strip() for i in iocs if i and i.strip()))
        if len(clean) > MAX_IOCS:
            raise GuardError(f"at most {MAX_IOCS} IOCs per sweep")
        s, e = app.window(f"{max(1, int(days))}d", None)
        results: dict[str, dict] = {}
        for i in range(0, len(clean), IOC_BATCH):
            batch = clean[i:i + IOC_BATCH]
            filters = {}
            for n, ioc in enumerate(batch):
                kind = detect_kind(ioc)
                flds = f.entity(kind) if kind != "host_or_user" else f.entity("host") + f.entity("user")
                filters[str(n)] = {"query_string": {"query": any_field(flds, [ioc])}}
            aggs = {"ioc": {"filters": {"filters": filters},
                            "aggs": {"first": {"min": {"field": f.time_field}},
                                     "last": {"max": {"field": f.time_field}},
                                     "idx": {"terms": {"field": "_index", "size": 5}}}}}
            body = build_search(query=None, start_ms=s, end_ms=e, size=0, time_field=f.time_field,
                                tenant_field=f.tenant_field, tenant=app.tenant, aggs=aggs)
            bk = ((app.search(index, body).get("aggregations") or {}).get("ioc") or {}).get("buckets") or {}
            for n, ioc in enumerate(batch):
                b = bk.get(str(n)) or {}
                results[ioc] = {"hits": b.get("doc_count", 0), "kind": detect_kind(ioc),
                                "first_seen": iso((b.get("first") or {}).get("value")),
                                "last_seen": iso((b.get("last") or {}).get("value")),
                                "indices": [x.get("key") for x in (b.get("idx") or {}).get("buckets") or []]}
        hits = {k: v for k, v in results.items() if v["hits"]}
        return {"swept": len(clean), "days": days, "with_hits": len(hits), "hits": hits,
                "no_hits": [k for k, v in results.items() if not v["hits"]][:200]}

    @app.tool("hunt", requires="queries")
    def list_saved_queries() -> dict[str, Any]:
        """Saved queries defined in Stellar (name, conditions) — reuse them as hunting starting points."""
        data = (app.client.get("/connect/api/v1/queries") or {}).get("data") or []
        return {"count": len(data), "queries": data}
