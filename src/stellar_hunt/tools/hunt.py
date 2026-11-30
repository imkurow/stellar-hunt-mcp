"""Threat hunting tools (L3)."""

from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlsplit

from ..app import App, buckets, page, total_of
from ..guards import MAX_BUCKETS, GuardError, build_search, cap_aggs, check_index, enforce_time_filter
from ._common import agg_field, any_field, detect_kind, family, iso
from .entity import entity_fields
from .logs import run_search

INTERVAL_MS = {"m": 60_000, "h": 3_600_000, "d": 86_400_000}
MAX_IOCS = 1000
IOC_BATCH = 200
_REFANG = [(re.compile(r"^hxxp", re.I), "http"), (re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]", re.I), "."),
           (re.compile(r"\[:\]"), ":"), (re.compile(r"\[@\]|\[at\]", re.I), "@")]


def normalize_ioc(raw: str) -> tuple[str, str]:
    """Refang and reduce an IOC to something the entity fields hold. Returns (value, kind):
    URLs -> host, ip:port -> ip, CIDR stays a range on IP fields."""
    v = raw.strip().strip("\"'<>")
    for rx, rep in _REFANG:
        v = rx.sub(rep, v)
    if "://" in v:
        v = urlsplit(v).hostname or v
    elif re.fullmatch(r"[\w.-]+\.[A-Za-z]{2,63}/\S*", v):      # domain.tld/path without a scheme
        v = v.split("/", 1)[0]
    m = re.fullmatch(r"(\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}", v) or re.fullmatch(r"\[([0-9A-Fa-f:]+)\]:\d{1,5}", v)
    if m:
        v = m.group(1)
    try:
        net = ipaddress.ip_network(v, strict=False)
        if "/" in v:
            return str(net), "cidr"
    except ValueError:
        pass
    return v.rstrip("."), detect_kind(v.rstrip("."))


def _interval_ms(interval: str) -> int:
    try:
        n = int(interval[:-1])
        step = n * INTERVAL_MS[interval[-1]]
    except (KeyError, ValueError, IndexError, TypeError) as exc:
        raise GuardError("interval must look like 5m, 1h or 1d") from exc
    if n <= 0:
        raise GuardError("interval must be positive")
    return step


def _mask_agg_keys(app: App, resp_aggs: dict, req_aggs: dict) -> dict:
    """Mask bucket keys of raw aggregations using the PII category of the aggregated field.
    Composite keys are dicts: each part is masked with its own source field."""
    out = {}
    for name, value in resp_aggs.items():
        spec = req_aggs.get(name) or {}
        field = next((b.get("field") for t, b in spec.items() if isinstance(b, dict) and "field" in b), None)
        parts: dict[str, str | None] = {}
        for src in (spec.get("composite") or {}).get("sources") or []:
            for part, body in (src.items() if isinstance(src, dict) else []):
                inner = next(iter(body.values()), {}) if isinstance(body, dict) else {}
                parts[part] = inner.get("field") if isinstance(inner, dict) else None
        sub = spec.get("aggs") or spec.get("aggregations") or {}

        def mask_key(key: Any, parts: dict = parts, field: str | None = field) -> Any:
            if isinstance(key, dict):
                return {k: app.privacy.mask_value(v, parts.get(k)) for k, v in key.items()}
            return app.privacy.mask_value(key, field)
        if isinstance(value, dict) and isinstance(value.get("buckets"), list):
            new_buckets = []
            for b in value["buckets"]:
                nb = dict(b)
                if "key" in nb:
                    nb["key"] = mask_key(nb["key"])
                if not isinstance(nb.get("key"), int | float):
                    nb.pop("key_as_string", None)
                nb.update(_mask_agg_keys(app, {k: v for k, v in b.items() if k in sub}, sub))
                new_buckets.append(nb)
            value = {**value, "buckets": new_buckets}
            if isinstance(value.get("after_key"), dict):
                value["after_key"] = mask_key(value["after_key"])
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
            body["aggs"] = cap_aggs(aggs_in, e - s, (s, e))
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
                                       "min_doc_count": 0, "hard_bounds": {"min": s, "max": e}}}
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
        # Least frequent values first: the rare tail is what stack counting is after.
        aggs = {"v": {"terms": {"field": fld, "size": max(1, min(int(size), 500)), "order": {"_count": "asc"}},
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
        """Sweep a list of IOCs across the data lake for the last N days: IPs, CIDR ranges, domains, URLs
        (matched by host), hashes, users, hosts and emails. Defanged input (hxxp, [.]) is accepted.
        Returns hit count, first/last seen and indices per IOC. Up to 1000 IOCs."""
        index = check_index(index)
        clean = list(dict.fromkeys(i.strip() for i in iocs if isinstance(i, str) and i.strip()))
        if len(clean) > MAX_IOCS:
            raise GuardError(f"at most {MAX_IOCS} IOCs per sweep; split the list")
        norm = {ioc: normalize_ioc(ioc) for ioc in clean}
        s, e = app.window(f"{max(1, int(days))}d", None)
        results: dict[str, dict] = {}
        for i in range(0, len(clean), IOC_BATCH):
            batch = clean[i:i + IOC_BATCH]
            filters = {}
            for n, ioc in enumerate(batch):
                value, kind = norm[ioc]
                flds = f.entity("ip") if kind == "cidr" else entity_fields(app, kind)
                filters[str(n)] = {"query_string": {"query": any_field(flds, [value])}}
            aggs = {"ioc": {"filters": {"filters": filters},
                            "aggs": {"first": {"min": {"field": f.time_field}},
                                     "last": {"max": {"field": f.time_field}},
                                     "idx": {"terms": {"field": "_index", "size": 5}}}}}
            body = build_search(query=None, start_ms=s, end_ms=e, size=0, time_field=f.time_field,
                                tenant_field=f.tenant_field, tenant=app.tenant, aggs=aggs)
            bk = ((app.search(index, body).get("aggregations") or {}).get("ioc") or {}).get("buckets") or {}
            for n, ioc in enumerate(batch):
                b = bk.get(str(n)) or {}
                value, kind = norm[ioc]
                row = {"hits": b.get("doc_count", 0), "kind": kind,
                       "first_seen": iso((b.get("first") or {}).get("value")),
                       "last_seen": iso((b.get("last") or {}).get("value")),
                       "indices": sorted({family(str(x.get("key"))) + "-*"
                                          for x in (b.get("idx") or {}).get("buckets") or []})}
                if value != ioc:
                    row["matched_as"] = value
                results[ioc] = row
        hits = {k: v for k, v in results.items() if v["hits"]}
        misses = [k for k, v in results.items() if not v["hits"]]
        return {"swept": len(clean), "days": days, "with_hits": len(hits), "hits": hits,
                "no_hits": misses[:200], "no_hits_total": len(misses)}

    @app.tool("hunt", requires="queries")
    def list_saved_queries() -> dict[str, Any]:
        """Saved queries defined in Stellar (name, conditions) — reuse them as hunting starting points."""
        data = (app.client.get("/connect/api/v1/queries") or {}).get("data") or []
        if app.tenant:
            data = app.tenant_rows(data)
        return {"count": len(data), "queries": data}
