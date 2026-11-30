"""Meta & discovery tools."""

from __future__ import annotations

import json
from collections import Counter
from typing import Any

from ..app import App, buckets, hits_of
from ..capability import probe
from ..client import StellarError
from ..guards import build_search, check_index
from ._common import agg_field, family, safe_id


def register(app: App) -> None:
    @app.tool("meta")
    def health_check(refresh: bool = False) -> dict[str, Any]:
        """Check connectivity, token, effective killswitch mode, and which toolsets this user's
        Stellar role allows. Call this first when anything fails. refresh=True re-probes Stellar
        (newly allowed tools appear after restarting the MCP server)."""
        if refresh:
            app.caps = probe(app.client, app.fields.time_field)
        mode, source = app.mode.effective()
        return {
            "profile": app.profile.name, "host": app.profile.host,
            "mode": mode, "mode_source": source, "pii_masking": app.profile.pii_mode,
            "tenant_lock": app.tenant,
            "capabilities": {k: v.to_dict() for k, v in app.caps.items()},
            "tools_registered": len(app.registered), "tools_unavailable": app.skipped,
        }

    @app.tool("meta")
    def get_mode() -> dict[str, str]:
        """Show the effective read/write mode and which source set it (env, file or team URL)."""
        mode, source = app.mode.effective()
        return {"mode": mode, "source": source,
                "note": "Write tools only exist in 'update' mode. The strictest source wins."}

    @app.tool("meta", requires="tenants")
    def list_tenants() -> dict[str, Any]:
        """List tenants your Stellar account can access (cust_id is the tenant id used by other tools)."""
        data = app.tenant_rows((app.client.get("/connect/api/v1/tenants") or {}).get("data"))
        return {"count": len(data), "tenants": data}

    @app.tool("meta", requires="tenants")
    def get_tenant(tenant_id: str) -> dict[str, Any]:
        """Get one tenant's details by cust_id."""
        tenant_id = safe_id(tenant_id, "tenant_id")
        if app.tenant and tenant_id != app.tenant:
            raise StellarError(403, "/connect/api/v1/tenants", "profile is locked to another tenant")
        return app.client.get(f"/connect/api/v1/tenants/{tenant_id}") or {}

    @app.tool("meta", requires="tenants")
    def list_tenant_groups() -> dict[str, Any]:
        """List tenant groups (partner / MSSP groupings of tenants)."""
        data = (app.client.get("/connect/api/v1/tenant_groups") or {}).get("data") or []
        if app.tenant:
            # Groups list other tenants; under a tenant lock only groups that contain it are shown.
            # Member lists name other tenants, so only scalar fields (group id/name) are returned.
            data = [{k: v for k, v in g.items() if not isinstance(v, list | dict)}
                    for g in data if isinstance(g, dict) and app.tenant in json.dumps(g, default=str)]
        return {"count": len(data), "groups": data}

    @app.tool("meta", requires="data")
    def list_indices(days: int = 1) -> dict[str, Any]:
        """List data index families in the Stellar data lake with document counts over the last N days.
        Use the family pattern (e.g. aella-wineventlog-*) as the index for search tools."""
        start, end = app.window(f"{max(1, int(days))}d", None)
        body = build_search(query=None, start_ms=start, end_ms=end, size=0, time_field=app.fields.time_field,
                            tenant_field=app.fields.tenant_field, tenant=app.tenant,
                            aggs={"idx": {"terms": {"field": "_index", "size": 500}}})
        fam: Counter[str] = Counter()
        for b in buckets(app.search("aella-*", body), "idx"):
            fam[family(str(b["value"])) + "-*"] += b["count"] or 0
        return {"days": days, "families": [{"index": k, "docs": v} for k, v in fam.most_common()]}

    @app.tool("meta", requires="data")
    def describe_fields(index: str = "aella-ser-*", sample: int = 20, start: str | None = None) -> dict[str, Any]:
        """Show which fields exist in an index (sampled from recent documents) with type and how often
        they appear. Use this before writing queries so field names are not guessed."""
        index = check_index(index)
        s, e = app.window(start or "24h", None)
        body = build_search(query=None, start_ms=s, end_ms=e, size=max(1, min(int(sample), 100)),
                            time_field=app.fields.time_field, tenant_field=app.fields.tenant_field,
                            tenant=app.tenant)
        docs = hits_of(app.search(index, body))
        seen: Counter[str] = Counter()
        types: dict[str, str] = {}

        def walk(obj: Any, prefix: str = "") -> None:
            for k, v in obj.items():
                path = f"{prefix}.{k}" if prefix else k
                if isinstance(v, dict):
                    walk(v, path)
                else:
                    seen[path] += 1
                    types.setdefault(path, type(v).__name__)
        for d in docs:
            walk(d)
        fields = [{"field": f, "type": types[f], "present_in": n} for f, n in sorted(seen.items())]
        return {"index": index, "sampled_docs": len(docs), "field_count": len(fields), "fields": fields}

    @app.tool("meta", requires="data")
    def field_values(index: str, field: str, query: str | None = None, start: str | None = None,
                     end: str | None = None, size: int = 20) -> dict[str, Any]:
        """Top values of a field (most frequent first) — useful to discover valid values before filtering."""
        index = check_index(index)
        s, e = app.window(start, end)
        f = agg_field(app, index, field, s, e)
        body = build_search(query=query, start_ms=s, end_ms=e, size=0, time_field=app.fields.time_field,
                            tenant_field=app.fields.tenant_field, tenant=app.tenant,
                            aggs={"v": {"terms": {"field": f, "size": max(1, min(int(size), 500))}}})
        return {"index": index, "field": f, "values": buckets(app.search(index, body), "v", f)}
