"""Log search tools (L2). Presets live in fields.yaml so they can be tuned per customer."""

from __future__ import annotations

from typing import Any

from ..app import App, page
from ..guards import build_search, check_index
from ._common import and_all

PRESET_DOCS = {
    "traffic": "network flows (src/dst IP, ports, bytes, duration)",
    "dns": "DNS queries and responses",
    "http": "HTTP/proxy requests (URL, host, method, user agent, status)",
    "auth": "authentication events (Windows 4624/4625/4740/4768/4771/4776, VPN, SSO)",
    "process": "process creation (Windows 4688, Sysmon 1, EDR) with command lines",
    "file": "file create/modify/delete events",
    "email": "email events (sender, recipient, subject, verdict)",
    "cloud_audit": "cloud audit logs (CloudTrail, Azure, Office 365, GCP)",
}


FULL_DOC_MAX = 50


def default_source(app: App) -> list[str]:
    f = app.fields
    names = {f.time_field, f.tenant_field, "tenant_name", "msg_class", "msg_origin.source", "event_id", "action",
             "proto", "srcport", "dstport", "process_name", "process_cmdline", "parent_process_name", "file_name",
             "file_path", "url", "appid_name", "event_name", "outcome", *f.alert_list("name"),
             *f.alert_list("tactic"), *f.alert_list("technique"), *f.alert_list("severity")}
    for kind in ("ip", "user", "host", "domain", "hash"):
        names.update(f.entity(kind))
    return sorted(names)


def run_search(app: App, index: str, query: str | None, start: str | None, end: str | None,
               size: int | None, fields: list[str] | None, cursor: list | None,
               extra_fields: list[str] | None = None) -> dict[str, Any]:
    index = check_index(index)
    s, e = app.window(start, end)
    n = app.size(size)
    if fields == ["*"]:  # full documents on request, but fewer of them
        fields, n = None, min(n, FULL_DOC_MAX)
    else:
        fields = fields or sorted({*default_source(app), *(extra_fields or [])})
    body = build_search(query=query, start_ms=s, end_ms=e, size=n, time_field=app.fields.time_field,
                        tenant_field=app.fields.tenant_field, tenant=app.tenant, source=fields or None,
                        search_after=cursor)
    out = page(app.search(index, body), n)
    out["index"] = index
    out["query"] = query
    return out


def register(app: App) -> None:
    @app.tool("logs")
    def search_logs(query: str | None = None, index: str = "aella-*", start: str | None = None,
                    end: str | None = None, size: int | None = None, fields: list[str] | None = None,
                    cursor: list | None = None) -> dict[str, Any]:
        """Lucene search over any Stellar data index (default all). Example query:
        'event_id:4625 AND srcip_username:admin*'. Returns a compact set of common fields; pass
        fields=[...] for specific fields or fields=["*"] for full documents (max 50). Default window 24h."""
        return run_search(app, index, query, start, end, size, fields, cursor)

    def make(name: str, what: str):
        def tool(query: str | None = None, start: str | None = None, end: str | None = None,
                 size: int | None = None, fields: list[str] | None = None,
                 cursor: list | None = None) -> dict[str, Any]:
            preset = app.fields.preset(name)
            return run_search(app, preset["index"], and_all(preset.get("query"), query), start, end, size,
                              fields, cursor, extra_fields=list(preset.get("fields") or []))
        tool.__name__ = f"search_{name}"
        tool.__doc__ = (f"Search {what}. Optional extra Lucene filter in query. Default window 24h. "
                        f"Returns common fields plus this preset's fields; pass fields=[...] for specific "
                        f"fields or fields=[\"*\"] for full documents (max 50). Preset index/filter/fields "
                        f"are tuned in fields.yaml; results show what was used.")
        app.tool("logs")(tool)

    for preset_name, what in PRESET_DOCS.items():
        make(preset_name, what)
