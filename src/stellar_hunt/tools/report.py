"""Reporting tools."""

from __future__ import annotations

import time
from collections import Counter
from typing import Any

from ..app import App, buckets
from ..client import StellarError
from ..guards import build_search
from ._common import agg_field, case_summary, iso
from .ops import fetch_sensors, sensor_offline_reason, silent
from .triage import CLOSED, OPEN_STATUSES, SLA_HOURS, fetch_cases


def _section(title: str, lines: list[str]) -> str:
    return f"## {title}\n" + ("\n".join(lines) if lines else "_none_") + "\n"


def register(app: App) -> None:
    @app.tool("report")
    def shift_handover(hours: int = 12) -> dict[str, Any]:
        """Shift handover report (Markdown): new and closed cases, open high/critical, SLA at risk,
        offline sensors, silent log sources and top alerts for the last N hours. Open cases are those
        created in the last 7 days; each case section is capped at 500 (noted when hit). Alert figures
        come from aggregations."""
        hours = max(1, min(int(hours), 72))
        now_ms = time.time() * 1000
        since = now_ms - hours * 3_600_000
        now_i = int(now_ms)
        new = [c for c in fetch_cases(app, start_ms=int(since), end_ms=now_i) if (c.get("created_at") or 0) >= since]
        # Stellar stores the close time in `closed` (epoch ms); the window is on modified_at so the
        # API can filter it, then narrowed to cases closed in the window.
        closed = [c for c in fetch_cases(app, start_ms=int(since), end_ms=now_i, field="modified_at",
                                         status="Resolved,Cancelled", sort="modified_at")
                  if (c.get("closed") or c.get("closed_at") or c.get("modified_at") or 0) >= since]
        week_s, _ = app.window("7d", None)
        open_cases = fetch_cases(app, start_ms=week_s, end_ms=now_i, status=OPEN_STATUSES, sort="score")
        open_hi = [c for c in open_cases if str(c.get("status", "")).lower() not in CLOSED
                   and str(c.get("severity", "")).lower() in ("critical", "high")]
        sla = []
        for c in open_cases:
            h = SLA_HOURS.get(str(c.get("severity", "")).lower())
            if h and not c.get("acknowledged") and str(c.get("status", "")).lower() not in CLOSED \
                    and c.get("created_at") and (now_ms - c["created_at"]) / 3_600_000 >= h:
                sla.append(c)

        def line(c: dict) -> str:
            s = case_summary(c)
            who = s.get("assignee_name") or s.get("assignee") or "unassigned"
            return (f"- #{s.get('ticket_id')} [{s.get('severity')}] {s.get('name')} — {s.get('status')}, "
                    f"assignee: {who}, score {s.get('score')}")

        sev = Counter(str(c.get("severity")) for c in new)
        parts = [f"# Shift handover — last {hours}h (generated {iso(now_ms)})\n",
                 _section("Summary", [f"- New cases: {len(new)} ({', '.join(f'{k}: {v}' for k, v in sev.items())})",
                                      f"- Closed/resolved: {len(closed)}",
                                      f"- Open high/critical: {len(open_hi)}",
                                      f"- Past response SLA: {len(sla)}"]),
                 _section("Open high/critical cases", [line(c) for c in open_hi[:20]]),
                 _section("Past response SLA", [line(c) for c in sla[:20]]),
                 _section("New cases", [line(c) for c in new[:20]])]
        notes = []
        if max(len(new), len(closed), len(open_cases)) >= 500:
            notes.append("case figures are capped at 500 cases per section")

        if app.capability_ok("sensors"):
            try:
                off = [(s, r) for s in fetch_sensors(app) if (r := sensor_offline_reason(s, now_ms))]

                def label(s: dict) -> str:
                    # Host names are PII; the sensor id is an opaque identifier and stays as is.
                    name = s.get("hostname") or s.get("name")
                    return app.privacy.mask_as(name, "HOST") if name else f"sensor {s.get('sensor_id') or '?'}"
                parts.append(_section("Offline sensors", [f"- {label(s)}: {r}" for s, r in off]))
            except StellarError as exc:
                notes.append(f"sensor section skipped: {exc.message}")
        if app.capability_ok("data"):
            try:
                sil = silent(app, min(hours, 24), 7)
                parts.append(_section("Silent log sources",
                                      [f"- {r['source']}: silent {r['silent_hours']}h" for r in sil[:20]]))
                f = app.fields
                s_ms, e_ms = app.window(f"{hours}h", None)
                name = agg_field(app, f.index("alerts"), f.alert("name"), s_ms, e_ms)
                body = build_search(query=None, start_ms=s_ms, end_ms=e_ms, size=0, time_field=f.time_field,
                                    tenant_field=f.tenant_field, tenant=app.tenant,
                                    aggs={"n": {"terms": {"field": name, "size": 10}}})
                top = buckets(app.search(f.index("alerts"), body), "n")
                parts.append(_section("Top alerts", [f"- {b['value']}: {b['count']}" for b in top]))
            except StellarError as exc:
                notes.append(f"data lake sections skipped: {exc.message}")
        if notes:
            parts.append(_section("Notes", [f"- {n}" for n in notes]))
        return {"markdown": "\n".join(parts),
                "counts": {"new": len(new), "closed": len(closed), "open_high_critical": len(open_hi),
                           "past_sla": len(sla)}}
