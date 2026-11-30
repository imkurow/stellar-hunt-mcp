"""Case triage tools (L1)."""

from __future__ import annotations

import time
from collections import Counter
from typing import Any

from ..app import App
from ..client import StellarError
from ._common import case_summary, safe_id

CASES = "/connect/api/v1/cases"
FETCH_CAP = 500
CLOSED = {"resolved", "closed", "cancelled", "canceled"}
SLA_HOURS = {"critical": 1, "high": 4, "medium": 24, "low": 72}


def fetch_cases(app: App, *, tenant: str | None = None, min_score: int | None = None,
                tags: str | None = None, limit: int = FETCH_CAP, sort: str = "created_at") -> list[dict]:
    params: dict[str, Any] = {"limit": max(1, min(limit, FETCH_CAP)), "sort": sort, "order": "desc"}
    tenant = app.tenant or tenant
    if tenant:
        params["tenantid"] = tenant
    if min_score is not None:
        params["min_score"] = min_score
    if tags:
        params["tags"] = tags
    data = (app.client.get(CASES, params=params) or {}).get("data") or {}
    return app.tenant_rows(data.get("cases"), tenant)


def _match(c: dict, *, status=None, severity=None, assignee=None, start_ms=None, end_ms=None,
           search=None) -> bool:
    if status and str(c.get("status", "")).lower() not in {s.strip().lower() for s in status.split(",")}:
        return False
    if severity and str(c.get("severity", "")).lower() not in {s.strip().lower() for s in severity.split(",")}:
        return False
    if assignee is not None and str(c.get("assignee") or "").lower() != assignee.lower():
        return False
    created = c.get("created_at") or 0
    if start_ms and created < start_ms or end_ms and created > end_ms:
        return False
    if search and search.lower() not in str(c.get("name", "")).lower():
        return False
    return True


def _check_tenant(app: App, case: dict[str, Any]) -> dict[str, Any]:
    if not app.in_tenant(case):
        raise StellarError(403, CASES, "case is outside this profile's tenant lock")
    return case


def resolve_case(app: App, case_id: str) -> dict[str, Any]:
    case_id = safe_id(case_id, "case_id")
    if case_id.isdigit():
        for params in ({"ticket_id": case_id, "limit": 10}, {"limit": FETCH_CAP, "sort": "created_at",
                                                            "order": "desc"}):
            if app.tenant:
                params["tenantid"] = app.tenant
            cases = ((app.client.get(CASES, params=params) or {}).get("data") or {}).get("cases") or []
            for c in cases:
                if str(c.get("ticket_id")) == case_id:
                    return _check_tenant(app, c)
        raise StellarError(404, CASES, f"case with ticket_id {case_id} not found in the latest {FETCH_CAP}")
    resp = app.client.get(f"{CASES}/{case_id}") or {}
    case = resp.get("data", resp) if isinstance(resp, dict) else resp
    if not isinstance(case, dict):
        raise StellarError(502, CASES, "unexpected case response shape")
    return _check_tenant(app, case)


def register(app: App) -> None:
    @app.tool("triage")
    def list_cases(status: str | None = None, severity: str | None = None, assignee: str | None = None,
                   min_score: int | None = None, tags: str | None = None, tenant: str | None = None,
                   search: str | None = None, start: str | None = None, end: str | None = None,
                   limit: int = 25) -> dict[str, Any]:
        """List Stellar cases, newest first. Filters: status/severity (comma lists, e.g. 'New,In Progress'
        / 'Critical,High'), assignee (use '' for unassigned), min_score, tags, tenant (cust_id), search
        (in case name), time window on created_at (default last 24h, e.g. start='7d')."""
        s, e = app.window(start, end)
        fetched = fetch_cases(app, tenant=tenant, min_score=min_score, tags=tags)
        rows = [c for c in fetched if _match(c, status=status, severity=severity, assignee=assignee,
                                              start_ms=s, end_ms=e, search=search)]
        limit = max(1, min(int(limit), 200))
        out = {"total_matching": len(rows), "returned": min(limit, len(rows)),
               "truncated": len(rows) > limit, "cases": [case_summary(c) for c in rows[:limit]]}
        if len(fetched) >= FETCH_CAP:
            out["note"] = f"filters applied to the latest {FETCH_CAP} cases; older cases may be missing"
        return out

    @app.tool("triage")
    def get_case(case_id: str) -> dict[str, Any]:
        """Full details of one case by ticket number (e.g. '42') or record _id."""
        return {"case": resolve_case(app, case_id)}

    @app.tool("triage")
    def get_case_observables(case_id: str) -> dict[str, Any]:
        """Observables (IPs, users, hosts, hashes, domains) of a case, by ticket number or _id."""
        c = resolve_case(app, case_id)
        obs = app.client.get(f"{CASES}/{c['_id']}/observables") or {}
        return {"ticket_id": c.get("ticket_id"), "_id": c.get("_id"), "observables": obs.get("data", obs)}

    @app.tool("triage")
    def my_queue(limit: int = 25) -> dict[str, Any]:
        """Open cases assigned to me plus unassigned open cases, highest score first."""
        me = app.identity()
        limit = max(1, min(int(limit), 200))
        fetched = fetch_cases(app, sort="score")
        cases = [c for c in fetched if str(c.get("status", "")).lower() not in CLOSED]
        cases.sort(key=lambda c: -(c.get("score") or 0) if isinstance(c.get("score"), int | float) else 0)
        mine = [case_summary(c) for c in cases if me and str(c.get("assignee") or "").lower() == me.lower()]
        unassigned = [case_summary(c) for c in cases if not c.get("assignee")]
        out: dict[str, Any] = {"me": me, "mine": mine[:limit], "unassigned": unassigned[:limit],
                               "mine_total": len(mine), "unassigned_total": len(unassigned)}
        notes = []
        if not me:
            notes.append("set STELLAR_USERNAME in your profile so 'mine' can be computed")
        if len(fetched) >= FETCH_CAP:
            notes.append(f"computed from the {FETCH_CAP} highest-score cases only")
        if notes:
            out["note"] = "; ".join(notes)
        return out

    @app.tool("triage")
    def sla_at_risk(limit: int = 25, critical_h: float = 1, high_h: float = 4, medium_h: float = 24,
                    low_h: float = 72) -> dict[str, Any]:
        """Open, unacknowledged cases near or past their response SLA (hours per severity are adjustable)."""
        sla = {"critical": critical_h, "high": high_h, "medium": medium_h, "low": low_h}
        now = time.time() * 1000
        rows = []
        limit = max(1, min(int(limit), 200))
        fetched = fetch_cases(app)
        for c in fetched:
            if str(c.get("status", "")).lower() in CLOSED or c.get("acknowledged"):
                continue
            hours = sla.get(str(c.get("severity", "")).lower())
            if not hours or not c.get("created_at"):
                continue
            age = (now - c["created_at"]) / 3_600_000
            if age >= hours * 0.75:
                rows.append({**case_summary(c), "age_hours": round(age, 1), "sla_hours": hours,
                             "breached": age >= hours})
        rows.sort(key=lambda r: (not r["breached"], -r["age_hours"]))
        out: dict[str, Any] = {"count": len(rows), "returned": min(len(rows), limit), "cases": rows[:limit]}
        if len(fetched) >= FETCH_CAP:
            out["note"] = f"checked the latest {FETCH_CAP} cases only; older open cases may also be at risk"
        return out

    @app.tool("triage")
    def case_stats(start: str | None = None, end: str | None = None, tenant: str | None = None) -> dict[str, Any]:
        """Case counts by status, severity, tenant and assignee for a created_at window (default 24h)."""
        s, e = app.window(start, end)
        fetched = fetch_cases(app, tenant=tenant)
        rows = [c for c in fetched if _match(c, start_ms=s, end_ms=e)]
        out: dict[str, Any] = {"total": len(rows)}
        for key in ("status", "severity", "cust_id", "assignee"):
            out[f"by_{key}"] = dict(Counter(str(c.get(key) or "(none)") for c in rows).most_common())
        if len(fetched) >= FETCH_CAP:
            out["note"] = f"computed from the latest {FETCH_CAP} cases only"
        return out
