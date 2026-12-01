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
PAGE = 500
CLOSED = {"resolved", "closed", "cancelled", "canceled"}
OPEN_STATUSES = "New,In Progress"
SLA_HOURS = {"critical": 1, "high": 4, "medium": 24, "low": 72}
_CANON = {"new": "New", "in progress": "In Progress", "resolved": "Resolved", "cancelled": "Cancelled",
          "canceled": "Cancelled", "closed": "Closed"}


def fetch_cases(app: App, *, start_ms: int, end_ms: int, field: str = "created_at", status: str | None = None,
                tenant: str | None = None, min_score: int | None = None, tags: str | None = None,
                sort: str = "created_at", cap: int = FETCH_CAP) -> list[dict]:
    """Cases whose ``field`` (created_at or modified_at) falls in [start_ms, end_ms], newest first.
    Without a FROM~/TO~ range the cases API returns only a small recent slice, so a window is required.
    ``status`` is a comma list filtered server side; pages of 500 up to ``cap``."""
    params: dict[str, Any] = {f"FROM~{field}": int(start_ms), f"TO~{field}": int(end_ms), "sort": sort,
                              "order": "desc"}
    tenant = app.tenant or tenant
    if tenant:
        params["tenantid"] = tenant
    if status:
        # The API matches status case-sensitively ('New', 'In Progress').
        params["status"] = ",".join(_CANON.get(x.strip().lower(), x.strip()) for x in status.split(",") if x.strip())
    if min_score is not None:
        params["min_score"] = min_score
    if tags:
        params["tags"] = tags
    rows: list[dict] = []
    while len(rows) < cap:
        n = min(PAGE, cap - len(rows))
        data = (app.client.get(CASES, params={**params, "limit": n, "skip": len(rows)}) or {}).get("data") or {}
        batch = data.get("cases") or []
        rows.extend(batch)
        total = data.get("total")
        if len(batch) < n or (isinstance(total, int) and len(rows) >= total):
            break
    return app.tenant_rows(rows, tenant)


def _assignee_aliases(app: App, assignee: str | None) -> set[str] | None:
    if not assignee:
        return None
    from .team import user_aliases  # local import: team imports this module
    return user_aliases(app, assignee)


def _match(c: dict, *, status=None, severity=None, assignee=None, aliases=None, start_ms=None, end_ms=None,
           search=None) -> bool:
    if status and str(c.get("status", "")).lower() not in {s.strip().lower() for s in status.split(",")}:
        return False
    if severity and str(c.get("severity", "")).lower() not in {s.strip().lower() for s in severity.split(",")}:
        return False
    if assignee == "" and c.get("assignee"):
        return False
    if assignee and not (str(c.get("assignee") or "").lower() in (aliases or {assignee.lower()})
                         or str(c.get("assignee_name") or "").lower() in (aliases or {assignee.lower()})):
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
        s, e = app.window(f"{app.profile.max_days}d", None)
        for params in ({"ticket_id": case_id, "limit": 10, "FROM~created_at": s, "TO~created_at": e},
                       {"limit": FETCH_CAP, "sort": "created_at", "order": "desc",
                        "FROM~created_at": s, "TO~created_at": e}):
            if app.tenant:
                params["tenantid"] = app.tenant
            cases = ((app.client.get(CASES, params=params) or {}).get("data") or {}).get("cases") or []
            for c in cases:
                if str(c.get("ticket_id")) == case_id:
                    return _check_tenant(app, c)
        raise StellarError(404, CASES, f"case with ticket_id {case_id} not found in the last "
                                       f"{app.profile.max_days} days")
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
        (in case name), time window on created_at (default last 24h, e.g. start='7d'). assignee accepts
        an email, login name, display name or user_id."""
        s, e = app.window(start, end)
        fetched = fetch_cases(app, start_ms=s, end_ms=e, status=status, tenant=tenant, min_score=min_score,
                              tags=tags)
        aliases = _assignee_aliases(app, assignee)
        rows = [c for c in fetched if _match(c, status=status, severity=severity, assignee=assignee,
                                              aliases=aliases, start_ms=s, end_ms=e, search=search)]
        limit = max(1, min(int(limit), 200))
        out = {"total_matching": len(rows), "returned": min(limit, len(rows)),
               "truncated": len(rows) > limit, "cases": [case_summary(c) for c in rows[:limit]]}
        if len(fetched) >= FETCH_CAP:
            out["note"] = (f"filters applied to the latest {FETCH_CAP} cases in the window; "
                           "narrow the window or add status/min_score")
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
        """Open cases assigned to me plus unassigned open cases (created in the last 7 days), highest
        score first."""
        me = app.identity()
        limit = max(1, min(int(limit), 200))
        s, e = app.window("7d", None)
        fetched = fetch_cases(app, start_ms=s, end_ms=e, status=OPEN_STATUSES, sort="score")
        cases = [c for c in fetched if str(c.get("status", "")).lower() not in CLOSED]
        cases.sort(key=lambda c: -(c.get("score") or 0) if isinstance(c.get("score"), int | float) else 0)
        aliases = _assignee_aliases(app, me) or set()
        mine = [case_summary(c) for c in cases if me and _match(c, assignee=me, aliases=aliases)]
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
                    low_h: float = 72, start: str | None = None) -> dict[str, Any]:
        """Open, unacknowledged cases near or past their response SLA (hours per severity are adjustable).
        Looks at cases created in the window (default 7d)."""
        sla = {"critical": critical_h, "high": high_h, "medium": medium_h, "low": low_h}
        now = time.time() * 1000
        rows = []
        limit = max(1, min(int(limit), 200))
        s, e = app.window(start or "7d", None)
        fetched = fetch_cases(app, start_ms=s, end_ms=e, status=OPEN_STATUSES)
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
        fetched = fetch_cases(app, start_ms=s, end_ms=e, tenant=tenant, cap=2000)
        rows = [c for c in fetched if _match(c, start_ms=s, end_ms=e)]
        out: dict[str, Any] = {"total": len(rows)}
        for key in ("status", "severity", "cust_id"):
            out[f"by_{key}"] = dict(Counter(str(c.get(key) or "(none)") for c in rows).most_common())
        out["by_assignee"] = dict(Counter(str(c.get("assignee_name") or c.get("assignee") or "(none)")
                                          for c in rows).most_common())
        if len(fetched) >= 2000:
            out["note"] = "computed from the latest 2000 cases in the window only"
        return out
