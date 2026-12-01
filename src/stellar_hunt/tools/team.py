"""SOC team tools: platform users and per-analyst activity (who changed what, how often).

Where Stellar records analyst actions:
- Alert status changes (bulk or single) are in the user activity log, ``GET /connect/api/v1/user_activities``:
  Module "Event Action", Activity "Status changed to <status>", the actor in ``Email`` and the number of
  alerts changed in ``Data.action_details.selected``. The log also holds logins, exports and API calls.
- Case changes (status, assignee, resolution, comments, responses) are only in the per-case history,
  ``GET /connect/api/v1/cases/{id}/activities``, with the actor as a user_id.
"""

from __future__ import annotations

import contextvars
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from ..app import App
from ..client import StellarError
from ._common import iso
from .triage import fetch_cases

USERS = "/connect/api/v1/users"
ACTIVITIES = "/connect/api/v1/user_activities"
CASES = "/connect/api/v1/cases"
ACTIVITY_PAGE = 1000
MAX_ACTIVITY_PAGES = 20          # 20k log rows per call
ACTIVITY_WORKERS = 3
CASE_SCAN_CAP = 3000             # cases modified in the window that are scanned for human changes
MAX_CASE_HISTORY = 100           # per-case history requests per call
SYSTEM_ACTORS = {"", "system", "none"}
WORKED_STATUSES = "In Progress,Resolved,Cancelled"
STATUS_PREFIX = "Status changed to "
_DIR_TTL_S = 300


def _rows(resp: Any, *keys: str) -> list[dict]:
    data = resp.get("data", resp) if isinstance(resp, dict) else resp
    if isinstance(data, dict):
        for k in keys:
            if isinstance(data.get(k), list):
                return data[k]
        return []
    return data if isinstance(data, list) else []


def fetch_users(app: App) -> list[dict]:
    return app.tenant_rows(_rows(app.client.get(USERS), "users", "docs"))


def user_directory(app: App) -> dict[str, dict]:
    """user_id -> user row, cached for a few minutes. Empty when the key may not read users."""
    cached = getattr(app, "_user_dir", None)
    if cached and time.monotonic() - cached[0] < _DIR_TTL_S:
        return cached[1]
    try:
        directory = {str(u["user_id"]): u for u in fetch_users(app) if u.get("user_id")}
    except StellarError:
        directory = {}
    app._user_dir = (time.monotonic(), directory)  # type: ignore[attr-defined]
    return directory


def user_aliases(app: App, value: str) -> set[str]:
    """Every identifier that denotes the user named by ``value`` (email, login name, display name or
    user_id), lower-cased. Lets case filters match Stellar's user_id-based assignee field."""
    v = value.strip().lower()
    out = {v}
    for uid, u in user_directory(app).items():
        names = {uid.lower(), *(str(u.get(k) or "").lower() for k in ("email", "name", "display_name"))}
        if v in names:
            out |= names
    out.discard("")
    return out


def case_user_matches(case: dict, aliases: set[str], field: str = "assignee") -> bool:
    return (str(case.get(field) or "").lower() in aliases
            or str(case.get(f"{field}_name") or "").lower() in aliases)


def _mask_user(app: App, value: str | None) -> str | None:
    if not value:
        return value
    return app.privacy.mask_as(value, "EMAIL" if "@" in value else "USER")


def _int(v: Any) -> int:
    try:
        return int(v or 0)
    except (TypeError, ValueError):
        return 0


def _fetch_activity_log(app: App, s: int, e: int, email: str | None) -> tuple[list[dict], int | None, bool]:
    """All activity-log rows in [s, e]. Each request costs Stellar ~10-20 s regardless of page size,
    so after the first page (which gives the total) the rest are fetched by a few threads."""
    params: dict[str, Any] = {"FROM~Timestamps": s, "TO~Timestamps": e, "limit": ACTIVITY_PAGE,
                              "sort": "Timestamps", "order": "desc"}
    if email:
        params["Email"] = email

    def page(n: int) -> tuple[list[dict], int | None]:
        resp = app.client.get(ACTIVITIES, params={**params, "skip": n * ACTIVITY_PAGE}) or {}
        total = resp.get("total") if isinstance(resp, dict) and isinstance(resp.get("total"), int) else None
        return _rows(resp, "activities"), total

    rows, total = page(0)
    if len(rows) < ACTIVITY_PAGE or total is None or total <= ACTIVITY_PAGE:
        return rows, total, False
    pages = min(-(-total // ACTIVITY_PAGE), MAX_ACTIVITY_PAGES)
    # Worker threads run in a copy of this context so the per-call request budget still applies.
    with ThreadPoolExecutor(max_workers=ACTIVITY_WORKERS) as pool:
        futures = [pool.submit(contextvars.copy_context().run, page, n) for n in range(1, pages)]
        for f in futures:
            rows.extend(f.result()[0])
    return rows, total, pages * ACTIVITY_PAGE < total


def register(app: App) -> None:
    @app.tool("team")
    def list_users(inactive_days: int = 30) -> dict[str, Any]:
        """Stellar platform users: role, privilege profile, MFA, last login, failed logins, lock state.
        Flags admins without MFA, accounts that never logged in, inactive (no login for N days) and
        locked accounts. Use it for access reviews."""
        inactive_days = max(1, min(int(inactive_days), 365))
        now = time.time() * 1000
        users = fetch_users(app)
        rows, flags_total = [], Counter()
        for u in users:
            la = u.get("login_activity") if isinstance(u.get("login_activity"), dict) else {}
            priv = u.get("priv_profile_display_name") or u.get("priv_profile_name")
            last = la.get("last_login")
            flags = []
            if "admin" in str(priv or "").lower() and not u.get("mfa_enabled"):
                flags.append("admin_without_mfa")
            if not last:
                flags.append("never_logged_in")
            elif now - last > inactive_days * 86_400_000:
                flags.append(f"no_login_{inactive_days}d")
            if _int(la.get("locked_till")) > now:
                flags.append("locked")
            flags_total.update(flags)
            rows.append({"user": _mask_user(app, u.get("email") or u.get("name")),
                         "display_name": _mask_user(app, u.get("display_name")),
                         "user_id": u.get("user_id"), "role": u.get("user_role"), "privilege": priv,
                         "tenant": u.get("cust_id") or None, "mfa": bool(u.get("mfa_enabled")),
                         "created": iso(u.get("created_at")), "last_login": iso(last),
                         "last_failed_login": iso(la.get("last_fail")), "failed_logins": _int(la.get("login_fails")),
                         "flags": flags})
        rows.sort(key=lambda r: (-len(r["flags"]), r["last_login"] or ""))
        return {"total": len(rows),
                "by_privilege": dict(Counter(str(r["privilege"]) for r in rows).most_common()),
                "mfa_enabled": sum(r["mfa"] for r in rows), "flags": dict(flags_total), "users": rows}

    @app.tool("team", requires="user_activities", budget=40 + MAX_ACTIVITY_PAGES + MAX_CASE_HISTORY)
    def analyst_activity(start: str | None = None, end: str | None = None, user: str | None = None,
                         max_cases: int = 40) -> dict[str, Any]:
        """Per-analyst activity for a window (default 7d): alert status changes by target status
        (Ignored, Closed, In Progress, ... counted per alert), case status changes (Resolved, ...),
        cases assigned, comments, logins and API calls. Filter with user (email or token).
        Case history is read for the max_cases most recently modified cases that left 'New' (max 100);
        a case only assigned or commented while still New is not counted. Alert counts depend on
        Stellar's activity-log retention (about 60 days)."""
        s, e = app.window(start or "7d", end)
        max_cases = max(1, min(int(max_cases), MAX_CASE_HISTORY))
        directory = user_directory(app)
        by_email = {str(u.get("email") or "").lower(): uid for uid, u in directory.items() if u.get("email")}
        aliases = user_aliases(app, user) if user else None
        email_filter = next((a for a in sorted(aliases or ()) if "@" in a), None) if aliases else None
        notes: list[str] = []

        stats: dict[str, dict[str, Any]] = defaultdict(lambda: {
            "alert_status_changes": Counter(), "alert_actions": 0, "case_status_changes": Counter(),
            "cases_assigned": 0, "case_comments": 0, "cases_touched": set(), "logins": 0, "api_requests": 0,
            "other": Counter()})

        def actor_key(raw: str) -> str:
            """Join both sources on the user_id when known, else on the raw actor value."""
            r = str(raw or "").strip()
            return by_email.get(r.lower(), r) if "@" in r else r

        # ---- alerts and platform actions: user activity log ----
        log, log_total, log_capped = _fetch_activity_log(app, s, e, email_filter)
        log = app.tenant_rows(log)
        for row in log:
            data = row.get("Data") if isinstance(row.get("Data"), dict) else {}
            details = data.get("action_details") if isinstance(data.get("action_details"), dict) else {}
            value = details.get("value") if isinstance(details.get("value"), dict) else {}
            actor = row.get("Email") or value.get("user")
            if not actor or str(actor).lower() in SYSTEM_ACTORS:
                continue
            if aliases and str(actor).lower() not in aliases:
                continue
            st = stats[actor_key(actor)]
            module, activity = str(row.get("Module") or ""), str(row.get("Activity") or "").strip()
            if module == "Public API Request":
                st["api_requests"] += 1
            elif module == "Event Action" and activity.startswith(STATUS_PREFIX):
                n = _int(details.get("selected")) or len(data.get("records") or []) or 1
                st["alert_status_changes"][activity[len(STATUS_PREFIX):]] += n
                st["alert_actions"] += 1
            elif module == "User" and activity == "Login":
                st["logins"] += 1
            else:
                st["other"][f"{module}: {activity}"] += 1
        if log_capped:
            notes.append(f"activity log capped at {len(log)} rows of {log_total}; narrow the window")
        if log and len(log) == (log_total or 0) and log_total and \
                min(_int(r.get("Timestamps")) for r in log) - s > 2 * 86_400_000:
            notes.append(f"activity log starts at {iso(min(_int(r.get('Timestamps')) for r in log))}; "
                         "older entries are past Stellar's retention")

        # ---- cases: per-case history of human-touched cases modified in the window ----
        cases_read = cases_touched = 0
        if app.capability_ok("cases"):
            try:
                # Most cases are modified only by System (alerts attached), so filter on worked statuses
                # server side. A case a human only assigned or commented while it stayed New is not seen.
                modified = fetch_cases(app, start_ms=s, end_ms=e, field="modified_at", sort="modified_at",
                                       status=WORKED_STATUSES, cap=CASE_SCAN_CAP)
                touched = [c for c in modified if str(c.get("status") or "").lower() != "new"]
                # With a user filter, that user's cases (assignee or last modifier) are read first.
                touched.sort(key=lambda c: (bool(aliases) and not (case_user_matches(c, aliases, "modified_by")
                                                                   or case_user_matches(c, aliases)),
                                            -_int(c.get("modified_at"))))
                cases_touched = len(touched)
                for c in touched[:max_cases]:
                    hist = _rows(app.client.get(f"{CASES}/{c['_id']}/activities") or {}, "activities", "docs")
                    cases_read += 1
                    for a in hist:
                        uid = str(a.get("user") or "")
                        if uid.lower() in SYSTEM_ACTORS or not (s <= _int(a.get("timestamp")) <= e):
                            continue
                        if aliases and uid.lower() not in aliases:
                            continue
                        st = stats[uid]
                        field, action = a.get("field"), a.get("action")
                        st["cases_touched"].add(c["_id"])
                        if field == "status" and action == "update":
                            st["case_status_changes"][str(a.get("to"))] += 1
                        elif field == "assignee" and a.get("to"):
                            st["cases_assigned"] += 1
                        elif field == "comment" and action == "add":
                            st["case_comments"] += 1
                        else:
                            st["other"][f"Case: {action} {field}"] += 1
                if len(modified) >= CASE_SCAN_CAP:
                    notes.append(f"scanned the latest {CASE_SCAN_CAP} worked cases only")
                if cases_touched > cases_read:
                    notes.append(f"case history read for {cases_read} of {cases_touched} worked cases; "
                                 "raise max_cases (max 100) or narrow the window")
            except StellarError as exc:
                notes.append(f"case section skipped: {exc.message}")
        else:
            notes.append("case section skipped: this key may not read cases")
        if app.tenant:
            notes.append("tenant lock: platform-level entries without a tenant (logins, API calls) are excluded")

        out_rows = []
        for key, st in stats.items():
            u = directory.get(key) or {}
            ident = u.get("email") or u.get("name") or key
            alerts_changed = sum(st["alert_status_changes"].values())
            case_changes = sum(st["case_status_changes"].values())
            out_rows.append({
                "user": _mask_user(app, ident), "display_name": _mask_user(app, u.get("display_name")),
                "in_user_list": bool(u),   # False: deleted user, or a user outside this key's view
                "privilege": u.get("priv_profile_display_name") or u.get("priv_profile_name"),
                "alerts": {"changed": alerts_changed, "actions": st["alert_actions"],
                           "by_status": dict(st["alert_status_changes"].most_common())},
                "cases": {"status_changes": case_changes, "resolved": st["case_status_changes"].get("Resolved", 0),
                          "by_status": dict(st["case_status_changes"].most_common()),
                          "assigned": st["cases_assigned"], "comments": st["case_comments"],
                          "touched": len(st["cases_touched"])},
                "logins": st["logins"], "api_requests": st["api_requests"],
                "other": dict(st["other"].most_common(10))})
        out_rows.sort(key=lambda r: -(r["alerts"]["changed"] + r["cases"]["status_changes"] + r["cases"]["assigned"]))
        return {"window": {"start": iso(s), "end": iso(e)}, "user_filter": user,
                "totals": {"alerts_changed": sum(r["alerts"]["changed"] for r in out_rows),
                           "case_status_changes": sum(r["cases"]["status_changes"] for r in out_rows),
                           "active_users": len(out_rows)},
                "sources": {"activity_log_rows": len(log), "cases_with_history_read": cases_read},
                "users": out_rows, **({"notes": notes} if notes else {})}
