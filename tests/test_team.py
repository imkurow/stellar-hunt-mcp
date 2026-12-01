"""Team tools (list_users, analyst_activity) and the case-window fixes they depend on."""

import dataclasses
import time

import httpx
import pytest
import respx

from stellar_hunt.privacy import TOKEN_RE

from .fakes import make_app

NOW = int(time.time() * 1000)
H = 3_600_000
UID_A, UID_B = "u" * 32, "v" * 32
USERS = [
    {"user_id": UID_A, "name": "alice@example.org", "email": "alice@example.org", "display_name": "Alice Analyst",
     "user_role": "tenant", "cust_id": "T1", "priv_profile_display_name": "Platform Admin", "mfa_enabled": False,
     "created_at": NOW - 400 * 24 * H, "login_activity": {"last_login": NOW - H, "login_fails": 2}},
    {"user_id": UID_B, "name": "bob@example.org", "email": "bob@example.org", "display_name": "Bob",
     "user_role": "tenant", "cust_id": "T1", "priv_profile_display_name": "User", "mfa_enabled": True,
     "created_at": NOW - 10 * 24 * H, "login_activity": {}},
]


def activity(email, module, act, selected=None, cust="T1", ts=None):
    data = {}
    if selected is not None:
        data = {"action": "Status", "action_details": {"selected": selected,
                                                       "value": {"user": email, "event_status": act[18:]}},
                "records": [{"srcip": "10.0.0.9"}]}
    return {"Email": email, "Module": module, "Activity": act, "Data": data, "cust_id": cust,
            "IPAddress": "10.1.1.1", "Timestamps": ts or NOW - H}


LOG = [activity("alice@example.org", "Event Action", "Status changed to Ignored", 38),
       activity("alice@example.org", "Event Action", "Status changed to Ignored", 2),
       activity("alice@example.org", "Event Action", "Status changed to Closed", 1),
       activity("bob@example.org", "Event Action", "Status changed to In Progress", 4),
       activity("alice@example.org", "User", "Login", cust=""),
       activity("alice@example.org", "Public API Request", "Get Cases"),
       activity("System", "Event Action", "Status changed to Closed", 9)]

CASES = [
    {"_id": "c1", "ticket_id": 1, "status": "Resolved", "assignee": UID_A, "assignee_name": "Alice Analyst",
     "modified_by": UID_A, "created_at": NOW - 5 * H, "modified_at": NOW - H, "closed": NOW - H,
     "acknowledged": NOW - 2 * H, "cust_id": "T1"},
    {"_id": "c2", "ticket_id": 2, "status": "New", "assignee": "", "modified_by": "", "created_at": NOW - H,
     "modified_at": NOW - H, "cust_id": "T1"},
]
HISTORY = {"c1": [
    {"action": "add", "field": "_id", "user": "System", "timestamp": NOW - 5 * H},
    {"action": "update", "field": "assignee", "from": "", "to": UID_A, "user": UID_A, "timestamp": NOW - 2 * H},
    {"action": "add", "field": "comment", "user": UID_A, "timestamp": NOW - 2 * H},
    {"action": "update", "field": "status", "from": "New", "to": "Resolved", "user": UID_A, "timestamp": NOW - H},
    {"action": "update", "field": "status", "from": "New", "to": "In Progress", "user": UID_A,
     "timestamp": NOW - 30 * 24 * H},  # outside the window
]}


def wire(client, log=LOG):
    client.get_routes["/connect/api/v1/users"] = {"data": USERS}
    client.get_routes["/connect/api/v1/user_activities"] = lambda p: {
        "total": len(log), "activities": [r for r in log if not p.get("Email") or r["Email"] == p["Email"]]
        [p.get("skip", 0):p.get("skip", 0) + p["limit"]]}
    client.get_routes["/connect/api/v1/cases"] = lambda p: {"data": {"total": len(CASES), "cases": CASES}}
    for cid, h in HISTORY.items():
        client.get_routes[f"/connect/api/v1/cases/{cid}/activities"] = {"data": h}


def test_fetch_cases_sends_window_status_and_pages(profile):
    from stellar_hunt.tools.triage import fetch_cases
    app, client = make_app(profile)
    pages = [[{"_id": str(i), "cust_id": "T1"} for i in range(500)], [{"_id": "x", "cust_id": "T1"}]]
    client.get_routes["/connect/api/v1/cases"] = lambda p: {"data": {"total": 501, "cases": pages[p["skip"] // 500]}}
    rows = fetch_cases(app, start_ms=1, end_ms=2, status="new,in progress", cap=1000)
    assert len(rows) == 501
    params = [p for path, p in client.gets if path == "/connect/api/v1/cases"]
    assert params[0]["FROM~created_at"] == 1 and params[0]["TO~created_at"] == 2
    assert params[0]["status"] == "New,In Progress"           # API is case-sensitive
    assert [p["skip"] for p in params] == [0, 500]


def test_list_cases_assignee_by_email_matches_user_id(profile):
    app, client = make_app(profile)
    wire(client)
    out = app.handlers["list_cases"](assignee="alice@example.org", start="1d")
    assert [c["ticket_id"] for c in out["cases"]] == [1]
    assert out["cases"][0]["closed"].startswith("20")             # epoch ms rendered as ISO time
    assert app.handlers["list_cases"](assignee="", start="1d")["total_matching"] == 1


def test_list_users_flags_and_masks(profile):
    app, client = make_app(profile)
    wire(client)
    out = app.handlers["list_users"](inactive_days=30)
    assert out["total"] == 2 and out["mfa_enabled"] == 1
    flags = {r["privilege"]: r["flags"] for r in out["users"]}
    assert flags["Platform Admin"] == ["admin_without_mfa"]
    assert flags["User"] == ["never_logged_in"]
    text = str(out)
    assert "alice@example.org" not in text and "Alice Analyst" not in text
    assert all(TOKEN_RE.fullmatch(r["user"]) for r in out["users"])


def test_analyst_activity_counts_alerts_and_cases(profile):
    app, client = make_app(profile)
    wire(client)
    out = app.handlers["analyst_activity"](start="7d")
    assert "error" not in out, out
    rows = {r["privilege"]: r for r in out["users"]}
    a = rows["Platform Admin"]
    assert a["alerts"]["by_status"] == {"Ignored": 40, "Closed": 1} and a["alerts"]["actions"] == 3
    assert a["cases"] == {"status_changes": 1, "resolved": 1, "by_status": {"Resolved": 1}, "assigned": 1,
                          "comments": 1, "touched": 1}
    assert a["logins"] == 1 and a["api_requests"] == 1
    assert rows["User"]["alerts"]["by_status"] == {"In Progress": 4}
    assert out["totals"]["alerts_changed"] == 45                # System's bulk change is excluded
    assert len(out["users"]) == 2
    text = str(out)
    assert "alice@example.org" not in text and "10.0.0.9" not in text and "10.1.1.1" not in text
    # c2 was never touched by a human: no history request for it.
    assert not any(p == "/connect/api/v1/cases/c2/activities" for p, _ in client.gets)


def test_analyst_activity_user_filter(profile):
    app, client = make_app(profile)
    wire(client)
    out = app.handlers["analyst_activity"](start="7d", user="bob@example.org")
    assert [r["alerts"]["changed"] for r in out["users"]] == [4]
    assert any(p and p.get("Email") == "bob@example.org" for path, p in client.gets
               if path == "/connect/api/v1/user_activities")


def test_analyst_activity_tenant_lock_drops_other_tenants(profile):
    app, client = make_app(dataclasses.replace(profile, tenant_lock="T1"))
    wire(client, LOG + [activity("eve@example.org", "Event Action", "Status changed to Closed", 7, cust="T2")])
    out = app.handlers["analyst_activity"](start="7d")
    assert out["totals"]["alerts_changed"] == 45
    assert all(r["logins"] == 0 for r in out["users"])            # platform rows without a tenant: dropped
    assert any("tenant lock" in n for n in out["notes"])


def test_analyst_activity_budget_allows_paging(profile):
    app, client = make_app(profile)
    log = [activity("alice@example.org", "Event Action", "Status changed to Ignored", 1)] * 5000
    wire(client, log)
    out = app.handlers["analyst_activity"](start="7d")
    assert out["sources"]["activity_log_rows"] == 5000 and out["totals"]["alerts_changed"] == 5000


def test_common_word_user_not_masked_in_free_text(profile):
    app, _ = make_app(profile)
    pz = app.privacy
    tok = pz.token("Add", "USER")
    assert pz.mask({"username": "Add"})["username"] == tok         # still masked in its own field
    assert pz.mask({"activity": "Add Notebook"})["activity"] == "Add Notebook"
    pz.token("jdoe", "USER")
    assert "jdoe" not in pz.mask({"msg": "login by jdoe"})["msg"]    # real names are still masked


@respx.mock
def test_activity_paging_threads_share_the_call_budget(profile):
    from stellar_hunt.client import StellarClient, StellarError, request_budget
    from stellar_hunt.tools.team import _fetch_activity_log

    from .conftest import BASE
    respx.post(f"{BASE}/connect/api/v1/access_token").mock(
        return_value=httpx.Response(200, json={"access_token": "t"}))
    route = respx.get(f"{BASE}/connect/api/v1/user_activities").mock(return_value=httpx.Response(
        200, json={"total": 20000, "activities": [{"Email": "a@example.org"}] * 1000}))
    client = StellarClient(profile, sleep=lambda s: None)
    app, _ = make_app(profile)
    app.client = client
    with request_budget(4), pytest.raises(StellarError) as exc:
        _fetch_activity_log(app, 1, 2, None)
    assert exc.value.status == 429
    assert route.call_count <= 4
