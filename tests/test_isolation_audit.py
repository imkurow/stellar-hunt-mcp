"""Regression tests for tenant isolation, request amplification and capability probing."""
import time

import httpx
import pytest
import respx

from stellar_hunt.capability import probe
from stellar_hunt.client import MAX_REQUESTS_PER_CALL, StellarClient, StellarError, request_budget

from .conftest import BASE
from .fakes import make_app

TOKEN_URL = f"{BASE}/connect/api/v1/access_token"
CASES = "/connect/api/v1/cases"
NOW = int(time.time() * 1000) - 60_000


def _cases(params):
    return {"data": {"total": 3, "cases": [
        {"_id": "a", "ticket_id": 1, "cust_id": "T1", "status": "New", "created_at": NOW},
        {"_id": "b", "ticket_id": 2, "cust_id": "T2", "status": "New", "created_at": NOW},
        {"_id": "c", "ticket_id": 3, "status": "New", "created_at": NOW}]}}


def test_tenant_lock_filters_rest_rows_fail_closed(profile):
    profile.tenant_lock = "T1"
    app, client = make_app(profile)
    client.get_routes[CASES] = _cases
    client.get_routes["/connect/api/v1/tenants"] = {"data": [{"cust_id": "T1"}, {"cust_id": "T2"}]}
    client.get_routes["/connect/api/v1/data_sensors"] = {"sensors": [{"cust_id": "T1"}, {"cust_id": "T2"}, {}]}
    client.get_routes["/connect/api/v1/tenant_groups"] = {"data": [
        {"name": "g1", "tenants": ["T1", "T2"]}, {"name": "g2", "tenants": ["T3"]}]}
    out = app.handlers["list_cases"](start="30d")
    assert [c["ticket_id"] for c in out["cases"]] == [1]
    assert app.handlers["list_tenants"]()["count"] == 1
    assert app.handlers["list_sensors"]()["count"] == 1
    groups = app.handlers["list_tenant_groups"]()["groups"]
    assert groups == [{"name": "g1"}]
    assert app.handlers["get_case"](case_id="2")["error"] == "stellar_api"
    assert app.handlers["get_case"](case_id="3")["error"] == "stellar_api"
    assert app.handlers["get_case"](case_id="1")["case"]["ticket_id"] == 1


def test_without_lock_tenant_param_filters_locally(profile):
    app, client = make_app(profile)
    client.get_routes[CASES] = _cases
    ids = [c["ticket_id"] for c in app.handlers["list_cases"](tenant="T2", start="30d")["cases"]]
    assert 1 not in ids and 2 in ids


@respx.mock
def test_search_timeout_and_504_not_retried(profile):
    respx.post(TOKEN_URL).mock(return_value=httpx.Response(200, json={"access_token": "t"}))
    route = respx.get(f"{BASE}/connect/api/data/aella-ser-*/_search").mock(return_value=httpx.Response(504))
    c = StellarClient(profile, sleep=lambda s: None)
    with pytest.raises(StellarError):
        c.search("aella-ser-*", {"size": 0})
    assert route.call_count == 1
    route.side_effect = httpx.ReadTimeout("slow")
    with pytest.raises(StellarError):
        c.search("aella-ser-*", {"size": 0})
    assert route.call_count == 2


@respx.mock
def test_request_budget_per_call(profile):
    respx.post(TOKEN_URL).mock(return_value=httpx.Response(200, json={"access_token": "t"}))
    respx.get(f"{BASE}{CASES}").mock(return_value=httpx.Response(200, json={}))
    c = StellarClient(profile, sleep=lambda s: None)
    with request_budget(), pytest.raises(StellarError) as exc:
        for _ in range(MAX_REQUESTS_PER_CALL + 1):
            c.get(CASES)
    assert exc.value.status == 429
    c.get(CASES)   # outside a tool call: unlimited


@respx.mock
def test_probe_hides_only_on_definite_denial(profile):
    respx.post(TOKEN_URL).mock(return_value=httpx.Response(200, json={"access_token": "t"}))
    respx.get(f"{BASE}{CASES}").mock(return_value=httpx.Response(503))
    respx.get(f"{BASE}/connect/api/data/aella-ser-*/_search").mock(return_value=httpx.Response(403))
    respx.get(f"{BASE}/connect/api/v1/tenants").mock(side_effect=httpx.ReadTimeout("slow"))
    respx.get(f"{BASE}/connect/api/v1/connector").mock(return_value=httpx.Response(200, json={}))
    respx.get(f"{BASE}/connect/api/v1/data_sensors").mock(return_value=httpx.Response(404))
    respx.get(f"{BASE}/connect/api/v1/queries").mock(return_value=httpx.Response(200, json={}))
    respx.get(f"{BASE}/connect/api/v1/users").mock(return_value=httpx.Response(403))
    respx.get(f"{BASE}/connect/api/v1/user_activities").mock(return_value=httpx.Response(200, json={}))
    caps = probe(StellarClient(profile, sleep=lambda s: None))
    assert caps["cases"].ok and not caps["cases"].verified
    assert caps["tenants"].ok and not caps["tenants"].verified
    assert not caps["data"].ok and not caps["sensors"].ok
    assert caps["connectors"].ok and caps["connectors"].verified
    assert not caps["users"].ok and caps["user_activities"].ok
