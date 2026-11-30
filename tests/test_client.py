import httpx
import pytest
import respx

from stellar_hunt.auth import TokenManager
from stellar_hunt.client import StellarClient, StellarError

from .conftest import BASE

TOKEN_URL = f"{BASE}/connect/api/v1/access_token"


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


@respx.mock
def test_token_cached_then_refreshed():
    route = respx.post(TOKEN_URL).mock(
        side_effect=[httpx.Response(200, json={"access_token": "t1"}),
                     httpx.Response(200, json={"access_token": "t2"})])
    clock = Clock()
    tm = TokenManager("poc.example.cloud", "scoped-key", httpx.Client(), clock=clock)
    assert tm.get() == "t1"
    clock.t = 539
    assert tm.get() == "t1"
    clock.t = 541
    assert tm.get() == "t2"
    assert route.call_count == 2
    assert route.calls[0].request.headers["Authorization"] == "Bearer scoped-key"


@respx.mock
def test_token_failure_is_clean_error():
    respx.post(TOKEN_URL).mock(return_value=httpx.Response(401, text="bad key"))
    tm = TokenManager("poc.example.cloud", "scoped-key", httpx.Client())
    with pytest.raises(StellarError) as exc:
        tm.get()
    assert exc.value.status == 401
    assert "scoped-key" not in str(exc.value)


@respx.mock
def test_401_refreshes_once_and_retries(profile):
    respx.post(TOKEN_URL).mock(side_effect=[httpx.Response(200, json={"access_token": "old"}),
                                            httpx.Response(200, json={"access_token": "new"})])
    route = respx.get(f"{BASE}/connect/api/v1/cases").mock(
        side_effect=[httpx.Response(401), httpx.Response(200, json={"data": {"total": 0, "cases": []}})])
    c = StellarClient(profile, sleep=lambda s: None)
    assert c.get("/connect/api/v1/cases") == {"data": {"total": 0, "cases": []}}
    assert route.calls[1].request.headers["Authorization"] == "Bearer new"


@respx.mock
def test_429_retried_on_read(profile):
    respx.post(TOKEN_URL).mock(return_value=httpx.Response(200, json={"access_token": "t"}))
    route = respx.get(f"{BASE}/connect/api/v1/tenants").mock(
        side_effect=[httpx.Response(429), httpx.Response(503), httpx.Response(200, json={"data": []})])
    sleeps = []
    c = StellarClient(profile, sleep=sleeps.append)
    assert c.get("/connect/api/v1/tenants") == {"data": []}
    assert route.call_count == 3
    backoffs = [s for s in sleeps if s >= 0.5]  # ignore tiny rate-limiter sleeps
    assert len(backoffs) == 2


@respx.mock
def test_write_never_retried(profile):
    respx.post(TOKEN_URL).mock(return_value=httpx.Response(200, json={"access_token": "t"}))
    route = respx.post(f"{BASE}/connect/api/v1/cases/x").mock(return_value=httpx.Response(503))
    c = StellarClient(profile, sleep=lambda s: None)
    with pytest.raises(StellarError) as exc:
        c.post("/connect/api/v1/cases/x", json={"status": "Resolved"})
    assert exc.value.status == 503
    assert route.call_count == 1


@respx.mock
def test_search_is_retried_read(profile):
    respx.post(TOKEN_URL).mock(return_value=httpx.Response(200, json={"access_token": "t"}))
    route = respx.get(f"{BASE}/connect/api/data/aella-ser-*/_search").mock(
        side_effect=[httpx.Response(502), httpx.Response(200, json={"hits": {"hits": []}})])
    c = StellarClient(profile, sleep=lambda s: None)
    assert c.search("aella-ser-*", {"size": 0}) == {"hits": {"hits": []}}
    assert route.call_count == 2
    assert route.calls[0].request.method == "GET"
    assert route.calls[0].request.content == b'{"size":0}' or b'"size"' in route.calls[0].request.content


@respx.mock
def test_html_404_becomes_stellar_error(profile):
    respx.post(TOKEN_URL).mock(return_value=httpx.Response(200, json={"access_token": "t"}))
    respx.get(f"{BASE}/connect/api/v1/watchlist").mock(
        return_value=httpx.Response(404, text="<!DOCTYPE html><html>" + "x" * 1000))
    c = StellarClient(profile, sleep=lambda s: None)
    with pytest.raises(StellarError) as exc:
        c.get("/connect/api/v1/watchlist")
    assert exc.value.status == 404
    assert exc.value.endpoint == "/connect/api/v1/watchlist"
    assert len(exc.value.message) <= 200


@respx.mock
def test_403_message_preserved(profile):
    respx.post(TOKEN_URL).mock(return_value=httpx.Response(200, json={"access_token": "t"}))
    respx.get(f"{BASE}/connect/api/v1/incidents").mock(
        return_value=httpx.Response(403, text="Policy check failed. No privilege for GET /incidents"))
    c = StellarClient(profile, sleep=lambda s: None)
    with pytest.raises(StellarError) as exc:
        c.get("/connect/api/v1/incidents")
    assert exc.value.status == 403
    assert "No privilege" in exc.value.message


@respx.mock
def test_non_json_200_is_error(profile):
    respx.post(TOKEN_URL).mock(return_value=httpx.Response(200, json={"access_token": "t"}))
    respx.get(f"{BASE}/connect/api/v1/tenants").mock(return_value=httpx.Response(200, text="<html>"))
    c = StellarClient(profile, sleep=lambda s: None)
    with pytest.raises(StellarError, match="non-JSON"):
        c.get("/connect/api/v1/tenants")
