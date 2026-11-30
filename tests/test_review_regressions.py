"""Regression tests for the independent review findings (2026-11-30)."""

import hashlib
import json
import random

import pytest

from stellar_hunt.client import StellarError
from stellar_hunt.guards import GuardError, cap_aggs
from stellar_hunt.privacy import TOKEN_RE, Pseudonymizer, redact

from .fakes import es, make_app

PII = {"srcip_username": "USER", "srcip_host": "HOST", "srcip": "IP"}


@pytest.fixture
def pz(tmp_path):
    return Pseudonymizer(b"salt", tmp_path / "p.db", "strict", PII)


# 1. restored token values must not be echoed back
def test_restored_values_not_echoed(profile):
    app, client = make_app(profile)
    tok_user = app.privacy.token("jdoe", "USER")
    tok_host = app.privacy.token("FIN-LAPTOP-07", "HOST")
    client.search_handler = lambda i, b: es([])
    out = app.handlers["investigate_user"](value=tok_user)
    assert "jdoe" not in json.dumps(out)
    out = app.handlers["search_logs"](query=f"srcip_username:{tok_user}")
    assert "jdoe" not in json.dumps(out)
    client.search_handler = lambda i, b: {"hits": {"total": {"value": 0}, "hits": []},
                                          "aggregations": {"ioc": {"buckets": {"0": {"doc_count": 0}}}}}
    out = app.handlers["ioc_sweep"](iocs=[tok_host])
    assert "FIN-LAPTOP-07" not in json.dumps(out)
    assert tok_host in json.dumps(out)


# 2. aggregation buckets are masked by field
def test_bucket_values_masked(profile):
    app, client = make_app(profile)
    client.search_handler = lambda i, b: es([], aggs={"v": {"buckets": [{"key": "jdoe", "doc_count": 3}]},
                                                      "t": {"buckets": [{"key": "x", "doc_count": 1}]}})
    out = app.handlers["field_values"](index="aella-ser-*", field="srcip_username")
    assert "jdoe" not in json.dumps(out)


def test_raw_query_agg_keys_masked(profile):
    app, client = make_app(profile)
    client.search_handler = lambda i, b: es([], aggs={"u": {"buckets": [{"key": "jdoe", "doc_count": 2}]}})
    out = app.handlers["raw_query"](index="aella-ser-*",
                                    body={"aggs": {"u": {"terms": {"field": "srcip_username.keyword"}}}})
    assert "jdoe" not in json.dumps(out)


# 3. Stellar error messages are masked
def test_error_messages_masked(profile):
    app, client = make_app(profile)
    app.privacy.token("jdoe", "USER")

    def boom(i, b):
        raise StellarError(400, "/connect/api/data", "Failed to parse query [srcip_username:jdoe AND 10.1.2.3]")
    client.search_handler = boom
    out = json.dumps(app.handlers["search_logs"](query="x"))
    assert "jdoe" not in out and "10.1.2.3" not in out


# 4. free-text hostnames/usernames
def test_windows_and_ssh_free_text(pz):
    text = ("An account failed to log on. Account Name: jdoe Workstation Name: FIN-LAPTOP-07 "
            "sshd: Accepted password for alice from 8.8.8.8 port 22")
    out = pz.mask({"msg": text})["msg"]
    for leaked in ("jdoe", "FIN-LAPTOP-07", "alice"):
        assert leaked not in out
    assert "8.8.8.8" in out


def test_structured_value_hidden_in_other_free_text(pz):
    out = pz.mask({"srcip_host": "ws-budi-01", "raw": "logon from ws-budi-01 ok"})
    assert "ws-budi-01" not in json.dumps(out)


# 5. skip keys are exact
def test_id_suffix_keys_still_masked(pz):
    out = pz.mask({"user_id": "john.doe@cust.com", "session_id": "10.1.2.3", "_id": "6b0cfe5e"})
    assert "john.doe" not in json.dumps(out)
    assert "10.1.2.3" not in json.dumps(out)
    assert out["_id"] == "6b0cfe5e"


# 6. path traversal and tenant lock
def test_path_traversal_rejected(profile):
    app, client = make_app(profile)
    out = app.handlers["get_case"](case_id="../connector")
    assert out["error"] == "guardrail"
    out = app.handlers["get_tenant"](tenant_id="../connector")
    assert out["error"] == "guardrail"


def test_tenant_lock_on_case_and_tenant(profile):
    profile.tenant_lock = "T1"
    app, client = make_app(profile)
    client.get_routes["/connect/api/v1/cases/abc"] = {"data": {"_id": "abc", "cust_id": "T2"}}
    assert app.handlers["get_case"](case_id="abc")["status"] == 403
    assert app.handlers["get_tenant"](tenant_id="T2")["status"] == 403


def test_sensor_tenant_post_filter(profile):
    profile.tenant_lock = "T1"
    app, client = make_app(profile)
    client.get_routes["/connect/api/v1/data_sensors"] = {"sensors": [{"name": "a", "cust_id": "T1"},
                                                                    {"name": "b", "cust_id": "T2"}]}
    assert [s["name"] for s in app.handlers["list_sensors"]()["sensors"]] == ["a"]


# 7. raw_query bypasses
@pytest.mark.parametrize("aggs", [
    {"g": {"global": {}, "aggs": {"x": {"terms": {"field": "a"}}}}},
    {"s": {"scripted_metric": {"init_script": "x", "map_script": "y"}}},
    {"h": {"date_histogram": {"field": "timestamp", "fixed_interval": "1s"}}},
    {"x": {"histogram": {"field": "bytes", "interval": 1}}},
])
def test_dangerous_aggs_rejected(aggs):
    with pytest.raises(GuardError):
        cap_aggs(aggs, 90 * 86_400_000)


def test_top_hits_capped():
    out = cap_aggs({"t": {"top_hits": {"size": 10000}}}, 86_400_000)
    assert out["t"]["top_hits"] == {"size": 20}
    with pytest.raises(GuardError):
        cap_aggs({"t": {"top_hits": {"size": 5, "from": 5}}}, 86_400_000)


def test_raw_query_from_rejected(profile):
    app, _ = make_app(profile)
    assert app.handlers["raw_query"](index="aella-ser-*", body={"from": 100000})["error"] == "guardrail"


# 8. masking must not corrupt investigation data
def test_windows_paths_not_mangled(pz):
    s = r"C:\Windows\System32\svchost.exe -k netsvcs"
    assert pz.mask({"cmd": s})["cmd"] == s


def test_hashes_not_mangled(pz):
    rnd = random.Random(7)
    for _ in range(3000):
        h = hashlib.sha256(str(rnd.random()).encode()).hexdigest()
        assert pz.mask_text(h) == h


def test_secret_key_matching_exact():
    out = redact({"token_elevation_type": "%%1936", "password_last_set": "2026-01-01", "token": "x"})
    assert out["token_elevation_type"] == "%%1936"
    assert out["password_last_set"] == "2026-01-01"
    assert out["token"] == "[REDACTED]"


# 9. tokens are long enough not to collide
def test_tokens_have_64_bits(pz):
    t1 = pz.token("10.2.159.3", "IP")
    t2 = pz.token("10.21.84.5", "IP")
    assert t1 != t2
    assert TOKEN_RE.fullmatch(t1)
    assert len(t1.split("_", 1)[1]) == 16


# 10. restored values are escaped for Lucene
def test_lucene_restoration_quoted(profile):
    app, client = make_app(profile)
    tok = app.privacy.token("CORP\\jdoe", "USER")
    client.search_handler = lambda i, b: es([])
    app.handlers["search_logs"](query=f"user.name:{tok}")
    q = client.searches[-1][1]["query"]["bool"]["must"][0]["query_string"]["query"]
    assert q == 'user.name:"CORP\\\\jdoe"'
    app.handlers["search_logs"](query=f'user.name:"{tok}"')
    q = client.searches[-1][1]["query"]["bool"]["must"][0]["query_string"]["query"]
    assert q == 'user.name:"CORP\\\\jdoe"'


def test_raw_query_term_value_restored_unquoted(profile):
    app, client = make_app(profile)
    tok = app.privacy.token("jdoe", "USER")
    client.search_handler = lambda i, b: es([])
    app.handlers["raw_query"](index="aella-ser-*", body={"query": {"bool": {
        "must": [{"term": {"srcip_username": tok}}, {"query_string": {"query": f"srcip_username:{tok}"}}]}}})
    sent = client.searches[-1][1]["query"]["bool"]["must"][0]["bool"]["must"]
    assert sent[0] == {"term": {"srcip_username": "jdoe"}}
    assert sent[1]["query_string"]["query"] == 'srcip_username:"jdoe"'


# 11. correctness
def test_total_as_plain_int(profile):
    app, client = make_app(profile)
    client.search_handler = lambda i, b: {"hits": {"total": 5, "hits": []}, "aggregations": {}}
    out = app.handlers["first_last_seen"](value="8.8.8.8")
    assert out["events"] == 5


def test_fqdn_searches_host_fields(profile):
    app, client = make_app(profile)
    client.search_handler = lambda i, b: es([])
    app.handlers["first_last_seen"](value="ws01.corp.local")
    q = json.dumps(client.searches[-1][1])
    assert "srcip_host" in q


def test_search_logs_projects_source(profile):
    app, client = make_app(profile)
    client.search_handler = lambda i, b: es([])
    app.handlers["search_logs"](query="x")
    assert "_source" in client.searches[-1][1]
    app.handlers["search_logs"](query="x", fields=["*"], size=500)
    body = client.searches[-1][1]
    assert "_source" not in body and body["size"] == 50


def test_not_pii_identities_kept(pz):
    out = pz.mask({"srcip_username": "SYSTEM", "msg": "Account Name: SYSTEM"})
    assert out["srcip_username"] == "SYSTEM"


# Live POC findings (2026-11-30)
def test_public_ip_in_host_field_stays_visible(pz):
    out = pz.mask({"srcip": "9.9.9.9", "srcip_host": "9.9.9.9",
                   "msg": "shared from 9.9.9.9"})
    assert out == {"srcip": "9.9.9.9", "srcip_host": "9.9.9.9", "msg": "shared from 9.9.9.9"}
    out = pz.mask({"srcip_host": "10.9.8.7"})
    assert out["srcip_host"].startswith("IP_")


def test_stellar_index_family_alias():
    from stellar_hunt.tools._common import family
    assert family("stellar-index-v1-adr-orgabc-tenantxyz-2026.01.01-000001") == "aella-adr"
    assert family("stellar-index-v1-wineventlog-orgabc-x-2026.01.01-000001") == "aella-wineventlog"


def test_stellar_index_prefix_allowed():
    from stellar_hunt.guards import check_index
    assert check_index("stellar-index-v1-adr-*") == "stellar-index-v1-adr-*"


def test_aggregation_queries_count_exactly():
    from stellar_hunt.guards import build_search
    assert build_search(query=None, start_ms=1, end_ms=2, size=0)["track_total_hits"] is True
    assert build_search(query=None, start_ms=1, end_ms=2, size=5)["track_total_hits"] == 10000


def test_sensor_hostnames_masked(profile):
    app, client = make_app(profile)
    client.get_routes["/connect/api/v1/data_sensors"] = {"sensors": [
        {"hostname": "AD01-SVR-VX", "sensor_id": "s1", "connection_status": "disconnected",
         "local_ip_address": "10.1.1.5", "cust_name": "Tenant A"}]}
    for tool in ("sensor_status", "list_sensors"):
        out = json.dumps(app.handlers[tool](offline_only=False) if tool == "sensor_status" else app.handlers[tool]())
        assert "AD01-SVR-VX" not in out and "10.1.1.5" not in out
        assert "HOST_" in out
    client.get_routes["/connect/api/v1/cases"] = {"data": {"cases": []}}
    client.search_handler = lambda i, b: es([], aggs={})
    md = app.handlers["shift_handover"]()["markdown"]
    assert "AD01-SVR-VX" not in md and "HOST_" in md


def test_sensor_stale_by_last_stats_time():
    import time as _t

    from stellar_hunt.tools.ops import sensor_offline_reason
    now = _t.time() * 1000
    assert sensor_offline_reason({"connection_status": "connected", "last_stats_time": now - 3_600_000}, now)
    assert sensor_offline_reason({"connection_status": "connected", "last_stats_time": now}, now) is None
