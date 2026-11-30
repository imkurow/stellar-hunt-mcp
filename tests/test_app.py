import asyncio
import json

from stellar_hunt.client import StellarError

from .fakes import es, make_app


def test_data_403_hides_data_toolsets(profile):
    app, _ = make_app(profile, caps_ok=("cases", "tenants", "sensors", "connectors", "queries"))
    for name in ("list_alerts", "investigate_ip", "search_logs", "raw_query", "silent_sources", "list_indices"):
        assert name not in app.registered
        assert "requires 'data'" in app.skipped[name]
    for name in ("list_cases", "health_check", "list_sensors", "list_connectors", "shift_handover"):
        assert name in app.registered


def test_all_caps_registers_full_catalog(profile):
    app, _ = make_app(profile)
    assert len(app.registered) >= 45
    tools = asyncio.run(app.mcp.list_tools())
    assert {t.name for t in tools} == set(app.registered)


def test_disabled_toolset_not_registered(profile):
    profile.toolsets = {"meta", "triage"}
    app, _ = make_app(profile)
    assert "list_alerts" not in app.registered
    assert "toolset 'alerts' disabled" in app.skipped["list_alerts"]


def test_token_input_is_unmasked_before_query(profile):
    app, client = make_app(profile)
    token = app.privacy.token("10.20.30.40", "IP")
    client.search_handler = lambda i, b: es([{"srcip": "10.20.30.40", "srcip_username": "budi"}])
    out = app.handlers["entity_timeline"](value=token)
    sent = json.dumps(client.searches[0][1])
    assert "10.20.30.40" in sent
    assert token not in sent
    dumped = json.dumps(out)
    assert "10.20.30.40" not in dumped
    assert "budi" not in dumped
    assert token in dumped


def test_errors_are_dicts_and_audited(profile):
    app, client = make_app(profile)

    def boom(index, body):
        raise StellarError(500, "/connect/api/data", "Internal server error")
    client.search_handler = boom
    out = app.handlers["list_alerts"]()
    assert out["error"] == "stellar_api"
    assert out["status"] == 500
    log = next(profile.state_dir.glob("audit-*.jsonl")).read_text().splitlines()
    entry = json.loads(log[-1])
    assert entry["tool"] == "list_alerts"
    assert entry["status"] == "error"


def test_guard_error_returned(profile):
    app, _ = make_app(profile)
    out = app.handlers["search_logs"](query="x", start="400d")
    assert out["error"] == "guardrail"


def test_audit_params_are_masked(profile):
    app, client = make_app(profile)
    client.search_handler = lambda i, b: es([])
    app.handlers["search_logs"](query="srcip_username:budi AND 10.1.1.1")
    entry = json.loads(next(profile.state_dir.glob("audit-*.jsonl")).read_text().splitlines()[-1])
    assert "10.1.1.1" not in json.dumps(entry)


def test_write_tools_hidden_in_readonly(profile):
    app, _ = make_app(profile)

    @app.tool("triage", write=True)
    def close_case(case_id: str) -> dict:
        return {}
    assert "close_case" not in app.registered
    assert "readonly" in app.skipped["close_case"]


def test_write_blocked_at_call_time_when_file_flips(profile):
    profile.mode = "update"
    app, _ = make_app(profile)

    @app.tool("triage", write=True)
    def close_case(case_id: str) -> dict:
        return {"done": True}
    assert "close_case" in app.registered
    (profile.config_dir / "MODE").write_text("readonly")
    out = app.handlers["close_case"](case_id="1")
    assert out["error"] == "killswitch"


def test_identity_from_jwt(profile):
    app, _ = make_app(profile)
    assert app.identity() == "analyst1"
    profile.username = "me@x"
    assert app.identity() == "me@x"
