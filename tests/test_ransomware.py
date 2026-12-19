"""Ransomware hunting tools: catalogue, sweep, drill-down, fan-out, file bursts, brute force, process tree."""

import json

import pytest

from stellar_hunt.privacy import TOKEN_RE
from stellar_hunt.tools.ransomware import HUNT_DEFAULTS, STAGES, behavior_query, load_behaviors

from .fakes import es, make_app

T0 = 1_797_000_000_000
H = 3_600_000


def qs_of(body: dict) -> str:
    return json.dumps(body.get("query") or {})


def bucket(key, n, **sub):
    return {"key": key, "doc_count": n, **sub}


def test_catalogue_loads_with_valid_stages_and_queries(profile):
    app, _ = make_app(profile)
    cat = load_behaviors(app)
    assert {"inhibit_recovery", "lsass_dump", "remote_execution", "rmm_tools", "ransom_note"} <= set(cat)
    for bid, b in cat.items():
        assert b["stage"] in STAGES, bid
        q = behavior_query(b, HUNT_DEFAULTS)
        assert q and q.count("(") == q.count(")"), bid


def test_behavior_query_ands_terms_per_field_and_ors_alternatives():
    cfg = {**HUNT_DEFAULTS, "cmd_fields": ["cmd", "cmd2"], "image_fields": ["img"]}
    q = behavior_query({"cmd": [["*vssadmin*", "delete"], ["*wbadmin*"]], "image": ["*x*", "*y*"],
                        "query": "event_id:1102"}, cfg)
    assert "(cmd:*vssadmin* AND cmd:delete) OR (cmd2:*vssadmin* AND cmd2:delete)" in q
    assert "img:(*x* OR *y*)" in q and "(event_id:1102)" in q


def test_profile_override_disables_and_adds_behaviours(profile):
    (profile.config_dir / "test.fields.yaml").write_text(
        "hunt:\n  host_field: host.name\n  behaviors:\n    rmm_tools: {enabled: false}\n"
        "    my_rule: {stage: impact, attack: T1486, title: Custom, cmd: [['*encryptor*']]}\n")
    app, _ = make_app(profile)
    cat = load_behaviors(app)
    assert "rmm_tools" not in cat and cat["my_rule"]["stage"] == "impact"
    assert app.handlers["hunt_behavior"](behavior="list")["behaviors"][-1]["stage"] == "impact"


def sweep_handler(index, body):
    aggs = body.get("aggs") or {}
    if "b" not in aggs:
        return es()
    filters = aggs["b"]["filters"]["filters"]
    canned = {
        "remote_execution": bucket(None, 4, first={"value": T0 + 2 * H}, last={"value": T0 + 3 * H},
                                   hosts={"value": 1}, top_hosts={"buckets": [bucket("ws01.corp.local", 4)]}),
        "inhibit_recovery": bucket(None, 2, first={"value": T0 + 5 * H}, last={"value": T0 + 5 * H},
                                   hosts={"value": 1}, top_hosts={"buckets": [bucket("ws01.corp.local", 2)]}),
        "lsass_dump": bucket(None, 1, first={"value": T0 + H}, last={"value": T0 + H},
                             hosts={"value": 1}, top_hosts={"buckets": [bucket("ws01.corp.local", 1)]}),
    }
    return es(total=7, aggs={"b": {"buckets": {k: canned.get(k, bucket(None, 0)) for k in filters}}})


def test_sweep_orders_by_stage_and_flags_multi_stage_hosts(profile):
    app, client = make_app(profile)
    client.search_handler = sweep_handler
    out = app.handlers["ransomware_sweep"](start="7d")
    assert "error" not in out, out
    assert [r["behavior"] for r in out["findings"]] == ["lsass_dump", "remote_execution", "inhibit_recovery"]
    assert out["stages_hit"] == ["credential_access", "lateral_movement", "inhibit_recovery"]
    prio = out["priority_hosts"][0]
    assert prio["stage_count"] == 3 and TOKEN_RE.fullmatch(prio["computer_name"])
    assert "ws01.corp.local" not in json.dumps(out)
    assert "ransom_note" in out["no_hits"]
    # every behaviour went into one filters aggregation on the process index
    body = next(b for _, b in client.searches if "b" in (b.get("aggs") or {}))
    assert len(body["aggs"]["b"]["filters"]["filters"]) == out["behaviors_checked"]


def test_sweep_for_one_host_filters_and_orders_by_time(profile):
    app, client = make_app(profile)
    client.search_handler = sweep_handler
    out = app.handlers["ransomware_sweep"](host="ws01.corp.local", behaviors=["inhibit_recovery", "lsass_dump",
                                                                              "nope"])
    assert [r["behavior"] for r in out["findings"]] == ["lsass_dump", "inhibit_recovery"]
    assert any("nope" in n for n in out["notes"])
    body = next(b for _, b in client.searches if "b" in (b.get("aggs") or {}))
    assert "ws01.corp.local" in qs_of(body)                       # token unmasked to the real host for Stellar


def test_hunt_behavior_drills_down_and_rejects_unknown(profile):
    app, client = make_app(profile)
    client.search_handler = lambda i, b: es([{"computer_name": "ws01.corp.local",
                                              "event_data": {"CommandLine": "vssadmin delete shadows /all"}}])
    out = app.handlers["hunt_behavior"](behavior="inhibit_recovery", host="ws01.corp.local")
    assert out["stage"] == "inhibit_recovery" and out["returned"] == 1
    index, body = client.searches[-1]
    assert index == HUNT_DEFAULTS["process_index"] and "vssadmin" in qs_of(body)
    assert "event_data.ProcessGuid" in body["_source"]
    assert "unknown behavior" in app.handlers["hunt_behavior"](behavior="nope")["message"]


def test_lateral_fanout_keeps_sources_above_threshold(profile):
    app, client = make_app(profile)
    rows = [bucket("10.0.0.5", 900, targets={"value": 57}, ports={"buckets": [bucket(445, 880)]},
                   host={"buckets": [bucket("ws01.corp.local", 900)]}, first={"value": T0}, last={"value": T0 + H}),
            bucket("10.0.0.9", 40, targets={"value": 3}, ports={"buckets": []}, host={"buckets": []},
                   first={"value": T0}, last={"value": T0})]
    client.search_handler = lambda i, b: es(total=940, aggs={"src": {"buckets": rows}}) if "src" in (
        b.get("aggs") or {}) else es()
    out = app.handlers["lateral_fanout"](ports=[445, 3389], min_targets=10)
    assert [r["targets"] for r in out["sources"]] == [57]
    row = out["sources"][0]
    assert TOKEN_RE.fullmatch(row["srcip"]) and TOKEN_RE.fullmatch(row["srcip_host"]) and row["ports"] == {"445": 880}
    body = client.searches[-1][1]
    assert "dstport:(445 OR 3389)" in qs_of(body)
    assert "error" in app.handlers["lateral_fanout"](ports=[0])


def test_mass_file_activity_flags_bursts_and_ransom_notes(profile):
    app, client = make_app(profile)
    hosts = [bucket("ws02", 50, files={"value": 50}, procs={"buckets": []}, first={"value": T0}, last={"value": T0},
                    per_minute_peak={"buckets": [bucket(T0, 40)]}, notes={"doc_count": 3}),
             bucket("ws01", 5000, files={"value": 4800}, procs={"buckets": [bucket("C:\\x\\evil.exe", 4990)]},
                    first={"value": T0}, last={"value": T0 + H},
                    per_minute_peak={"buckets": [bucket(T0, 3000)]}, notes={"doc_count": 0}),
             bucket("ws03", 10, files={"value": 2}, procs={"buckets": []}, first={"value": T0}, last={"value": T0},
                    per_minute_peak={"buckets": []}, notes={"doc_count": 0})]
    client.search_handler = lambda i, b: es(total=5060, aggs={"h": {"buckets": hosts}}) if "h" in (
        b.get("aggs") or {}) else es()
    out = app.handlers["mass_file_activity"](start="1h", min_events=1000)
    assert [r["flagged"] for r in out["hosts"]] == [True, True, False]
    assert out["hosts"][0]["ransom_note_hits"] == 3 and out["hosts"][1]["peak_per_1m"] == 3000
    body = client.searches[-1][1]
    assert body["aggs"]["h"]["aggs"]["per_minute_peak"]["date_histogram"]["fixed_interval"] == "1m"
    out = app.handlers["mass_file_activity"](start="7d")
    assert client.searches[-1][1]["aggs"]["h"]["aggs"]["per_minute_peak"]["date_histogram"]["fixed_interval"] == "1h"


def test_brute_force_groups_sources_and_checks_success(profile):
    app, client = make_app(profile)
    status = {"buckets": [bucket("0xc000006a", 300)]}

    def handler(index, body):
        aggs = body.get("aggs") or {}
        if "by_source_ip" in aggs:
            src = [bucket("192.168.50.7", 300, users={"value": 40}, top_users={"buckets": [bucket("alice", 9)]},
                          status=status, first={"value": T0}, last={"value": T0 + H}),
                   bucket("10.0.0.8", 2, users={"value": 1}, top_users={"buckets": []}, status=status,
                          first={"value": T0}, last={"value": T0})]
            return es(total=302, aggs={"by_source_ip": {"buckets": src}, "by_workstation": {"buckets": []},
                                       "user": {"buckets": []}, "status": status})
        if "v" in aggs:
            assert aggs["v"]["terms"]["include"] == ["192.168.50.7"]   # real value sent to Stellar
            return es(total=1, aggs={"v": {"buckets": [bucket("192.168.50.7", 1, users={"buckets": [bucket("bob", 1)]},
                                                              types={"buckets": [bucket(10, 1)]},
                                                              first={"value": T0 + 2 * H})]}})
        return es()

    client.search_handler = handler
    out = app.handlers["brute_force"](min_failures=20)
    assert "error" not in out, out
    top = out["by_source_ip"][0]
    assert top["pattern"] == "spray" and top["successful_logons"] == 1 and top["logon_types"] == {"10": 1}
    assert out["failure_reasons"] == {"0xc000006a wrong password": 300}
    text = json.dumps(out)
    assert "192.168.50.7" not in text and "alice" not in text and "bob" not in text


GUIDS = {n: f"{{{n:08d}-0000-0000-0000-000000000000}}" for n in range(1, 6)}


def proc(n, parent, image, cmd):
    return {"timestamp": T0 + n * 1000, "computer_name": "ws01.corp.local",
            "event_data": {"ProcessGuid": GUIDS[n], "ParentProcessGuid": GUIDS.get(parent, parent),
                           "Image": image, "CommandLine": cmd, "User": "CORP\\alice"}}


ORPHAN = "{99999999-0000-0000-0000-000000000000}"
PROCS = [proc(1, ORPHAN, "C:\\Program Files\\Microsoft Office\\winword.exe", "winword"),
         proc(2, 1, "C:\\Windows\\System32\\cmd.exe", "cmd /c powershell"),
         proc(3, 2, "C:\\Windows\\System32\\powershell.exe", "powershell -enc AAAA"),
         proc(4, 3, "C:\\Windows\\System32\\vssadmin.exe", "vssadmin delete shadows /all /quiet"),
         proc(5, 3, "C:\\Users\\Public\\rclone.exe", "rclone copy C:\\data remote:")]


def tree_handler(index, body):
    q = qs_of(body)
    aggs = body.get("aggs") or {}
    if "g" in aggs:
        return es(aggs={"g": {"buckets": [bucket(GUIDS[5], 40, ev={"buckets": [bucket(3, 40)]})]},
                        "src": {"buckets": [bucket(GUIDS[3], 2, ev={"buckets": [bucket(10, 2)]})]}})
    if aggs:
        return es()
    if "ParentProcessGuid" in q:
        return es([p for p in PROCS if p["event_data"]["ParentProcessGuid"].strip("{}") in q])
    return es([p for p in PROCS if p["event_data"]["ProcessGuid"].strip("{}") in q][:1])


def test_process_tree_walks_up_and_down_with_activity(profile):
    app, client = make_app(profile)
    client.search_handler = tree_handler
    out = app.handlers["process_tree"](process_guid=GUIDS[3])
    assert "error" not in out, out
    tree = out["untrusted_log_content"]
    assert [t["depth"] for t in tree] == [-3, -2, -1, 0, 1, 1]
    assert tree[0].get("note") and tree[1]["image"].endswith("winword.exe")
    by_guid = {t["guid"]: t for t in tree}
    assert by_guid[GUIDS[5]]["activity"] == {"network": 40}
    assert by_guid[GUIDS[3]]["activity"] == {"process_access": 2}
    text = json.dumps(out)
    assert "ws01.corp.local" not in text and "alice" not in text


@pytest.mark.parametrize("bad", ["", "../x", "not-a-guid", "{1234}"])
def test_process_tree_rejects_bad_guid(profile, bad):
    app, _ = make_app(profile)
    assert "error" in app.handlers["process_tree"](process_guid=bad)


def test_sweep_masks_hosts_from_an_unmapped_host_field(profile):
    (profile.config_dir / "test.fields.yaml").write_text("hunt:\n  host_field: device_label\n")
    app, client = make_app(profile)
    client.search_handler = sweep_handler
    out = app.handlers["ransomware_sweep"](behaviors=["lsass_dump"])
    host = out["findings"][0]["top_hosts"][0]["device_label"]
    assert TOKEN_RE.fullmatch(host) and "ws01.corp.local" not in json.dumps(out)
