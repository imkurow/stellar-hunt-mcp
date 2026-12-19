"""Ransomware-focused hunting (L3).

Ransomware operators follow a recognisable path before encryption: initial access (phishing, RDP or
VPN brute force), discovery, credential theft, lateral movement with remote execution tools,
security and backup tampering, data staging and exfiltration, then deleting shadow copies and
encrypting. These tools look for that path in the data lake:

- ransomware_sweep: one aggregation over a catalogue of precursor behaviours (behaviors.yaml),
  with hits, hosts and first/last seen per behaviour and hosts that show several stages.
- hunt_behavior: the events behind one behaviour.
- lateral_fanout: sources that reach many hosts over SMB, RPC, RDP, WinRM or SSH.
- mass_file_activity: hosts writing or deleting many files, with ransom-note style names.
- brute_force: authentication failures by source and by account, and sources that then logged on.

Field names come from the ``hunt`` section of fields.yaml and can be overridden per profile.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from importlib import resources
from typing import Any

import yaml

from ..app import App, hits_of, total_of
from ..fields import _deep_merge
from ..guards import GuardError, build_search, check_index
from ._common import agg_field, and_all, any_field, iso
from .logs import run_search

STAGES = ("initial_access", "execution", "persistence", "defense_evasion", "credential_access", "discovery",
          "lateral_movement", "command_and_control", "exfiltration", "inhibit_recovery", "impact")
DEFAULT_PORTS = (445, 135, 3389, 5985, 5986, 22)
HUNT_DEFAULTS: dict[str, Any] = {
    "process_index": "aella-wineventlog-*,aella-syslog-*",
    "traffic_index": "aella-adr-*",
    "auth_index": "aella-wineventlog-*",
    "host_field": "computer_name",
    "cmd_fields": ["event_data.CommandLine", "process_cmdline"],
    "image_fields": ["event_data.Image", "process_name", "event_data.NewProcessName"],
    "file_field": "event_data.TargetFilename",
    "file_query": "event_id:(11 OR 23 OR 26 OR 2 OR 4660 OR 4663)",
    "auth_failure_query": "event_id:(4625 OR 4771) OR (event_id:4776 AND NOT event_data.Status:0x0)",
    "auth_success_query": "event_id:4624",
    "auth_source_field": "event_data.IpAddress",
    "auth_user_field": "event_data.TargetUserName",
    "auth_logon_type_field": "event_data.LogonType",
    "auth_status_field": "event_data.Status",
    "auth_workstation_field": "event_data.Workstation",
    "auth_success_workstation_field": "event_data.WorkstationName",
    "guid_field": "event_data.ProcessGuid",
    "parent_guid_field": "event_data.ParentProcessGuid",
    "source_guid_field": "event_data.SourceProcessGUID",
    "tree_fields": ["event_data.Image", "event_data.CommandLine", "event_data.User", "event_data.IntegrityLevel",
                    "event_data.ProcessId", "event_data.Hashes"],
    "event_fields": ["event_id", "event_data.CommandLine", "event_data.ParentCommandLine", "event_data.Image",
                     "event_data.ParentImage", "event_data.User", "event_data.TargetFilename",
                     "event_data.TargetObject", "event_data.ServiceName", "event_data.ImagePath",
                     "event_data.TargetImage", "event_data.GrantedAccess", "event_data.ProcessGuid",
                     "event_data.ParentProcessGuid", "process_name", "parent_proc_name"],
}
MAX_TREE = 200
SYSMON_EVENTS = {2: "file_time_changed", 3: "network", 5: "process_end", 7: "image_load", 8: "remote_thread",
                 10: "process_access", 11: "file_create", 12: "registry", 13: "registry", 14: "registry",
                 15: "file_stream", 17: "pipe", 18: "pipe", 22: "dns", 23: "file_delete", 25: "tampering",
                 26: "file_delete"}
# NTSTATUS codes in 4625/4776 failures.
STATUS_CODES = {"0xc0000064": "user does not exist", "0xc000006a": "wrong password",
                "0xc000006d": "bad user name or password", "0xc000006e": "account restriction",
                "0xc000006f": "outside logon hours", "0xc0000070": "workstation restriction",
                "0xc0000071": "password expired", "0xc0000072": "account disabled",
                "0xc0000133": "clock skew", "0xc000015b": "logon type not granted",
                "0xc0000193": "account expired", "0xc0000224": "password must change",
                "0xc0000234": "account locked out", "0xc0000022": "access denied"}
# Source values that are not an address (local or service logons).
_NO_SOURCE = ("-", "::1", "127.0.0.1", "")


def hunt_config(app: App) -> dict[str, Any]:
    cfg = dict(HUNT_DEFAULTS)
    cfg.update({k: v for k, v in (app.fields.raw.get("hunt") or {}).items() if k != "behaviors"})
    return cfg


def load_behaviors(app: App) -> dict[str, dict[str, Any]]:
    """Package catalogue deep-merged with ``hunt.behaviors`` from the profile's fields override.
    ``enabled: false`` drops a behaviour."""
    cached = app.__dict__.get("_behaviors")
    if cached is not None:
        return cached
    base = yaml.safe_load(resources.files("stellar_hunt").joinpath("behaviors.yaml").read_text()) or {}
    extra = (app.fields.raw.get("hunt") or {}).get("behaviors") or {}
    merged = _deep_merge(base, extra)
    out = {}
    for bid, b in merged.items():
        if not isinstance(b, dict) or b.get("enabled") is False:
            continue
        if not (b.get("cmd") or b.get("image") or b.get("query")):
            continue
        stage = b.get("stage") if b.get("stage") in STAGES else "execution"
        out[str(bid)] = {**b, "stage": stage}
    app.__dict__["_behaviors"] = out
    return out


def behavior_query(b: dict[str, Any], cfg: dict[str, Any]) -> str:
    """Lucene for one behaviour: any command-line alternative, any image pattern or the raw query."""
    parts = []
    for alt in b.get("cmd") or []:
        terms = [str(t) for t in alt if str(t).strip()]
        if terms:
            parts.append(" OR ".join("(" + " AND ".join(f"{fld}:{t}" for t in terms) + ")"
                                     for fld in cfg["cmd_fields"]))
    images = [str(i) for i in b.get("image") or [] if str(i).strip()]
    if images:
        parts.append(" OR ".join(f"{fld}:({' OR '.join(images)})" for fld in cfg["image_fields"]))
    if b.get("query"):
        parts.append(str(b["query"]).strip())
    return " OR ".join(f"({p})" for p in parts)


def _host_filter(app: App, host: str | None) -> str | None:
    if not host or not host.strip():
        return None
    return any_field(app.fields.entity("host"), [host.strip()])


def _dig(doc: dict, path: str) -> Any:
    """Field from a search hit whether _source is nested ({"event_data": {...}}) or flat dotted keys."""
    if path in doc:
        return doc[path]
    cur: Any = doc
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def _keys(agg: dict | None, label: str, mask: Callable[[Any], Any] | None = None) -> list[dict[str, Any]]:
    mask = mask or (lambda v: v)
    return [{label: mask(b.get("key_as_string", b.get("key"))), "count": b.get("doc_count")}
            for b in (agg or {}).get("buckets") or []]


def _value(agg: dict | None) -> Any:
    return (agg or {}).get("value")


def register(app: App) -> None:
    f = app.fields

    def search(index: str, query: str | None, s: int, e: int, aggs: dict) -> dict:
        body = build_search(query=query, start_ms=s, end_ms=e, size=0, time_field=f.time_field,
                            tenant_field=f.tenant_field, tenant=app.tenant, aggs=aggs)
        body["track_total_hits"] = True
        return app.search(index, body)

    def as_host(value: Any) -> Any:
        # host_field can be overridden to a field missing from pii_fields: mask host values explicitly.
        return app.privacy.mask_as(value, "HOST")

    def timed_out(resp: dict, notes: list[str]) -> None:
        if resp.get("timed_out"):
            notes.append("Stellar query timed out; counts are partial. Narrow the time range or index.")

    @app.tool("hunt")
    def ransomware_sweep(start: str | None = None, end: str | None = None, host: str | None = None,
                         behaviors: list[str] | None = None, index: str | None = None) -> dict[str, Any]:
        """Sweep for ransomware precursor behaviour (default last 7 days): Office spawning shells, encoded
        PowerShell, LOLBin downloads, new services, account changes, Defender/firewall tampering, log
        clearing, backup/security service stops, LSASS dumps, SAM/NTDS copies, AD discovery tools, PsExec/
        WMI/WinRM remote execution, RDP enablement, RMM tools, rclone/MEGA exfiltration, archive staging,
        shadow copy deletion and ransom notes. Returns hits, host count, first/last seen and top hosts per
        behaviour (ATT&CK id and kill-chain stage), plus hosts that show several stages. Pass host=... for
        one host's behaviour in time order. Drill into a behaviour with hunt_behavior."""
        cfg = hunt_config(app)
        catalog = load_behaviors(app)
        wanted = list(catalog) if not behaviors else [b for b in behaviors if b in catalog]
        unknown = sorted(set(behaviors or []) - set(catalog))
        if not wanted:
            raise GuardError(f"no known behaviours selected; choose from: {', '.join(catalog)}")
        s, e = app.window(start or "7d", end)
        host_q = _host_filter(app, host)
        groups: dict[str, list[str]] = {}
        for bid in wanted:
            idx = check_index(index or catalog[bid].get("index") or cfg["process_index"])
            groups.setdefault(idx, []).append(bid)
        notes: list[str] = []
        found, clean = [], []
        host_label = cfg["host_field"]
        for idx, ids in groups.items():
            hf = agg_field(app, idx, cfg["host_field"], s, e)
            label = host_label = hf.removesuffix(".keyword")
            filters = {bid: {"query_string": {"query": behavior_query(catalog[bid], cfg), "analyze_wildcard": True}}
                       for bid in ids}
            aggs = {"b": {"filters": {"filters": filters},
                          "aggs": {"first": {"min": {"field": f.time_field}},
                                   "last": {"max": {"field": f.time_field}},
                                   "hosts": {"cardinality": {"field": hf}},
                                   "top_hosts": {"terms": {"field": hf, "size": 10}}}}}
            resp = search(idx, host_q, s, e, aggs)
            timed_out(resp, notes)
            bk = ((resp.get("aggregations") or {}).get("b") or {}).get("buckets") or {}
            for bid in ids:
                b, meta = bk.get(bid) or {}, catalog[bid]
                if not b.get("doc_count"):
                    clean.append(bid)
                    continue
                found.append({"behavior": bid, "stage": meta["stage"], "attack": meta.get("attack"),
                              "title": meta.get("title"), "hits": b["doc_count"], "hosts": _value(b.get("hosts")),
                              "first_seen": iso(_value(b.get("first"))), "last_seen": iso(_value(b.get("last"))),
                              "top_hosts": _keys(b.get("top_hosts"), label, as_host), "index": idx})
        if host_q:
            found.sort(key=lambda r: r["first_seen"] or "")
        else:
            found.sort(key=lambda r: (STAGES.index(r["stage"]), -r["hits"]))
        # Hosts seen in several stages are the strongest lead. Built from each behaviour's top hosts,
        # so a host outside a busy behaviour's top 10 can be missing.
        spread: dict[str, dict[str, set]] = {}
        for r in found:
            for h in r["top_hosts"]:
                key = next(v for k, v in h.items() if k != "count")
                if key in (None, ""):
                    continue
                entry = spread.setdefault(str(key), {"stages": set(), "behaviors": set()})
                entry["stages"].add(r["stage"])
                entry["behaviors"].add(r["behavior"])
        priority = sorted(({host_label: h, "stage_count": len(v["stages"]),
                            "stages": [st for st in STAGES if st in v["stages"]],
                            "behaviors": sorted(v["behaviors"])} for h, v in spread.items()
                           if len(v["stages"]) >= 2),
                          key=lambda r: (-r["stage_count"], -len(r["behaviors"])))
        if unknown:
            notes.append(f"unknown behaviours ignored: {', '.join(unknown)}")
        if priority:
            notes.append("priority_hosts are built from each behaviour's top 10 hosts; verify with "
                         "ransomware_sweep(host=...) and hunt_behavior.")
        stages_hit = [st for st in STAGES if any(r["stage"] == st for r in found)]
        return {"window": {"start": iso(s), "end": iso(e)}, "host_filter": host, "behaviors_checked": len(wanted),
                "behaviors_with_hits": len(found), "stages_hit": stages_hit, "findings": found,
                "priority_hosts": priority[:25], "no_hits": clean, "notes": notes,
                "order": "time (first_seen)" if host_q else "kill-chain stage, then hits"}

    @app.tool("hunt")
    def hunt_behavior(behavior: str, start: str | None = None, end: str | None = None, host: str | None = None,
                      query: str | None = None, size: int | None = None,
                      cursor: list | None = None) -> dict[str, Any]:
        """Events behind one ransomware_sweep behaviour (default last 7 days), newest first, with command
        line, parent, image, user and host. Optional host and extra Lucene filter. behavior="list" returns
        the catalogue (id, stage, ATT&CK, title, query)."""
        cfg = hunt_config(app)
        catalog = load_behaviors(app)
        if behavior == "list":
            return {"behaviors": [{"behavior": bid, "stage": b["stage"], "attack": b.get("attack"),
                                   "title": b.get("title"), "query": behavior_query(b, cfg)}
                                  for bid, b in sorted(catalog.items(), key=lambda kv: STAGES.index(kv[1]["stage"]))]}
        if behavior not in catalog:
            raise GuardError(f"unknown behavior {behavior!r}; choose from: {', '.join(catalog)}")
        b = catalog[behavior]
        index = b.get("index") or cfg["process_index"]
        q = and_all(behavior_query(b, cfg), _host_filter(app, host), query)
        out = run_search(app, index, q, start or "7d", end, size, None, cursor,
                         extra_fields=[cfg["host_field"], *cfg["cmd_fields"], *cfg["image_fields"],
                                       *cfg["event_fields"]])
        out.update({"behavior": behavior, "stage": b["stage"], "attack": b.get("attack"), "title": b.get("title")})
        return out

    @app.tool("hunt")
    def lateral_fanout(start: str | None = None, end: str | None = None, ports: list[int] | None = None,
                       min_targets: int = 10, size: int = 25, index: str | None = None) -> dict[str, Any]:
        """Sources that connected to many distinct hosts on lateral-movement ports (default SMB 445, RPC 135,
        RDP 3389, WinRM 5985/5986, SSH 22; last 24h). Ransomware spreads and encrypts over SMB, so one
        workstation touching dozens of hosts is a strong signal; scanners, backup and management servers
        are the usual benign cause. Rows: source IP and host, distinct targets, flows, ports, first/last."""
        cfg = hunt_config(app)
        idx = check_index(index or cfg["traffic_index"])
        plist = [int(p) for p in (ports or DEFAULT_PORTS) if 0 < int(p) < 65536][:20]
        if not plist:
            raise GuardError("ports must hold at least one TCP/UDP port number")
        s, e = app.window(start or "24h", end)
        src, dst = agg_field(app, idx, "srcip", s, e), agg_field(app, idx, "dstip", s, e)
        src_host = agg_field(app, idx, "srcip_host", s, e)
        n = max(1, min(int(size), 200))
        aggs = {"src": {"terms": {"field": src, "size": n, "shard_size": min(n * 5, 1000),
                                  "order": {"targets": "desc"}},
                        "aggs": {"targets": {"cardinality": {"field": dst}},
                                 "ports": {"terms": {"field": "dstport", "size": 6}},
                                 "host": {"terms": {"field": src_host, "size": 1}},
                                 "first": {"min": {"field": f.time_field}},
                                 "last": {"max": {"field": f.time_field}}}}}
        resp = search(idx, f"dstport:({' OR '.join(map(str, plist))})", s, e, aggs)
        notes: list[str] = []
        timed_out(resp, notes)
        rows = []
        for b in ((resp.get("aggregations") or {}).get("src") or {}).get("buckets") or []:
            targets = _value(b.get("targets")) or 0
            if targets < max(1, int(min_targets)):
                continue
            hosts = _keys(b.get("host"), src_host.removesuffix(".keyword"))
            rows.append({src.removesuffix(".keyword"): b.get("key"),
                         src_host.removesuffix(".keyword"): next(iter(hosts[0].values())) if hosts else None,
                         "targets": targets, "flows": b.get("doc_count"),
                         "ports": {str(p["dstport"]): p["count"] for p in _keys(b.get("ports"), "dstport")},
                         "first_seen": iso(_value(b.get("first"))), "last_seen": iso(_value(b.get("last")))})
        notes.append("targets is an approximate distinct count. Network sensors only see traffic that crosses "
                     "them; host-to-host SMB inside a segment may be missing.")
        return {"window": {"start": iso(s), "end": iso(e)}, "index": idx, "ports": plist,
                "min_targets": min_targets, "flows_matched": total_of(resp), "sources": rows, "notes": notes}

    @app.tool("hunt")
    def mass_file_activity(start: str | None = None, end: str | None = None, min_events: int = 200,
                           host: str | None = None, size: int = 25, index: str | None = None) -> dict[str, Any]:
        """Hosts with bursts of file create/rename/delete events (Sysmon 11/23/26/2, Windows 4660/4663;
        default last 24h), with distinct files touched, the processes responsible and ransom-note style
        file names. Encryption shows up as one process touching thousands of files in minutes."""
        cfg = hunt_config(app)
        idx = check_index(index or cfg["process_index"])
        s, e = app.window(start or "24h", end)
        hf = agg_field(app, idx, cfg["host_field"], s, e)
        ff = agg_field(app, idx, cfg["file_field"], s, e)
        imf = agg_field(app, idx, cfg["image_fields"][0], s, e)
        note_b = load_behaviors(app).get("ransom_note")
        n = max(1, min(int(size), 200))
        sub: dict[str, Any] = {"files": {"cardinality": {"field": ff}},
                               "procs": {"terms": {"field": imf, "size": 3}},
                               "first": {"min": {"field": f.time_field}},
                               "last": {"max": {"field": f.time_field}},
                               "per_minute_peak": {"date_histogram": {"field": f.time_field, "fixed_interval": "1m",
                                                                      "min_doc_count": 1, "order": {"_count": "desc"},
                                                                      "hard_bounds": {"min": s, "max": e}}}}
        if note_b:
            sub["notes"] = {"filter": {"query_string": {"query": behavior_query(note_b, cfg),
                                                        "analyze_wildcard": True}}}
        aggs = {"h": {"terms": {"field": hf, "size": n}, "aggs": sub}}
        if (e - s) / 60_000 > 1000:
            # The per-minute peak needs at most 1000 buckets per host; use 10-minute steps on long windows.
            step = "10m" if (e - s) / 600_000 <= 1000 else "1h"
            sub["per_minute_peak"]["date_histogram"]["fixed_interval"] = step
        resp = search(idx, and_all(cfg["file_query"], _host_filter(app, host)), s, e, aggs)
        notes: list[str] = []
        timed_out(resp, notes)
        label = hf.removesuffix(".keyword")
        step = sub["per_minute_peak"]["date_histogram"]["fixed_interval"]
        rows = []
        for b in ((resp.get("aggregations") or {}).get("h") or {}).get("buckets") or []:
            peak = ((b.get("per_minute_peak") or {}).get("buckets") or [{}])[0]
            rows.append({label: as_host(b.get("key")), "events": b.get("doc_count"),
                         "distinct_files": _value(b.get("files")),
                         "ransom_note_hits": (b.get("notes") or {}).get("doc_count", 0),
                         f"peak_per_{step}": peak.get("doc_count"), "peak_at": iso(peak.get("key")),
                         "top_processes": _keys(b.get("procs"), imf.removesuffix(".keyword")),
                         "first_seen": iso(_value(b.get("first"))), "last_seen": iso(_value(b.get("last"))),
                         "flagged": b.get("doc_count", 0) >= int(min_events)
                         or bool((b.get("notes") or {}).get("doc_count"))})
        rows.sort(key=lambda r: (not r["flagged"], -(r["ransom_note_hits"] or 0), -(r["events"] or 0)))
        if not total_of(resp):
            notes.append("no file events in the window: file auditing (Sysmon 11/23/26 or 4663) may not be "
                         "collected for these hosts.")
        return {"window": {"start": iso(s), "end": iso(e)}, "index": idx, "file_events": total_of(resp),
                "min_events": min_events, "hosts": rows, "notes": notes}

    @app.tool("hunt")
    def brute_force(start: str | None = None, end: str | None = None, min_failures: int = 20,
                    size: int = 20, index: str | None = None) -> dict[str, Any]:
        """Authentication failures (Windows 4625/4771/4776; default last 24h) grouped by source address,
        by source workstation (NTLM 4776 carries no address) and by target account, with failure reasons.
        A source failing against many accounts is password spraying; many failures on one account is brute
        force; 'user does not exist' at volume is account enumeration. Sources above min_failures are
        checked for successful logons (4624) in the same window, with logon types (3 network, 10 RDP)."""
        cfg = hunt_config(app)
        idx = check_index(index or cfg["auth_index"])
        s, e = app.window(start or "24h", end)
        userf = agg_field(app, idx, cfg["auth_user_field"], s, e)
        ltf = agg_field(app, idx, cfg["auth_logon_type_field"], s, e)
        statf = agg_field(app, idx, cfg["auth_status_field"], s, e)
        user_label = userf.removesuffix(".keyword")
        # (output key, failure-side field, field holding the same value on 4624 success events)
        dims = [("by_source_ip", cfg["auth_source_field"], cfg["auth_source_field"]),
                ("by_workstation", cfg["auth_workstation_field"], cfg["auth_success_workstation_field"])]
        dims = [(k, agg_field(app, idx, a, s, e), agg_field(app, idx, b, s, e)) for k, a, b in dims]
        n = max(1, min(int(size), 100))
        aggs: dict[str, Any] = {
            "user": {"terms": {"field": userf, "size": n},
                     "aggs": {"status": {"terms": {"field": statf, "size": 3}},
                              **{f"top_{k}": {"terms": {"field": fld, "size": 3}} for k, fld, _ in dims}}},
            "status": {"terms": {"field": statf, "size": 15}}}
        for k, fld, _ in dims:
            aggs[k] = {"terms": {"field": fld, "size": n, "exclude": [v for v in _NO_SOURCE if v]},
                       "aggs": {"users": {"cardinality": {"field": userf}},
                                "top_users": {"terms": {"field": userf, "size": 5}},
                                "status": {"terms": {"field": statf, "size": 3}},
                                "first": {"min": {"field": f.time_field}},
                                "last": {"max": {"field": f.time_field}}}}
        resp = search(idx, cfg["auth_failure_query"], s, e, aggs)
        notes: list[str] = []
        timed_out(resp, notes)
        ag = resp.get("aggregations") or {}

        def reasons(agg: dict | None) -> dict[str, int]:
            return {f"{r['value']} {STATUS_CODES.get(str(r['value']).lower(), '')}".strip(): r["count"]
                    for r in _keys(agg, "value")}

        out: dict[str, Any] = {"window": {"start": iso(s), "end": iso(e)}, "index": idx,
                               "failures": total_of(resp), "min_failures": min_failures,
                               "failure_reasons": reasons(ag.get("status"))}
        for k, fld, okf in dims:
            label = fld.removesuffix(".keyword")
            rows = []
            for b in (ag.get(k) or {}).get("buckets") or []:
                users = _value(b.get("users")) or 0
                rows.append({label: b.get("key"), "failures": b.get("doc_count"), "distinct_accounts": users,
                             "top_accounts": _keys(b.get("top_users"), user_label),
                             "reasons": reasons(b.get("status")),
                             "first_seen": iso(_value(b.get("first"))), "last_seen": iso(_value(b.get("last"))),
                             "pattern": "spray" if users >= 5 else "brute_force"})
            suspects = [r[label] for r in rows if (r["failures"] or 0) >= int(min_failures)]
            if suspects:
                ok = search(idx, cfg["auth_success_query"], s, e,
                            {"v": {"terms": {"field": okf, "size": len(suspects), "include": suspects},
                                   "aggs": {"users": {"terms": {"field": userf, "size": 5}},
                                            "types": {"terms": {"field": ltf, "size": 5}},
                                            "first": {"min": {"field": f.time_field}}}}})
                timed_out(ok, notes)
                succ = {b.get("key"): b for b in ((ok.get("aggregations") or {}).get("v") or {}).get("buckets") or []}
                for r in rows:
                    if r[label] not in suspects:
                        continue
                    b = succ.get(r[label])
                    r["successful_logons"] = (b or {}).get("doc_count", 0)
                    if b:
                        r["succeeded_as"] = _keys(b.get("users"), user_label)
                        r["logon_types"] = {str(t["value"]): t["count"] for t in _keys(b.get("types"), "value")}
                        r["first_success"] = iso(_value(b.get("first")))
            rows.sort(key=lambda r: (not r.get("successful_logons"), -(r["failures"] or 0)))
            out[k] = rows
        out["accounts"] = [{user_label: b.get("key"), "failures": b.get("doc_count"),
                            "reasons": reasons(b.get("status")),
                            **{f"top_{k.removeprefix('by_')}": _keys(b.get(f"top_{k}"), fld.removesuffix(".keyword"))
                               for k, fld, _ in dims}}
                           for b in (ag.get("user") or {}).get("buckets") or []]
        notes.append("successful_logons counts 4624 events from the same source in the window; a busy server "
                     "or NAT address also logs on legitimately. Compare first_success with first_seen.")
        notes.append("Covers Windows authentication only. Check VPN, firewall and SSO logs with search_auth or "
                     "search_logs for other entry points.")
        out["notes"] = notes
        return out

    @app.tool("hunt", budget=40)
    def process_tree(process_guid: str, start: str | None = None, end: str | None = None, up: int = 8,
                     down: int = 3, index: str | None = None) -> dict[str, Any]:
        """Rebuild the process tree around one process from Sysmon event 1 (default last 7 days): its
        ancestors up to `up` levels, its descendants down to `down` levels (max 200), and per-process
        activity counts (network 3, file 11/23/26, registry 12/13, DNS 22, LSASS/process access 10).
        Take process_guid from hunt_behavior or search results (event_data.ProcessGuid). Shows how the
        attacker got there (e.g. outlook -> winword -> powershell) and what ran next."""
        cfg = hunt_config(app)
        idx = check_index(index or cfg["process_index"])
        s, e = app.window(start or "7d", end)
        guid = str(process_guid or "").strip()
        if not re.fullmatch(r"\{?[0-9A-Fa-f-]{36}\}?", guid):
            raise GuardError("process_guid must be a Sysmon ProcessGuid like {1a2b3c4d-...}")
        gf, pf = cfg["guid_field"], cfg["parent_guid_field"]
        fields = [f.time_field, cfg["host_field"], gf, pf, *cfg["tree_fields"]]
        hf_label = cfg["host_field"]

        def creates(field: str, guids: list[str], size: int) -> list[dict]:
            body = build_search(query=f"event_id:1 AND {any_field([field], guids)}", start_ms=s, end_ms=e,
                                size=size, time_field=f.time_field, tenant_field=f.tenant_field,
                                tenant=app.tenant, source=fields)
            return hits_of(app.search(idx, body))

        def node(doc: dict, depth: int) -> dict:
            def get(path: str) -> Any:
                return _dig(doc, path)
            return {"depth": depth, "time": iso(doc.get(f.time_field)), hf_label: doc.get(hf_label),
                    "guid": get(gf), "parent_guid": get(pf), "image": get("event_data.Image"),
                    "command_line": get("event_data.CommandLine"), "user": get("event_data.User"),
                    "integrity": get("event_data.IntegrityLevel"), "pid": get("event_data.ProcessId"),
                    "hashes": get("event_data.Hashes")}

        notes: list[str] = []
        found = creates(gf, [guid], 1)
        if not found:
            raise GuardError("no Sysmon process-create (event 1) for that ProcessGuid in the window; widen start "
                             "or check the host collects Sysmon")
        target = node(found[0], 0)
        ancestors = []
        parent = target["parent_guid"]
        seen = {guid.strip("{}").lower()}
        for depth in range(1, max(0, min(int(up), 15)) + 1):
            if not parent or parent.strip("{}").lower() in seen:
                break
            hit = creates(gf, [parent], 1)
            if not hit:
                ancestors.append({"depth": -depth, "guid": parent, "note": "process start not in the window"})
                break
            n = node(hit[0], -depth)
            ancestors.append(n)
            seen.add(parent.strip("{}").lower())
            parent = n["parent_guid"]
        descendants: list[dict] = []
        level = [guid]
        for depth in range(1, max(0, min(int(down), 6)) + 1):
            if not level or len(descendants) >= MAX_TREE:
                break
            kids = [node(d, depth) for d in creates(pf, level[:100], MAX_TREE - len(descendants))]
            kids = [k for k in kids if k["guid"] and k["guid"].strip("{}").lower() not in seen]
            for k in kids:
                seen.add(k["guid"].strip("{}").lower())
            descendants.extend(kids)
            level = [k["guid"] for k in kids]
        if len(descendants) >= MAX_TREE:
            notes.append(f"descendants capped at {MAX_TREE}")
        tree = [*reversed(ancestors), target, *descendants]
        guids = [t["guid"] for t in tree if t.get("guid")]
        acts = search(idx, f"NOT event_id:1 AND {any_field([gf, cfg['source_guid_field']], guids[:300])}", s, e,
                      {"g": {"terms": {"field": agg_field(app, idx, gf, s, e), "size": 300},
                             "aggs": {"ev": {"terms": {"field": "event_id", "size": 10}}}},
                       "src": {"terms": {"field": agg_field(app, idx, cfg["source_guid_field"], s, e), "size": 300},
                               "aggs": {"ev": {"terms": {"field": "event_id", "size": 10}}}}})
        activity: dict[str, dict[str, int]] = {}
        for name in ("g", "src"):
            for b in ((acts.get("aggregations") or {}).get(name) or {}).get("buckets") or []:
                row = activity.setdefault(str(b.get("key")).strip("{}").lower(), {})
                for ev in (b.get("ev") or {}).get("buckets") or []:
                    label = SYSMON_EVENTS.get(int(ev["key"]), f"event_{ev['key']}")
                    row[label] = row.get(label, 0) + ev["doc_count"]
        for t in tree:
            if t.get("guid"):
                t["activity"] = activity.get(t["guid"].strip("{}").lower(), {})
        return {"window": {"start": iso(s), "end": iso(e)}, "index": idx, "process_guid": guid,
                "ancestors": len(ancestors), "descendants": len(descendants),
                "untrusted_log_content": tree, "notes": notes,
                "order": "oldest ancestor first (negative depth), then the process (0), then children by level"}
