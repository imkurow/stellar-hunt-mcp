"""Regression tests for the privacy findings of the production-readiness audit."""
import json
import stat

import pytest

from stellar_hunt.guards import GuardError
from stellar_hunt.privacy import Pseudonymizer, _is_private_ip, field_category

from .fakes import es, make_app

PII = {"event_data.targetusername": "USER", "user.name": "USER", "host.name": "HOST", "office365.userid": "USER",
       "srcip_host": "HOST", "dstip_host": "HOST", "srcip": "IP", "dstip": "IP", "srcip_username": "USER"}


@pytest.fixture
def pz(tmp_path):
    return Pseudonymizer(b"salt", tmp_path / "state" / "pii.db", "strict", PII)


def test_nested_dotted_fields_match_by_suffix(pz):
    doc = {"winlog": {"event_data": {"TargetUserName": "budi.s"}},
           "_source": {"user": {"name": "siti"}, "host": {"name": "fin-ws-07"}},
           "office365": {"UserId": "andi"}}
    out = json.dumps(pz.mask(doc))
    for leaked in ("budi.s", "siti", "fin-ws-07", "andi"):
        assert leaked not in out
    assert field_category({"user.name": "USER"}, "a.b.user.name.keyword") == "USER"


def test_documentation_ranges_are_public():
    assert not _is_private_ip("203.0.113.5")
    assert not _is_private_ip("198.51.100.7")
    assert not _is_private_ip("198.18.0.1")
    for ip in ("10.1.2.3", "172.20.0.1", "192.168.1.1", "100.64.1.1", "169.254.1.1", "fd00::1", "::ffff:10.0.0.1"):
        assert _is_private_ip(ip), ip


def test_public_fqdn_paired_with_public_ip_stays_visible(pz):
    out = pz.mask({"dstip": "45.33.32.156", "dstip_host": "c2.evil-domain.net",
                   "srcip": "10.0.0.5", "srcip_host": "fin-ws-07.acme.co.id"})
    assert out["dstip_host"] == "c2.evil-domain.net"
    assert out["srcip_host"].startswith("HOST_")
    # internal suffix stays masked even next to a public IP
    out = pz.mask({"dstip": "45.33.32.156", "dstip_host": "dc01.corp.local"})
    assert out["dstip_host"].startswith("HOST_")


def test_known_value_not_rewritten_inside_domain(pz):
    tok = pz.token("acme", "USER")
    s = pz.mask_text("user acme visited acme.com, then logged off as acme.")
    assert "acme.com" in s
    assert s.endswith(f"as {tok}.")


def test_known_value_after_domain_backslash(tmp_path):
    std = Pseudonymizer(b"salt", tmp_path / "s.db", "standard", PII)
    tok = std.token("budi.s", "USER")
    assert std.mask_text(r"CORP\budi.s logged on") == rf"CORP\{tok} logged on"


def test_unknown_token_rejected(pz):
    with pytest.raises(GuardError):
        pz.unmask("srcip:IP_0123456789abcdef")


def test_lucene_restore_by_position(pz):
    u = pz.token("budi.s", "USER")
    h = pz.token("fin ws", "HOST")

    def quote(v):
        return '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'
    assert pz.unmask(f"user:{u}", quote) == 'user:"budi.s"'
    assert pz.unmask(f'user:"{u}"', quote) == 'user:"budi.s"'
    assert pz.unmask(f'msg:"logon by {u} ok"', quote) == 'msg:"logon by budi.s ok"'
    assert pz.unmask(f"user:{u}*", quote) == r"user:budi.s*"
    assert pz.unmask(f"host:{h}*", quote) == r"host:fin\ ws*"


def test_case_variants_ored_in_lucene(pz):
    t1 = pz.token("BUDI", "USER")
    t2 = pz.token("budi", "USER")
    assert t1 == t2

    def quote(v):
        return f'"{v}"'
    out = pz.unmask(f"srcip_username:{t1}", quote)
    assert out in ('srcip_username:("BUDI" OR "budi")',)


def test_restored_short_value_is_remasked(profile):
    app, client = make_app(profile)
    tok = app.privacy.token("ab", "USER")       # too short for the known-values pass
    client.search_handler = lambda i, b: es([{"msg": "login ab ok", "srcip": "45.33.32.156"}])
    out = json.dumps(app.handlers["investigate_user"](value=tok))
    assert "login ab ok" not in out
    assert tok in out


def test_restored_value_enters_known(tmp_path):
    a = Pseudonymizer(b"salt", tmp_path / "p.db", "strict", PII)
    tok = a.token("rahasia01", "USER")
    b = Pseudonymizer(b"salt", tmp_path / "p.db", "strict", PII)   # fresh process: empty _known
    b.unmask(tok)
    assert b.mask_text("hello rahasia01") == f"hello {tok}"


def test_state_dir_and_db_owner_only(tmp_path):
    d = tmp_path / "state"
    d.mkdir(mode=0o755)
    Pseudonymizer(b"salt", d / "pii.db", "strict", PII)
    assert stat.S_IMODE(d.stat().st_mode) == 0o700
    assert stat.S_IMODE((d / "pii.db").stat().st_mode) == 0o600


def test_lookup_refreshes_last_seen_and_purge(tmp_path):
    pz = Pseudonymizer(b"salt", tmp_path / "p.db", "strict", PII)
    tok = pz.token("10.9.9.9", "IP")
    pz._db.execute("UPDATE pii SET last_seen=0")
    pz._db.commit()
    pz._touched.clear()
    pz.unmask(tok)
    row = pz._db.execute("SELECT last_seen FROM pii WHERE token=?", (tok,)).fetchone()
    assert row[0] > 0
    pz._db.execute("UPDATE pii SET last_seen=0")
    pz._db.commit()
    pz._purge()
    pz._cache.clear()
    with pytest.raises(GuardError):
        pz.unmask(tok)


def test_two_processes_same_db(tmp_path):
    a = Pseudonymizer(b"salt", tmp_path / "p.db", "strict", PII)
    b = Pseudonymizer(b"salt", tmp_path / "p.db", "strict", PII)
    assert a.token("10.1.1.1", "IP") == b.token("10.1.1.1", "IP")


def test_composite_agg_keys_masked(profile):
    app, client = make_app(profile)
    aggs = {"c": {"buckets": [{"key": {"u": "budi.s", "port": 443}, "doc_count": 3}],
                  "after_key": {"u": "budi.s", "port": 443}}}
    client.search_handler = lambda i, b: es([], total=3, aggs=aggs)
    out = app.handlers["raw_query"](index="aella-ser-*", body={"size": 0, "aggs": {"c": {"composite": {
        "sources": [{"u": {"terms": {"field": "srcip_username"}}}, {"port": {"terms": {"field": "dstport"}}}]}}}})
    dumped = json.dumps(out)
    assert "budi.s" not in dumped
    assert '"port": 443' in dumped


def test_alert_context_pivot_masked(profile):
    app, client = make_app(profile)
    alert = {"_id": "a1", "timestamp": 1_700_000_000_000, "srcip": "10.2.3.4", "srcip_username": "ab",
             "srcip_host": "pc1"}
    client.search_handler = lambda i, b: es([alert])
    out = json.dumps(app.handlers["alert_context"](alert_id="a1"))
    assert '"ab"' not in out and '"pc1"' not in out and "10.2.3.4" not in out
