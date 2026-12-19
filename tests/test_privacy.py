import re
import stat

import pytest

from stellar_hunt.privacy import Pseudonymizer, redact

PII_FIELDS = {"srcip_username": "USER", "user.name": "USER", "srcip_host": "HOST", "srcip": "IP",
              "dstip": "IP", "email": "EMAIL"}
TOKEN_RE = re.compile(r"^(EMAIL|USER|HOST|IP|MAC|PHONE|NIK|CARD)_[0-9a-f]{16,32}$")


@pytest.fixture
def pz(tmp_path):
    return Pseudonymizer(b"salt-a", tmp_path / "pii.db", "strict", PII_FIELDS)


def test_redact_secret_keys_and_connector_configuration():
    out = redact({"name": "okta", "configuration": '{"username":"svc","password":"p"}',
                  "password": "p", "api_key": "k", "nested": {"client_secret": "s", "ok": 1},
                  "active": True})
    assert out["configuration"] == "[REDACTED]"
    assert out["password"] == "[REDACTED]"
    assert out["api_key"] == "[REDACTED]"
    assert out["nested"]["client_secret"] == "[REDACTED]"
    assert out["nested"]["ok"] == 1
    assert out["name"] == "okta"
    assert out["active"] is True


def test_redact_free_text():
    s = redact("curl -H 'Authorization: Bearer abc.def.ghi' password=hunter2 token: x9y8z7w6v5u4t3")  # gitleaks:allow
    assert "abc.def.ghi" not in s
    assert "hunter2" not in s
    assert "x9y8z7w6v5u4t3" not in s
    # prose after "token:" is not a secret
    assert redact("token: cannot refresh") == "token: cannot refresh"
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl"
    assert jwt not in redact(f"token was {jwt}")


def test_same_value_same_token(pz):
    a = pz.mask({"email": "John.Doe@cust.com"})["email"]
    b = pz.mask({"email": "john.doe@cust.com"})["email"]
    assert a == b
    assert TOKEN_RE.match(a)


def test_salt_separates_customers(tmp_path):
    a = Pseudonymizer(b"salt-a", tmp_path / "a.db", "strict", PII_FIELDS).token("x@y.com", "EMAIL")
    b = Pseudonymizer(b"salt-b", tmp_path / "b.db", "strict", PII_FIELDS).token("x@y.com", "EMAIL")
    assert a != b


def test_public_ip_kept_private_ip_masked(pz):
    out = pz.mask({"srcip": "10.1.2.3", "dstip": "8.8.8.8",
                   "msg": "conn 192.168.1.5 -> 1.1.1.1 and 100.64.3.4, lo 127.0.0.1"})
    assert out["srcip"].startswith("IP_")
    assert out["dstip"] == "8.8.8.8"
    assert "192.168.1.5" not in out["msg"]
    assert "100.64.3.4" not in out["msg"]
    assert "1.1.1.1" in out["msg"]
    assert "127.0.0.1" in out["msg"]


def test_nik_card_phone_email_mac_in_text(pz):
    text = ("nik 3174012345678901 card 4111 1111 1111 1111 bad 4111111111111112 "
            "hp 081234567890 mail a.b@corp.co.id mac 00:1A:2B:3C:4D:5E")
    out = pz.mask({"msg": text})["msg"]
    assert "3174012345678901" not in out
    assert "4111 1111 1111 1111" not in out
    assert "081234567890" not in out
    assert "a.b@corp.co.id" not in out
    assert "00:1A:2B:3C:4D:5E" not in out


def test_luhn_invalid_16_digit_is_nik_not_card(pz):
    out = pz.mask({"msg": "id 4111111111111112"})["msg"]
    assert "NIK_" in out


def test_structured_nested_and_dotted(pz):
    out = pz.mask({"user": {"name": "budi"}, "srcip_username": "CORP\\budi", "srcip_host": "FIN-LAP-07"})
    assert out["user"]["name"].startswith("USER_")
    assert out["srcip_username"].startswith("USER_")
    assert out["srcip_host"].startswith("HOST_")


def test_domain_user_in_free_text_strict(pz):
    out = pz.mask({"cmd": r"runas /user:CORP\budi.s cmd.exe"})["cmd"]
    assert "budi.s" not in out


def test_observable_type_value_pairs(pz):
    out = pz.mask({"observables": [{"type": "user", "value": "budi"}, {"type": "ip", "value": "10.0.0.9"},
                                   {"type": "domain", "value": "evil.com"}]})
    obs = out["observables"]
    assert obs[0]["value"].startswith("USER_")
    assert obs[1]["value"].startswith("IP_")
    assert obs[2]["value"] == "evil.com"


def test_ids_not_mangled(pz):
    out = pz.mask({"_id": "6b0cfe5eea6597d6cf187117", "stellar_uuid": "1234567890123456",
                   "cust_id": "0a1b2c3d4e5f60718293a4b5c6d7e8f9", "timestamp": 1796017537518})
    assert out["stellar_uuid"] == "1234567890123456"
    assert out["_id"] == "6b0cfe5eea6597d6cf187117"
    assert out["timestamp"] == 1796017537518


def test_unmask_roundtrip(pz):
    tok = pz.mask({"srcip_username": "budi"})["srcip_username"]
    assert pz.unmask(f"srcip_username:{tok} AND x") == "srcip_username:budi AND x"
    assert pz.unmask("USER_deadbeef") == "USER_deadbeef"  # unknown token stays


def test_unmask_survives_restart(tmp_path):
    a = Pseudonymizer(b"s", tmp_path / "p.db", "strict", PII_FIELDS)
    tok = a.token("budi", "USER")
    b = Pseudonymizer(b"s", tmp_path / "p.db", "strict", PII_FIELDS)
    assert b.unmask(tok) == "budi"


def test_db_permissions(tmp_path):
    Pseudonymizer(b"s", tmp_path / "p.db", "strict", PII_FIELDS).token("x", "USER")
    assert stat.S_IMODE((tmp_path / "p.db").stat().st_mode) == 0o600


def test_off_mode_noop(tmp_path):
    pz = Pseudonymizer(b"s", tmp_path / "p.db", "off", PII_FIELDS)
    data = {"email": "a@b.com", "msg": "10.0.0.1"}
    assert pz.mask(data) == data


def test_standard_mode_skips_phone_and_domain_user(tmp_path):
    pz = Pseudonymizer(b"s", tmp_path / "p.db", "standard", PII_FIELDS)
    out = pz.mask({"msg": r"hp 081234567890 CORP\budi a@b.com"})["msg"]
    assert "081234567890" in out
    assert "a@b.com" not in out


def test_tokens_not_double_masked(pz):
    tok = pz.token("a@b.com", "EMAIL")
    assert pz.mask({"email": tok, "msg": f"see {tok}"}) == {"email": tok, "msg": f"see {tok}"}


@pytest.mark.parametrize("text", [
    r"C:\Program Files\Microsoft Office\winword.exe",
    r"C:\Program Files (x86)\Trend Micro\Apex One\x.exe",
    r"%ProgramFiles%\Some Vendor\agent.exe",
    r"\\fs01\Shared Data\Finance Team\q4.xlsx",
    r"C:\Windows\Temp\0B1B2C3D-1A2B-4C5D-A3E7-E75CAC981B6B\DismHost.exe",
])
def test_spaced_path_segments_are_not_domain_users(pz, text):
    assert pz.mask_text(text) == text


@pytest.mark.parametrize("text, secret", [
    (r"User CORP\alice logged on", "alice"),
    (r"C:\x\a.exe run by CORP\alice", "alice"),
    (r"C:\Windows\System32\svchost.exe -k netsvcs CORP\bob", "bob"),
    (r"C:\Users\carol\Desktop\HOW_TO_DECRYPT.txt", "carol"),
    (r'"C:\Users\frank\AppData\x.exe"', "frank"),
    (r"/home/eve/.ssh/id_rsa", "eve"),
])
def test_domain_users_and_profile_paths_are_masked(pz, text, secret):
    assert secret not in pz.mask_text(text)


def test_shared_profile_folders_stay_readable(pz):
    assert pz.mask_text(r"C:\Users\Public\rclone.exe") == r"C:\Users\Public\rclone.exe"
    assert pz.mask_text(r"C:\Users\Default\NTUSER.DAT") == r"C:\Users\Default\NTUSER.DAT"
