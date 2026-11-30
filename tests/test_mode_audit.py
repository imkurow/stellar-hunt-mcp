import json
import os
import time

import pytest

from stellar_hunt.audit import AuditLog
from stellar_hunt.fields import load_fields
from stellar_hunt.mode import ModeError, ModeGuard


def test_default_readonly(profile):
    assert ModeGuard(profile).effective() == ("readonly", "env")


def test_file_overrides_env_when_stricter(profile):
    profile.mode = "update"
    (profile.config_dir / "MODE").write_text("readonly\n")
    assert ModeGuard(profile).effective() == ("readonly", "file")


def test_file_cannot_loosen_env(profile):
    (profile.config_dir / "MODE").write_text("update")
    assert ModeGuard(profile).effective()[0] == "readonly"


def test_garbage_file_is_readonly(profile):
    profile.mode = "update"
    (profile.config_dir / "MODE").write_text("¯\\_(ツ)_/¯")
    assert ModeGuard(profile).effective() == ("readonly", "file")


def test_url_unreachable_fail_closed(profile):
    profile.mode = "update"
    profile.killswitch_url = "https://team.example/mode"

    def boom(url):
        raise OSError("down")
    assert ModeGuard(profile, fetch=boom).effective() == ("readonly", "url")


def test_url_update_and_env_update(profile):
    profile.mode = "update"
    profile.killswitch_url = "https://team.example/mode"
    g = ModeGuard(profile, fetch=lambda u: "update\n")
    assert g.effective()[0] == "update"
    g.require_update()


def test_url_cached_for_ttl(profile):
    profile.mode = "update"
    profile.killswitch_url = "https://team.example/mode"
    calls = []
    t = [0.0]
    g = ModeGuard(profile, fetch=lambda u: calls.append(u) or "update", clock=lambda: t[0])
    g.effective()
    g.effective()
    assert len(calls) == 1
    t[0] = 61
    g.effective()
    assert len(calls) == 2


def test_file_reread_every_call(profile):
    profile.mode = "update"
    g = ModeGuard(profile)
    assert g.effective()[0] == "update"
    (profile.config_dir / "MODE").write_text("readonly")
    with pytest.raises(ModeError, match="file"):
        g.require_update()


def test_audit_writes_and_purges(tmp_path):
    old = tmp_path / "audit-2020-01-01.jsonl"
    old.write_text("{}\n")
    past = time.time() - 100 * 86400
    os.utime(old, (past, past))
    log = AuditLog(tmp_path)
    assert not old.exists()
    log.record(tool="list_cases", params={"q": "USER_1a2b3c4d"}, status="ok", count=3)
    files = list(tmp_path.glob("audit-*.jsonl"))
    assert len(files) == 1
    entry = json.loads(files[0].read_text().splitlines()[0])
    assert entry["tool"] == "list_cases"
    assert entry["params"]["q"] == "USER_1a2b3c4d"
    assert oct(files[0].stat().st_mode & 0o777) == "0o600"


def test_fields_defaults_and_override(tmp_path):
    f = load_fields()
    assert f.time_field == "timestamp"
    assert f.index("alerts") == "aella-ser-*"
    assert "srcip" in f.entity("ip")
    assert f.pii_fields["srcip_username"] == "USER"
    over = tmp_path / "o.yaml"
    over.write_text("indices:\n  alerts: aella-custom-*\npii_fields:\n  foo: HOST\n")
    f2 = load_fields(over)
    assert f2.index("alerts") == "aella-custom-*"
    assert f2.index("windows") == "aella-wineventlog-*"
    assert f2.pii_fields["foo"] == "HOST"
    assert f2.pii_fields["srcip"] == "IP"
