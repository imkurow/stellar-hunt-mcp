import os
import stat
from pathlib import Path

import pytest

from stellar_hunt.config import ConfigError, load_profile


def write_profile(dir_, name="poc", body="", mode=0o600):
    path = dir_ / f"{name}.env"
    path.write_text(body)
    os.chmod(path, mode)
    return path


BASE = "STELLAR_HOST=https://poc.example.cloud/\nSTELLAR_API_KEY=k123\n"


def test_missing_file(tmp_path):
    with pytest.raises(ConfigError, match="not found"):
        load_profile("nope", config_dir=tmp_path)


def test_loose_permissions_rejected(tmp_path):
    write_profile(tmp_path, body=BASE, mode=0o644)
    with pytest.raises(ConfigError, match="chmod 600"):
        load_profile("poc", config_dir=tmp_path)


@pytest.mark.parametrize("body", ["STELLAR_API_KEY=k\n", "STELLAR_HOST=h\n"])
def test_required_keys(tmp_path, body):
    write_profile(tmp_path, body=body)
    with pytest.raises(ConfigError, match="required"):
        load_profile("poc", config_dir=tmp_path)


def test_defaults_and_host_normalised(tmp_path):
    write_profile(tmp_path, body=BASE + "STELLAR_PII_SALT=abc\n")
    p = load_profile("poc", config_dir=tmp_path)
    assert p.host == "poc.example.cloud"
    assert p.api_key == "k123"
    assert p.mode == "readonly"
    assert p.max_days == 90
    assert p.default_hours == 24
    assert p.default_size == 50
    assert p.max_size == 1000
    assert p.pii_mode == "strict"
    assert p.toolsets == {"meta", "triage", "alerts", "entity", "logs", "hunt", "ops", "report", "team"}
    assert p.tenant_lock is None


def test_invalid_mode_falls_back_to_readonly(tmp_path):
    write_profile(tmp_path, body=BASE + "STELLAR_MODE=yolo\nSTELLAR_PII_SALT=abc\n")
    assert load_profile("poc", config_dir=tmp_path).mode == "readonly"


def test_salt_generated_and_persisted(tmp_path):
    path = write_profile(tmp_path, body=BASE)
    p1 = load_profile("poc", config_dir=tmp_path)
    assert len(p1.pii_salt) >= 16
    assert "STELLAR_PII_SALT=" in path.read_text()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    p2 = load_profile("poc", config_dir=tmp_path)
    assert p1.pii_salt == p2.pii_salt


def test_quotes_and_comments(tmp_path):
    write_profile(tmp_path, body='# c\nSTELLAR_HOST="h.example"\nSTELLAR_API_KEY=\'k\'\nSTELLAR_PII_SALT=s\n'
                  'STELLAR_TOOLSETS=meta, triage\n')
    p = load_profile("poc", config_dir=tmp_path)
    assert p.host == "h.example"
    assert p.api_key == "k"
    assert p.toolsets == {"meta", "triage"}


def test_profile_name_cannot_escape_dir(tmp_path):
    with pytest.raises(ConfigError, match="profile name"):
        load_profile("../etc/passwd", config_dir=tmp_path)


@pytest.mark.parametrize("body", ["STELLAR_MAX_DAYS=0", "STELLAR_MAX_DAYS=9999", "STELLAR_MAX_SIZE=0",
                                  "STELLAR_DEFAULT_SIZE=5000", "STELLAR_RATE_PER_SEC=0",
                                  "STELLAR_DEFAULT_HOURS=0"])
def test_out_of_range_values_rejected(tmp_path, body):
    write_profile(tmp_path, body=f"STELLAR_HOST=h\nSTELLAR_API_KEY=k\n{body}\n")
    with pytest.raises(ConfigError):
        load_profile("poc", config_dir=tmp_path, state_dir=tmp_path / "s")


def test_unwritable_profile_without_salt_is_config_error(tmp_path, monkeypatch):
    write_profile(tmp_path, body="STELLAR_HOST=h\nSTELLAR_API_KEY=k\n")
    real_open = Path.open

    def deny(self, mode="r", *a, **k):
        if "a" in mode:
            raise PermissionError(13, "Permission denied")
        return real_open(self, mode, *a, **k)
    monkeypatch.setattr(Path, "open", deny)
    with pytest.raises(ConfigError):
        load_profile("poc", config_dir=tmp_path, state_dir=tmp_path / "s")
