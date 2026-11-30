from pathlib import Path

import pytest

from stellar_hunt.config import Profile

HOST = "poc.example.cloud"
BASE = f"https://{HOST}"


@pytest.fixture
def profile(tmp_path: Path) -> Profile:
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    return Profile(
        name="test",
        host=HOST,
        api_key="scoped-key",
        pii_salt=b"salt",
        rate_per_sec=1000,
        config_dir=cfg,
        state_dir=tmp_path / "state",
    )
