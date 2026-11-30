"""Per-user, per-customer profile loading.

A profile lives at ``~/.config/stellar-hunt/<name>.env`` and holds the user's own
scoped API key. It is never part of the repository.
"""

from __future__ import annotations

import os
import re
import secrets
import stat
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_TOOLSETS = frozenset({"meta", "triage", "alerts", "entity", "logs", "hunt", "ops", "report"})
MODES = ("readonly", "update")
PII_MODES = ("strict", "standard", "off")
_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


class ConfigError(Exception):
    """Profile is missing, unsafe or incomplete."""


@dataclass
class Profile:
    name: str
    host: str
    api_key: str = field(repr=False)
    mode: str = "readonly"
    toolsets: set[str] = field(default_factory=lambda: set(DEFAULT_TOOLSETS))
    tenant_lock: str | None = None
    pii_mode: str = "strict"
    pii_salt: bytes = field(default=b"", repr=False)
    max_days: int = 90
    default_hours: int = 24
    default_size: int = 50
    max_size: int = 1000
    rate_per_sec: float = 5.0
    killswitch_url: str | None = None
    allow_response: bool = False
    username: str | None = None
    config_dir: Path = Path()
    state_dir: Path = Path()

    @property
    def base_url(self) -> str:
        return f"https://{self.host}"


def default_config_dir() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "stellar-hunt"


def default_state_dir() -> Path:
    base = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    return Path(base) / "stellar-hunt"


def _parse_env(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        out[key.strip()] = value
    return out


def _int(values: dict[str, str], key: str, default: int) -> int:
    try:
        return int(values.get(key) or default)
    except ValueError as exc:
        raise ConfigError(f"{key} must be an integer") from exc


def load_profile(name: str, config_dir: Path | None = None, state_dir: Path | None = None) -> Profile:
    if not _NAME_RE.match(name):
        raise ConfigError("profile name may only contain letters, digits, '-' and '_'")
    config_dir = config_dir or default_config_dir()
    path = config_dir / f"{name}.env"
    if not path.is_file():
        raise ConfigError(f"profile {path} not found; copy .env.example there and fill it in")

    perms = stat.S_IMODE(path.stat().st_mode)
    if perms & 0o077:
        raise ConfigError(f"profile {path} is readable by others (mode {oct(perms)}); run: chmod 600 {path}")

    values = _parse_env(path.read_text())
    host = values.get("STELLAR_HOST", "").strip()
    host = re.sub(r"^https?://", "", host).rstrip("/")
    api_key = values.get("STELLAR_API_KEY", "").strip()
    if not host or not api_key:
        raise ConfigError("STELLAR_HOST and STELLAR_API_KEY are required in the profile")

    salt = values.get("STELLAR_PII_SALT", "").strip()
    if not salt:
        salt = secrets.token_hex(32)
        with path.open("a") as fh:
            fh.write(f"\nSTELLAR_PII_SALT={salt}\n")
        os.chmod(path, 0o600)

    mode = values.get("STELLAR_MODE", "readonly").strip().lower()
    if mode not in MODES:
        mode = "readonly"
    pii_mode = values.get("STELLAR_PII", "strict").strip().lower()
    if pii_mode not in PII_MODES:
        pii_mode = "strict"

    toolsets_raw = values.get("STELLAR_TOOLSETS", "").strip()
    toolsets = {t.strip() for t in toolsets_raw.split(",") if t.strip()} or set(DEFAULT_TOOLSETS)

    try:
        rate = float(values.get("STELLAR_RATE_PER_SEC") or 5)
    except ValueError as exc:
        raise ConfigError("STELLAR_RATE_PER_SEC must be a number") from exc

    return Profile(
        name=name,
        host=host,
        api_key=api_key,
        mode=mode,
        toolsets=toolsets,
        tenant_lock=values.get("STELLAR_TENANT_LOCK") or None,
        pii_mode=pii_mode,
        pii_salt=salt.encode(),
        max_days=_int(values, "STELLAR_MAX_DAYS", 90),
        default_hours=_int(values, "STELLAR_DEFAULT_HOURS", 24),
        default_size=_int(values, "STELLAR_DEFAULT_SIZE", 50),
        max_size=_int(values, "STELLAR_MAX_SIZE", 1000),
        rate_per_sec=rate,
        killswitch_url=values.get("STELLAR_KILLSWITCH_URL") or None,
        allow_response=values.get("STELLAR_ALLOW_RESPONSE", "").lower() == "true",
        username=values.get("STELLAR_USERNAME") or None,
        config_dir=config_dir,
        state_dir=(state_dir or default_state_dir()) / name,
    )
