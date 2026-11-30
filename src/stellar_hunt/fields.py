"""Field mapping loader (package default deep-merged with per-profile override)."""

from __future__ import annotations

from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any

import yaml


def _deep_merge(base: dict, extra: dict) -> dict:
    out = dict(base)
    for k, v in extra.items():
        out[k] = _deep_merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out


def _as_list(v: Any) -> list[str]:
    if v is None:
        return []
    return [v] if isinstance(v, str) else list(v)


@dataclass
class Fields:
    raw: dict[str, Any]

    @property
    def time_field(self) -> str:
        return self.raw.get("time_field", "timestamp")

    @property
    def tenant_field(self) -> str:
        return self.raw.get("tenant_field", "tenantid")

    def index(self, name: str) -> str:
        return self.raw["indices"].get(name, name)

    def alert(self, name: str) -> str:
        return _as_list(self.raw["alert_fields"].get(name))[0]

    def alert_list(self, name: str) -> list[str]:
        return _as_list(self.raw["alert_fields"].get(name))

    def entity(self, kind: str) -> list[str]:
        return _as_list(self.raw["entity_fields"].get(kind))

    def preset(self, name: str) -> dict[str, str]:
        return self.raw["presets"][name]

    @property
    def pii_fields(self) -> dict[str, str]:
        return dict(self.raw.get("pii_fields") or {})


def load_fields(override: Path | None = None) -> Fields:
    base = yaml.safe_load(resources.files("stellar_hunt").joinpath("fields.yaml").read_text())
    if override and override.is_file():
        base = _deep_merge(base, yaml.safe_load(override.read_text()) or {})
    return Fields(base)
