"""Startup probe: which Stellar endpoints does this user's key actually allow?"""

from __future__ import annotations

import time
from dataclasses import asdict, dataclass

from .client import StellarClient, StellarError


@dataclass
class Cap:
    ok: bool
    status: int
    reason: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def _probes(time_field: str) -> dict[str, tuple]:
    now_ms = int(time.time() * 1000)
    return {
        "cases": ("GET", "/connect/api/v1/cases", {"limit": 1}),
        "data": ("SEARCH", "aella-ser-*", {"size": 0, "timeout": "10s", "track_total_hits": False,
                                           "query": {"range": {time_field: {"gte": now_ms - 3_600_000,
                                                                                 "lte": now_ms}}}}),
        "tenants": ("GET", "/connect/api/v1/tenants", None),
        "connectors": ("GET", "/connect/api/v1/connector", None),
        "sensors": ("GET", "/connect/api/v1/data_sensors", None),
        "queries": ("GET", "/connect/api/v1/queries", None),
    }


def probe(client: StellarClient, time_field: str = "timestamp") -> dict[str, Cap]:
    caps: dict[str, Cap] = {}
    try:
        client.tokens.get()
    except StellarError as exc:
        reason = f"cannot obtain access token: {exc.message}"
        return {name: Cap(False, exc.status, reason) for name in _probes(time_field)}

    for name, (method, target, arg) in _probes(time_field).items():
        try:
            if method == "SEARCH":
                client.search(target, arg)
            else:
                client.get(target, params=arg)
            caps[name] = Cap(True, 200)
        except StellarError as exc:
            reason = {403: "your Stellar role does not allow this endpoint",
                      404: "endpoint not available on this Stellar version"}.get(exc.status, exc.message)
            caps[name] = Cap(False, exc.status, f"{reason} ({exc.endpoint})")
    return caps
