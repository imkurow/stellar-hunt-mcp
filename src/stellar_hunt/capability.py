"""Startup probe: which Stellar endpoints does this user's key actually allow?"""

from __future__ import annotations

import time
from dataclasses import asdict, dataclass

from .client import StellarClient, StellarError

PROBE_TIMEOUT_S = 10.0
# Only a definite "not allowed / not here" hides tools. Anything else (timeouts, 5xx, throttling)
# is transient: tools stay registered and the probe result is marked unverified.
HIDE_STATUSES = {401, 403, 404}


@dataclass
class Cap:
    ok: bool
    status: int
    reason: str = ""
    verified: bool = True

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
        "users": ("GET", "/connect/api/v1/users", None),
        "user_activities": ("GET", "/connect/api/v1/user_activities", {"limit": 1}),
    }


def probe(client: StellarClient, time_field: str = "timestamp") -> dict[str, Cap]:
    caps: dict[str, Cap] = {}
    try:
        client.tokens.get()
    except StellarError as exc:
        if exc.status in HIDE_STATUSES:
            reason = f"API key rejected: {exc.message}"
            return {name: Cap(False, exc.status, reason) for name in _probes(time_field)}
        # Stellar unreachable at startup: register everything; calls will report the real error.
        reason = f"unverified: could not reach Stellar at startup ({exc.message})"
        return {name: Cap(True, exc.status, reason, verified=False) for name in _probes(time_field)}

    for name, (method, target, arg) in _probes(time_field).items():
        try:
            if method == "SEARCH":
                client.search(target, arg, retry=False, timeout=PROBE_TIMEOUT_S)
            else:
                client.get(target, params=arg, retry=False, timeout=PROBE_TIMEOUT_S)
            caps[name] = Cap(True, 200)
        except StellarError as exc:
            if exc.status in HIDE_STATUSES:
                reason = {401: "API key rejected", 403: "your Stellar role does not allow this endpoint",
                          404: "endpoint not available on this Stellar version"}[exc.status]
                caps[name] = Cap(False, exc.status, f"{reason} ({exc.endpoint})")
            else:
                caps[name] = Cap(True, exc.status, f"unverified: {exc.message} ({exc.endpoint})", verified=False)
    return caps
