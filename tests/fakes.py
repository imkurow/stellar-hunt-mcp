"""In-memory stand-ins for the Stellar client."""

from __future__ import annotations

from typing import Any

from stellar_hunt.app import App
from stellar_hunt.capability import Cap
from stellar_hunt.client import StellarError
from stellar_hunt.server import MODULES

ALL_CAPS = ("cases", "data", "tenants", "connectors", "sensors", "queries", "users", "user_activities")


class FakeTokens:
    def get(self) -> str:
        return "h.eyJ1c2VybmFtZSI6ICJhbmFseXN0MSJ9.s"

    def invalidate(self) -> None:
        pass


class FakeClient:
    def __init__(self) -> None:
        self.tokens = FakeTokens()
        self.gets: list[tuple[str, dict | None]] = []
        self.searches: list[tuple[str, dict]] = []
        self.get_routes: dict[str, Any] = {}
        self.search_handler = lambda index, body: {"hits": {"total": {"value": 0}, "hits": []}}

    def get(self, path: str, params: dict | None = None, **_: Any) -> Any:
        self.gets.append((path, params))
        if path not in self.get_routes:
            raise StellarError(404, path, "not mocked")
        r = self.get_routes[path]
        return r(params) if callable(r) else r

    def search(self, index: str, body: dict, **_: Any) -> dict:
        self.searches.append((index, body))
        return self.search_handler(index, body)


def make_app(profile, caps_ok=ALL_CAPS, client: FakeClient | None = None) -> tuple[App, FakeClient]:
    client = client or FakeClient()
    caps = {name: Cap(name in caps_ok, 200 if name in caps_ok else 403, "" if name in caps_ok else "forbidden")
            for name in ALL_CAPS}
    app = App(profile, client=client, caps=caps)
    for module in MODULES:
        module.register(app)
    return app, client


def es(docs: list[dict] | None = None, total: int | None = None, aggs: dict | None = None) -> dict:
    docs = docs or []
    return {"hits": {"total": {"value": len(docs) if total is None else total},
                     "hits": [{"_id": d.get("_id", str(i)), "_index": "aella-ser-1", "_source": d,
                               "sort": [i]} for i, d in enumerate(docs)]},
            "aggregations": aggs or {}}
