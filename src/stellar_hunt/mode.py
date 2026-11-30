"""Killswitch: the most restrictive of env, local MODE file and team URL wins.

Order of strictness: readonly < update. Anything unreadable or unknown is readonly.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable

import httpx

from .config import Profile

LEVEL = {"readonly": 0, "update": 1}
URL_TTL_S = 60


def _norm(value: str | None) -> str:
    v = (value or "").strip().lower()
    return v if v in LEVEL else "readonly"


class ModeError(PermissionError):
    pass


class ModeGuard:
    def __init__(self, profile: Profile, fetch: Callable[[str], str] | None = None,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.profile = profile
        self._fetch = fetch or self._http_fetch
        self._clock = clock
        self._url_value: str | None = None
        self._url_at = -1e9
        self._lock = threading.Lock()

    @staticmethod
    def _http_fetch(url: str) -> str:
        res = httpx.get(url, timeout=5.0, follow_redirects=True)
        res.raise_for_status()
        return res.text

    def _from_file(self) -> str | None:
        path = self.profile.config_dir / "MODE"
        if not path.exists():
            return None
        try:
            return _norm(path.read_text())
        except OSError:
            return "readonly"

    def _from_url(self) -> str | None:
        url = self.profile.killswitch_url
        if not url:
            return None
        with self._lock:
            if self._clock() - self._url_at >= URL_TTL_S:
                try:
                    self._url_value = _norm(self._fetch(url))
                except Exception:  # noqa: BLE001 - any failure is fail-closed
                    self._url_value = "readonly"
                self._url_at = self._clock()
            return self._url_value

    def effective(self) -> tuple[str, str]:
        candidates = [("env", _norm(self.profile.mode))]
        file_mode = self._from_file()
        if file_mode is not None:
            candidates.append(("file", file_mode))
        url_mode = self._from_url()
        if url_mode is not None:
            candidates.append(("url", url_mode))
        source, mode = min(candidates, key=lambda c: LEVEL[c[1]])
        return mode, source

    def require_update(self) -> None:
        mode, source = self.effective()
        if mode != "update":
            raise ModeError(f"write blocked: effective mode is readonly (set by {source})")
