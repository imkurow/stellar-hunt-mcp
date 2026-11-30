"""Scoped API key -> short-lived JWT exchange.

Stellar Cyber treats the scoped API key as a refresh token. JWTs live 10 minutes;
we refresh at 9 minutes so a request never goes out with a token about to expire.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable

import httpx

TOKEN_PATH = "/connect/api/v1/access_token"  # noqa: S105 - URL path, not a secret
REFRESH_AFTER_S = 540


class TokenManager:
    def __init__(self, host: str, api_key: str, http: httpx.Client,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self._url = f"https://{host}{TOKEN_PATH}"
        self._api_key = api_key
        self._http = http
        self._clock = clock
        self._token: str | None = None
        self._issued = 0.0
        self._lock = threading.Lock()

    def get(self) -> str:
        with self._lock:
            if self._token is None or self._clock() - self._issued >= REFRESH_AFTER_S:
                self._token = self._fetch()
                self._issued = self._clock()
            return self._token

    def invalidate(self) -> None:
        with self._lock:
            self._token = None

    def _fetch(self) -> str:
        from .client import StellarError, short_message

        try:
            res = self._http.post(self._url, headers={"Authorization": f"Bearer {self._api_key}"})
        except httpx.HTTPError as exc:
            raise StellarError(0, TOKEN_PATH, f"cannot reach Stellar: {type(exc).__name__}") from exc
        if res.status_code != 200:
            hint = " (the profile's scoped API key is invalid, expired or revoked)" if res.status_code == 401 else ""
            raise StellarError(res.status_code, TOKEN_PATH, short_message(res) + hint)
        try:
            token = res.json()["access_token"]
        except (ValueError, KeyError, TypeError) as exc:
            raise StellarError(res.status_code, TOKEN_PATH, "token response has no access_token") from exc
        if not isinstance(token, str) or not token:
            raise StellarError(res.status_code, TOKEN_PATH, "empty access_token")
        return token
