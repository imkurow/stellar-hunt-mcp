"""HTTP client for the Stellar Cyber public API."""

from __future__ import annotations

import contextlib
import contextvars
import random
import threading
import time
from collections.abc import Callable, Iterator
from typing import Any
from urllib.parse import quote

import httpx

from . import __version__
from .auth import TokenManager
from .config import Profile

RETRY_STATUSES = {429, 502, 503, 504}
# A search that timed out (client timeout or 504) is still running on the cluster; retrying it
# only stacks more load. Searches retry on throttling/unavailable answers only.
SEARCH_RETRY_STATUSES = {429, 502, 503}
MAX_ATTEMPTS = 4
MAX_REQUESTS_PER_CALL = 30

_BUDGET_LOCK = threading.Lock()
_budget: contextvars.ContextVar[list[int] | None] = contextvars.ContextVar("stellar_request_budget", default=None)


@contextlib.contextmanager
def request_budget(limit: int = MAX_REQUESTS_PER_CALL) -> Iterator[None]:
    """Cap the HTTP requests (retries included) one tool call may make."""
    token = _budget.set([limit, limit])
    try:
        yield
    finally:
        _budget.reset(token)


class StellarError(Exception):
    def __init__(self, status: int, endpoint: str, message: str) -> None:
        super().__init__(f"Stellar API {status} on {endpoint}: {message}")
        self.status = status
        self.endpoint = endpoint
        self.message = message

    def to_dict(self) -> dict[str, Any]:
        hint = {
            0: "network problem reaching Stellar; check host and connectivity",
            401: "authentication failed; check the scoped API key",
            403: "your Stellar role does not allow this endpoint; ask a Stellar admin",
            404: "endpoint not found on this Stellar version",
            500: "server error inside Stellar; retry later or contact Stellar support",
        }.get(self.status, "")
        return {"error": "stellar_api", "status": self.status, "endpoint": self.endpoint,
                "message": self.message, "hint": hint}


def short_message(res: httpx.Response, limit: int = 200) -> str:
    text = res.text or ""
    if text.lstrip().lower().startswith(("<!doctype", "<html")):
        text = f"HTML error page (HTTP {res.status_code})"
    text = " ".join(text.split())
    return text[:limit]


class _RateLimiter:
    def __init__(self, per_sec: float, clock: Callable[[], float], sleep: Callable[[float], None]) -> None:
        self._interval = 1.0 / per_sec if per_sec > 0 else 0.0
        self._clock = clock
        self._sleep = sleep
        self._next = 0.0
        self._lock = threading.Lock()

    def wait(self) -> None:
        if not self._interval:
            return
        with self._lock:
            now = self._clock()
            if now < self._next:
                self._sleep(self._next - now)
                now = self._next
            self._next = now + self._interval


class StellarClient:
    def __init__(self, profile: Profile, http: httpx.Client | None = None,
                 sleep: Callable[[float], None] = time.sleep,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.profile = profile
        self._http = http or httpx.Client(
            timeout=httpx.Timeout(60.0, connect=10.0),
            verify=True,
            headers={"User-Agent": f"stellar-hunt-mcp/{__version__}", "Accept": "application/json"},
        )
        self._sleep = sleep
        self.tokens = TokenManager(profile.host, profile.api_key, self._http, clock=clock)
        self._limiter = _RateLimiter(profile.rate_per_sec, clock, sleep)

    def close(self) -> None:
        self._http.close()

    def get(self, path: str, params: dict[str, Any] | None = None, *, retry: bool = True,
            timeout: float | None = None) -> Any:
        return self._request("GET", path, params=params, retry=retry, timeout=timeout)

    def post(self, path: str, json: Any = None, params: dict[str, Any] | None = None,
             retry: bool = False) -> Any:
        return self._request("POST", path, params=params, json=json, retry=retry)

    def search(self, index: str, body: dict[str, Any], *, retry: bool = True,
               timeout: float | None = None) -> dict[str, Any]:
        # Stellar's data passthrough accepts GET with a JSON body only ("Cannot POST").
        path = f"/connect/api/data/{quote(index, safe='*,-_.')}/_search"
        return self._request("GET", path, json=body, retry=retry, timeout=timeout, heavy=True)

    def _spend(self, path: str) -> None:
        left = _budget.get()
        if left is None:
            return
        with _BUDGET_LOCK:  # tools may page in worker threads that share the call's budget
            self._spend_locked(path, left)

    @staticmethod
    def _spend_locked(path: str, left: list[int]) -> None:
        if left[0] <= 0:
            raise StellarError(429, path, f"this tool call reached its limit of {left[1]} API "
                                          "requests; narrow the query or split the work")
        left[0] -= 1

    def _request(self, method: str, path: str, *, params=None, json=None, retry: bool,
                 timeout: float | None = None, heavy: bool = False) -> Any:
        url = f"{self.profile.base_url}{path}"
        statuses = SEARCH_RETRY_STATUSES if heavy else RETRY_STATUSES
        extra = {"timeout": timeout} if timeout is not None else {}
        refreshed = False
        attempt = 0
        while True:
            attempt += 1
            self._spend(path)
            self._limiter.wait()
            headers = {"Authorization": f"Bearer {self.tokens.get()}"}
            try:
                res = self._http.request(method, url, params=params, json=json, headers=headers, **extra)
            except httpx.TimeoutException as exc:
                if retry and not heavy and attempt < MAX_ATTEMPTS:
                    self._backoff(attempt)
                    continue
                raise StellarError(0, path, "request timed out (narrow the time range or query)") from exc
            except httpx.HTTPError as exc:
                raise StellarError(0, path, f"cannot reach Stellar: {type(exc).__name__}") from exc

            if res.status_code == 401 and not refreshed:
                refreshed = True
                self.tokens.invalidate()
                continue
            if res.status_code in statuses and retry and attempt < MAX_ATTEMPTS:
                self._backoff(attempt, res.headers.get("Retry-After"))
                continue
            if res.status_code >= 400:
                raise StellarError(res.status_code, path, short_message(res))
            if not res.content:
                return None
            try:
                return res.json()
            except ValueError as exc:
                raise StellarError(res.status_code, path, "non-JSON response from Stellar") from exc

    def _backoff(self, attempt: int, retry_after: str | None = None) -> None:
        delay = min(8.0, 0.5 * 2 ** (attempt - 1)) + random.uniform(0, 0.25)  # noqa: S311
        if retry_after and retry_after.isdigit():
            delay = min(30.0, float(retry_after))
        self._sleep(delay)
