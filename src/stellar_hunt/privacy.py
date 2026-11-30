"""Secret redaction and reversible PII pseudonymization.

PII never leaves this process in clear text: values are replaced with stable tokens
(``USER_1a2b3c4d5e6f7a8b``). The token -> value map stays in a local sqlite file so the
server can translate tokens back when the model uses them as tool inputs.

Masking runs in two phases: first every value found in a known PII field is tokenized,
then every string (and dict key) is scanned with regexes *and* for any value already
known to be PII, so a username seen in ``srcip_username`` is also hidden inside raw logs,
echoed queries, aggregation keys and error messages.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import os
import re
import sqlite3
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

CATEGORIES = ("EMAIL", "USER", "HOST", "IP", "MAC", "PHONE", "NIK", "CARD")
TOKEN_RE = re.compile(r"(?<![0-9A-Za-z_])(?:EMAIL|USER|HOST|IP|MAC|PHONE|NIK|CARD)_[0-9a-f]{16,32}(?![0-9a-f])")
QUOTED_TOKEN_RE = re.compile(r'"?' + TOKEN_RE.pattern + r'"?')
RETENTION_S = 30 * 86400
TOKEN_LENGTHS = (16, 24, 32)

# ---- secrets ---------------------------------------------------------------
_SECRET_KEYS = {"password", "passwd", "pwd", "secret", "client_secret", "secret_key", "token", "access_token",
                "refresh_token", "auth_token", "id_token", "api_key", "apikey", "api_token", "authorization",
                "private_key", "credential", "credentials", "configuration", "bearer", "session_token"}
_SECRET_SUFFIXES = ("_password", "_passwd", "_secret", "_token", "_api_key", "_apikey", "_private_key",
                    "_credential", "_credentials")
_SECRET_TEXT_RES = [
    (re.compile(r"(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{4,}", re.I), r"\1 [REDACTED]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}"), "[REDACTED_JWT]"),
    (re.compile(r"((?:passw(?:or)?d|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|token)\s*[=:]\s*)"
                r"(\"[^\"]*\"|'[^']*'|[^\s,;&]+)", re.I), r"\1[REDACTED]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
     "[REDACTED_PRIVATE_KEY]"),
]


def _is_secret_key(key: str) -> bool:
    k = key.lower()
    return k in _SECRET_KEYS or k.endswith(_SECRET_SUFFIXES)


def _redact_text(s: str) -> str:
    for rx, repl in _SECRET_TEXT_RES:
        s = rx.sub(repl, s)
    return s


def redact(obj: Any) -> Any:
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if isinstance(k, str) and _is_secret_key(k) and v not in (None, "", True, False):
                out[k] = "[REDACTED]"
            else:
                out[k] = redact(v)
        return out
    if isinstance(obj, list):
        return [redact(v) for v in obj]
    if isinstance(obj, str):
        return _redact_text(obj)
    return obj


# ---- PII patterns ----------------------------------------------------------
_HEX = "0-9A-Fa-f"
_EMAIL_RE = re.compile(r"(?<![\w.+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_MAC_RE = re.compile(rf"(?<![{_HEX}:-])(?:[{_HEX}]{{2}}[:-]){{5}}[{_HEX}]{{2}}(?![{_HEX}:-])")
_CARD_RE = re.compile(rf"(?<![{_HEX}_-])(?:\d[ -]?){{12,18}}\d(?![{_HEX}_-])")
_NIK_RE = re.compile(rf"(?<![{_HEX}_])\d{{16}}(?![{_HEX}_])")
_PHONE_RE = re.compile(rf"(?<![{_HEX}+_])(?:\+62|62|0)8\d{{7,11}}(?![{_HEX}_])")
_DOMAIN_USER_RE = re.compile(r"(?<![\w\\/])([A-Za-z][A-Za-z0-9-]{1,14})\\([A-Za-z0-9._$-]{2,64})(?![\w\\/$])")
_USER_KV_RE = re.compile(r"\b((?:user(?:name)?|account|login)\s*[=:]\s*\"?)([A-Za-z0-9._@$-]{2,64})", re.I)
_WIN_KV_RE = re.compile(
    r"\b((Account Name|Workstation Name|Source Workstation|Computer Name|Client Name|TargetUserName|"
    r"SubjectUserName|WorkstationName|ComputerName|User Name|Logon Account|Security ID)\s*[:=]\s*\"?)"
    r"([^\s\",;]{2,128})", re.I)
_SSH_USER_RE = re.compile(r"\b((?:password|publickey|keyboard-interactive) for (?:invalid user )?|"
                          r"Invalid user |user )([A-Za-z0-9._-]{2,32})(?= from\b)")
_CGNAT = ipaddress.ip_network("100.64.0.0/10")
# Exact identifier keys whose values must stay untouched (record ids, epochs).
_SKIP_KEYS = {"_id", "_index", "stellar_uuid", "cust_id", "tenantid", "tenant_id", "org_id", "ticket_id",
              "timestamp", "created_at", "modified_at", "closed_at", "acknowledged_at", "id", "next_cursor",
              "sort"}
_OBS_TYPES = {"user": "USER", "username": "USER", "account": "USER", "host": "HOST", "hostname": "HOST",
              "ip": "IP", "srcip": "IP", "dstip": "IP", "email": "EMAIL", "mac": "MAC"}
# Built-in/service identities are not personal data and are useful signal in investigations.
_NOT_PII = {"admin", "administrator", "root", "system", "nt authority", "nt authority\\system", "guest", "user",
            "users", "service", "local service", "network service", "anonymous logon", "-", "n/a", "na",
            "unknown", "null", "none", "localhost", "dwm-1", "umfd-0", "umfd-1"}
_KNOWN_CATS = ("USER", "HOST", "EMAIL")


def _is_private_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast:
        return False
    if ip.version == 4 and ip in _CGNAT:
        return True
    return ip.is_private and not ip.is_reserved


def _looks_like_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _luhn(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def field_category(pii_fields: dict[str, str], field: str | None) -> str | None:
    if not field:
        return None
    base = field.removesuffix(".keyword").lower()
    return pii_fields.get(base) or pii_fields.get(base.rsplit(".", 1)[-1])


class Pseudonymizer:
    def __init__(self, salt: bytes, db_path: Path, mode: str, pii_fields: dict[str, str]) -> None:
        self.salt = salt
        self.mode = mode
        self.pii_fields = {k.lower(): v for k, v in pii_fields.items()}
        self._cache: dict[str, str] = {}      # token -> value
        self._known: dict[str, str] = {}      # lower(value) -> token, for USER/HOST/EMAIL
        self._known_re: re.Pattern | None = None
        self._known_size = -1
        self._lock = threading.RLock()
        db_path.parent.mkdir(parents=True, exist_ok=True)
        if not db_path.exists():
            db_path.touch(mode=0o600)
        os.chmod(db_path, 0o600)
        self._db = sqlite3.connect(str(db_path), check_same_thread=False)
        self._db.execute("CREATE TABLE IF NOT EXISTS pii (token TEXT PRIMARY KEY, category TEXT, value TEXT, "
                         "last_seen INTEGER)")
        self._db.execute("DELETE FROM pii WHERE last_seen < ?", (int(time.time()) - RETENTION_S,))
        self._db.commit()

    # -- tokens --------------------------------------------------------------
    @staticmethod
    def _norm(value: str, category: str) -> str:
        return value.strip().lower() if category in ("EMAIL", "USER", "HOST", "MAC") else value.strip()

    def token(self, value: str, category: str) -> str:
        if TOKEN_RE.fullmatch(value):
            return value
        norm = self._norm(value, category)
        digest = hmac.new(self.salt, f"{category}\0{norm}".encode(), hashlib.sha256).hexdigest()
        with self._lock:
            for length in TOKEN_LENGTHS:
                tok = f"{category}_{digest[:length]}"
                existing = self._lookup(tok)
                if existing is None or self._norm(existing, category) == norm:
                    break
            else:  # pragma: no cover - 128-bit collision
                raise RuntimeError("PII token collision")
            if existing is None:
                self._db.execute("INSERT INTO pii(token, category, value, last_seen) VALUES(?,?,?,?)",
                                 (tok, category, value, int(time.time())))
                self._db.commit()
            self._cache[tok] = existing if existing is not None else value
            if category in _KNOWN_CATS and len(norm) >= 3 and not norm.isdigit():
                self._known[norm] = tok
        return tok

    def _lookup(self, tok: str) -> str | None:
        val = self._cache.get(tok)
        if val is None:
            row = self._db.execute("SELECT value FROM pii WHERE token=?", (tok,)).fetchone()
            val = row[0] if row else None
            if val is not None:
                self._cache[tok] = val
        return val

    def unmask(self, text: str, quote: Callable[[str], str] | None = None) -> str:
        """Replace tokens with real values. With ``quote`` (Lucene contexts) each restored value is
        emitted as an escaped phrase so backslashes and spaces survive."""
        def repl(m: re.Match) -> str:
            raw = m.group(0)
            tok = raw.strip('"')
            with self._lock:
                val = self._lookup(tok)
            if val is None:
                return raw
            return quote(val) if quote else (raw.replace(tok, val))
        return (QUOTED_TOKEN_RE if quote else TOKEN_RE).sub(repl, text)

    # -- masking -------------------------------------------------------------
    def mask(self, obj: Any) -> Any:
        if self.mode == "off":
            return obj
        self._collect(obj, "")
        return self._walk(obj, "")

    def _category(self, key: str, path: str) -> str | None:
        return self.pii_fields.get(path.lower()) or self.pii_fields.get(key.lower())

    def _collect(self, obj: Any, path: str) -> None:
        """Phase 1: tokenize values of structured PII fields so phase 2 can find them in free text."""
        if isinstance(obj, dict):
            t = obj.get("type")
            obs_cat = _OBS_TYPES.get(t.lower()) if isinstance(t, str) and "value" in obj else None
            for k, v in obj.items():
                key = str(k)
                child = f"{path}.{key}" if path else key
                cat = obs_cat if (obs_cat and key == "value") else self._category(key, child)
                if cat:
                    for s in (v if isinstance(v, list) else [v]):
                        if isinstance(s, str):
                            self._mask_field(s, cat)
                elif key not in _SKIP_KEYS:
                    self._collect(v, child)
        elif isinstance(obj, list):
            for v in obj:
                self._collect(v, path)

    def _walk(self, obj: Any, path: str) -> Any:
        if isinstance(obj, dict):
            t = obj.get("type")
            obs_cat = _OBS_TYPES.get(t.lower()) if isinstance(t, str) and "value" in obj else None
            out = {}
            for k, v in obj.items():
                key = str(k)
                child = f"{path}.{key}" if path else key
                new_key = self.mask_text(key) if isinstance(k, str) else k
                if obs_cat and key == "value" and isinstance(v, str):
                    out[new_key] = self._mask_field(v, obs_cat)
                    continue
                cat = self._category(key, child)
                if cat:
                    out[new_key] = self._mask_structured(v, cat, child)
                elif key in _SKIP_KEYS:
                    out[new_key] = v
                else:
                    out[new_key] = self._walk(v, child)
            return out
        if isinstance(obj, list):
            return [self._walk(v, path) for v in obj]
        if isinstance(obj, str):
            return self.mask_text(obj)
        return obj

    def _mask_structured(self, value: Any, cat: str, path: str) -> Any:
        if isinstance(value, str):
            return self._mask_field(value, cat)
        if isinstance(value, list):
            return [self._mask_structured(v, cat, path) for v in value]
        if isinstance(value, dict):
            return self._walk(value, path)
        return value

    def mask_value(self, value: Any, field: str | None) -> Any:
        """Mask one aggregation key / scalar knowing the field it came from."""
        if self.mode == "off" or not isinstance(value, str):
            return value
        cat = field_category(self.pii_fields, field)
        return self._mask_field(value, cat) if cat else self.mask_text(value)

    def _mask_field(self, value: str, cat: str) -> str:
        v = value.strip()
        if not v or TOKEN_RE.fullmatch(v):
            return value
        if cat == "IP" or (cat in ("HOST", "USER") and _looks_like_ip(v)):
            # Stellar fills *_host with the IP when there is no hostname: apply IP rules, so a
            # public IP stays visible as an IOC.
            return self.token(value, "IP") if _is_private_ip(v) else value
        if cat in ("USER", "HOST") and v.lower() in _NOT_PII:
            return value
        if cat == "USER" and "\\" in v:
            domain, _, user = v.rpartition("\\")
            if user.lower() in _NOT_PII or v.lower() in _NOT_PII:
                return value
        return self.token(value, cat)

    def _known_pattern(self) -> re.Pattern | None:
        with self._lock:
            if self._known_size != len(self._known):
                vals = sorted(self._known, key=len, reverse=True)
                self._known_re = (re.compile(r"(?<![\w.@-])(?:" + "|".join(re.escape(v) for v in vals) +
                                             r")(?![\w@-])", re.I) if vals else None)
                self._known_size = len(self._known)
            return self._known_re

    def mask_text(self, s: str) -> str:
        if self.mode == "off" or not s:
            return s
        s = _EMAIL_RE.sub(lambda m: self.token(m.group(0), "EMAIL"), s)
        s = _MAC_RE.sub(lambda m: self.token(m.group(0), "MAC"), s)
        s = _IPV4_RE.sub(lambda m: self.token(m.group(0), "IP") if _is_private_ip(m.group(0)) else m.group(0), s)

        def card(m: re.Match) -> str:
            digits = re.sub(r"\D", "", m.group(0))
            return self.token(m.group(0), "CARD") if 13 <= len(digits) <= 19 and _luhn(digits) else m.group(0)
        s = _CARD_RE.sub(card, s)
        s = _NIK_RE.sub(lambda m: self.token(m.group(0), "NIK"), s)
        if self.mode == "strict":
            s = _PHONE_RE.sub(lambda m: self.token(m.group(0), "PHONE"), s)
            s = _DOMAIN_USER_RE.sub(self._domain_user, s)
            s = _WIN_KV_RE.sub(lambda m: m.group(1) + self._mask_field(
                m.group(3), "HOST" if re.search(r"workstation|computer|client", m.group(2), re.I) else "USER"), s)
            s = _SSH_USER_RE.sub(lambda m: m.group(1) + self._mask_field(m.group(2), "USER"), s)
            s = _USER_KV_RE.sub(lambda m: m.group(1) + self._mask_field(m.group(2), "USER"), s)
        known = self._known_pattern()
        if known is not None:
            s = known.sub(lambda m: self._known.get(m.group(0).lower(), m.group(0)), s)
        return s

    def _domain_user(self, m: re.Match) -> str:
        # Lookarounds already exclude path segments such as C:\Windows\System32\svchost.exe.
        return f"{m.group(1)}\\{self._mask_field(m.group(2), 'USER')}"
