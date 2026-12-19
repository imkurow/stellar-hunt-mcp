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
import re
import sqlite3
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .fsutil import private_dir, touch_private
from .guards import GuardError

CATEGORIES = ("EMAIL", "USER", "HOST", "IP", "MAC", "PHONE", "NIK", "CARD")
TOKEN_RE = re.compile(r"(?<![0-9A-Za-z_])(?:EMAIL|USER|HOST|IP|MAC|PHONE|NIK|CARD)_[0-9a-f]{16,32}(?![0-9a-f])")
RETENTION_S = 30 * 86400
TOKEN_LENGTHS = (16, 24, 32)
_TOUCH_EVERY_S = 86400
_PURGE_EVERY_S = 3600

# ---- secrets ---------------------------------------------------------------
_SECRET_KEYS = {"password", "passwd", "pwd", "secret", "client_secret", "secret_key", "token", "access_token",
                "refresh_token", "auth_token", "id_token", "api_key", "apikey", "api_token", "authorization",
                "private_key", "credential", "credentials", "configuration", "bearer", "session_token"}
_SECRET_SUFFIXES = ("_password", "_passwd", "_secret", "_token", "_api_key", "_apikey", "_private_key",
                    "_credential", "_credentials")
_SECRET_TEXT_RES = [
    (re.compile(r"(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}", re.I), r"\1 [REDACTED]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}"), "[REDACTED_JWT]"),
    # Passwords: any value. Tokens/keys: only values that look like one (long, with a digit), so
    # prose such as "token: cannot refresh" stays readable.
    (re.compile(r"((?:passw(?:or)?d|pwd|secret)\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;&]+)", re.I),
     r"\1[REDACTED]"),
    (re.compile(r"((?:api[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|token)\s*[=:]\s*[\"']?)"
                r"(?=[A-Za-z0-9._~+/=-]*\d)[A-Za-z0-9._~+/=-]{12,}", re.I), r"\1[REDACTED]"),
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
_DOMAIN_USER_RE = re.compile(r"(?<![\w\\/{-])([A-Za-z][A-Za-z0-9-]{1,14})\\([A-Za-z0-9._$-]{2,64})(?![\w\\/$])")
_USER_KV_RE = re.compile(r"\b((?:user(?:name)?|account|login)\s*[=:]\s*\"?)([A-Za-z0-9._@$-]{2,64})", re.I)
_WIN_KV_RE = re.compile(
    r"\b((Account Name|Workstation Name|Source Workstation|Computer Name|Client Name|TargetUserName|"
    r"SubjectUserName|WorkstationName|ComputerName|User Name|Logon Account|Security ID)\s*[:=]\s*\"?)"
    r"([^\s\",;]{2,128})", re.I)
_SSH_USER_RE = re.compile(r"\b((?:password|publickey|keyboard-interactive) for (?:invalid user )?|"
                          r"Invalid user |user )([A-Za-z0-9._-]{2,32})(?= from\b)")
# Customer address space only. Documentation/benchmark ranges (TEST-NET, 198.18/15) are deliberately
# absent: Python's is_private includes them, but they are public-style IOCs in practice.
_PRIVATE_NETS = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16",
    "fc00::/7", "fe80::/10"))
# Host names under these suffixes are internal even when paired with a public IP.
_INTERNAL_SUFFIXES = (".local", ".lan", ".corp", ".internal", ".intranet", ".intra", ".home", ".localdomain",
                      ".ad", ".private", ".domain", ".office", ".home.arpa")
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
# Known values are also masked inside free text. Logs sometimes carry ordinary words as user names
# ("Add", "Edit", "Test"); masking those everywhere garbles tool output (activity names, messages)
# without protecting anyone. They are still masked in their own fields.
_COMMON_WORDS = frozenset("""
accept add allow approve assign block cancel change check clear close create delete deny disable download edit
enable error export generate get idle import info log login logout mark message new notebook open post put read
remove report request reset run save scan search send set start stop switch sync test update upload view warn
""".split())
_LUCENE_SPECIAL_RE = re.compile(r'([+\-=&|><!(){}\[\]^"~*?:\\/ ])')


# User profile folders: C:\\Users\\<name>\\, /home/<name>/, /Users/<name>/.
_PROFILE_PATH_RE = re.compile(r"(?i)((?:\b[A-Za-z]:)?\\(?:Users|Documents and Settings)\\|/(?:home|Users)/)"
                              r"([^\\/\s\"':*?<>|]{2,64})(?=[\\/\s\"']|$)")
_PROFILE_NOT_USER = {"public", "default", "default user", "all users", "defaultapppool", "desktop", "shared"}
_PATH_ROOT_RE = re.compile(r"(?:\b[A-Za-z]:|%\w+%|\\\\[\w.$-]+)\\")
_SPACED_SEGMENT_RE = re.compile(r"[\w.()&+,'-]+(?: [\w.()&+,'-]+){0,3} ")
_FILE_EXT_RE = re.compile(r"\.[A-Za-z]{2,4}\b")


def _inside_spaced_path(text: str, pos: int) -> bool:
    """True when a DOMAIN\\user candidate at ``pos`` is the second word of a path segment with spaces,
    e.g. "Files\\Microsoft" in C:\\Program Files\\Microsoft Office\\winword.exe. The segment must
    follow a drive, %VAR% or UNC root and hold no file name ("a.exe run by CORP\\alice" is still masked)."""
    before = text[max(0, pos - 260):pos]
    cut = before.rfind("\\")
    if cut < 0:
        return False
    segment = before[cut + 1:]
    return (bool(_SPACED_SEGMENT_RE.fullmatch(segment)) and not _FILE_EXT_RE.search(segment)
            and bool(_PATH_ROOT_RE.search(before[:cut + 1])))


def _free_text_ok(norm: str) -> bool:
    return len(norm) >= 3 and not norm.isdigit() and norm not in _COMMON_WORDS


def _is_private_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return any(ip in net for net in _PRIVATE_NETS if net.version == ip.version)


def _looks_like_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _is_public_fqdn(value: str) -> bool:
    v = value.strip().lower().rstrip(".")
    return "." in v and not _looks_like_ip(v) and not v.endswith(_INTERNAL_SUFFIXES) \
        and re.fullmatch(r"[a-z0-9._-]+\.[a-z]{2,63}", v) is not None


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
    """Category of a field path. Every dotted suffix is tried, so ``winlog.event_data.TargetUserName``
    and ``_source.user.name`` match the ``event_data.TargetUserName`` / ``user.name`` entries."""
    if not field:
        return None
    parts = field.removesuffix(".keyword").lower().split(".")
    for i in range(len(parts)):
        cat = pii_fields.get(".".join(parts[i:]))
        if cat:
            return cat
    return None


def lucene_escape(term: str) -> str:
    """Escape a value for use as a bare Lucene term (wildcards, unquoted)."""
    return _LUCENE_SPECIAL_RE.sub(r"\\\1", term)


def _phrase_escape(term: str) -> str:
    return term.replace("\\", "\\\\").replace('"', '\\"')


def _unescaped_quotes(text: str, end: int) -> int:
    n, i = 0, 0
    while i < end:
        if text[i] == "\\":
            i += 2
            continue
        if text[i] == '"':
            n += 1
        i += 1
    return n


def _boundary_pattern(values: list[str]) -> re.Pattern | None:
    if not values:
        return None
    vals = sorted(set(values), key=len, reverse=True)
    # A trailing "." only ends the match when no label follows, so known "acme" never rewrites
    # the domain "acme.com" while "logged on as budi." is still masked.
    return re.compile(r"(?<![\w.@-])(?:" + "|".join(re.escape(v) for v in vals) + r")(?![\w@-]|\.[\w-])", re.I)


class Pseudonymizer:
    def __init__(self, salt: bytes, db_path: Path, mode: str, pii_fields: dict[str, str]) -> None:
        self.salt = salt
        self.mode = mode
        self.pii_fields = {k.lower(): v for k, v in pii_fields.items()}
        self._cache: dict[str, str] = {}              # token -> value (first seen)
        self._variants: dict[str, set[str]] = {}      # token -> every spelling seen (case variants)
        self._known: dict[str, str] = {}              # lower(value) -> token, for USER/HOST/EMAIL
        self._known_re: re.Pattern | None = None
        self._known_size = -1
        self._touched: dict[str, float] = {}
        self._lock = threading.RLock()
        private_dir(db_path.parent)
        touch_private(db_path)
        self._db = sqlite3.connect(str(db_path), check_same_thread=False, timeout=10)
        self._db.execute("CREATE TABLE IF NOT EXISTS pii (token TEXT PRIMARY KEY, category TEXT, value TEXT, "
                         "last_seen INTEGER)")
        self._db.execute("CREATE TABLE IF NOT EXISTS pii_variant (token TEXT, value TEXT, "
                         "PRIMARY KEY(token, value))")
        self._last_purge = 0.0
        self._purge()

    def _purge(self) -> None:
        now = time.time()
        with self._lock:
            cutoff = int(now) - RETENTION_S
            self._db.execute("DELETE FROM pii_variant WHERE token IN (SELECT token FROM pii WHERE last_seen < ?)",
                             (cutoff,))
            self._db.execute("DELETE FROM pii WHERE last_seen < ?", (cutoff,))
            self._db.commit()
            self._last_purge = now

    def _maybe_purge(self) -> None:
        if time.time() - self._last_purge > _PURGE_EVERY_S:
            self._purge()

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
            self._maybe_purge()
            for length in TOKEN_LENGTHS:
                tok = f"{category}_{digest[:length]}"
                existing = self._lookup(tok)
                if existing is None:
                    # OR IGNORE + re-select: another server process may have inserted it meanwhile.
                    self._db.execute("INSERT OR IGNORE INTO pii(token, category, value, last_seen) "
                                     "VALUES(?,?,?,?)", (tok, category, value, int(time.time())))
                    self._db.commit()
                    self._touched[tok] = time.time()
                    existing = self._lookup(tok)
                if existing is not None and self._norm(existing, category) == norm:
                    break
            else:  # pragma: no cover - 128-bit collision
                raise RuntimeError("PII token collision")
            self._add_variant(tok, value.strip())
            if category in _KNOWN_CATS and _free_text_ok(norm):
                self._known[norm] = tok
        return tok

    def _add_variant(self, tok: str, value: str) -> None:
        seen = self._variants.setdefault(tok, set())
        if value and value not in seen:
            seen.add(value)
            self._db.execute("INSERT OR IGNORE INTO pii_variant(token, value) VALUES(?,?)", (tok, value))
            self._db.commit()

    def _lookup(self, tok: str) -> str | None:
        val = self._cache.get(tok)
        if val is None:
            row = self._db.execute("SELECT value FROM pii WHERE token=?", (tok,)).fetchone()
            val = row[0] if row else None
            if val is not None:
                self._cache[tok] = val
        if val is not None and time.time() - self._touched.get(tok, 0) > _TOUCH_EVERY_S:
            # Tokens still in use must not expire while the model holds them.
            self._db.execute("UPDATE pii SET last_seen=? WHERE token=?", (int(time.time()), tok))
            self._db.commit()
            self._touched[tok] = time.time()
        return val

    def variants(self, tok: str) -> list[str]:
        """Every spelling seen for a token (keyword fields are case-sensitive)."""
        with self._lock:
            first = self._lookup(tok)
            if first is None:
                return []
            rows = self._db.execute("SELECT value FROM pii_variant WHERE token=?", (tok,)).fetchall()
            vals = {first.strip(), *(r[0] for r in rows)}
            self._variants[tok] = set(vals)
        return sorted(vals, key=lambda v: (v != first.strip(), v))

    def _restore(self, tok: str, restored: dict[str, str] | None) -> str:
        with self._lock:
            val = self._lookup(tok)
            if val is None:
                raise GuardError(f"unknown or expired privacy token {tok}; re-run the query that produced it")
            cat = tok.split("_", 1)[0]
            norm = self._norm(val, cat)
            if cat in _KNOWN_CATS and _free_text_ok(norm):
                self._known[norm] = tok
        if restored is not None:
            for v in self.variants(tok) or [val]:
                restored[v] = tok
        return val

    def unmask(self, text: str, quote: Callable[[str], str] | None = None,
               restored: dict[str, str] | None = None) -> str:
        """Replace tokens with real values; unknown tokens raise GuardError.

        With ``quote`` (Lucene query strings) the restored value is escaped for where the token
        sits: ``"TOKEN"`` or a bare term becomes a quoted phrase (all case variants OR-ed), a
        token inside a longer phrase is phrase-escaped, and a token next to ``*``/``?`` becomes
        an escaped bare term so the wildcard keeps working. ``restored`` collects value -> token
        so the caller can re-mask anything the backend echoes back.
        """
        if quote is None:
            return TOKEN_RE.sub(lambda m: self._restore(m.group(0), restored), text)
        out, pos = [], 0
        for m in TOKEN_RE.finditer(text):
            s, e = m.span()
            tok = m.group(0)
            val = self._restore(tok, restored)
            inside = _unescaped_quotes(text, s) % 2 == 1
            if inside and text[s - 1] == '"' and text[e:e + 1] == '"':
                variants = self.variants(tok) or [val]
                rep = quote(variants[0]) if len(variants) == 1 else \
                    "(" + " OR ".join(quote(v) for v in variants) + ")"
                out.append(text[pos:s - 1] + rep)
                pos = e + 1
                continue
            if inside:
                rep = _phrase_escape(val)
            elif text[e:e + 1] in ("*", "?") or (s > 0 and text[s - 1] in ("*", "?")):
                rep = lucene_escape(val)
            else:
                variants = self.variants(tok) or [val]
                rep = quote(variants[0]) if len(variants) == 1 else \
                    "(" + " OR ".join(quote(v) for v in variants) + ")"
            out.append(text[pos:s] + rep)
            pos = e
        out.append(text[pos:])
        return "".join(out)

    def remask(self, obj: Any, restored: dict[str, str]) -> Any:
        """Re-tokenize values this call restored from tokens, wherever the backend echoed them
        (covers short and numeric values that the known-values pass skips)."""
        if self.mode == "off" or not restored:
            return obj
        rx = _boundary_pattern([v for v in restored if v.strip()])
        if rx is None:
            return obj
        low = {v.lower(): t for v, t in restored.items()}

        def sub(s: str) -> str:
            return rx.sub(lambda m: low.get(m.group(0).lower(), m.group(0)), s)

        def walk(o: Any) -> Any:
            if isinstance(o, dict):
                return {(sub(k) if isinstance(k, str) else k): walk(v) for k, v in o.items()}
            if isinstance(o, list):
                return [walk(v) for v in o]
            return sub(o) if isinstance(o, str) else o
        return walk(obj)

    # -- masking -------------------------------------------------------------
    def mask(self, obj: Any) -> Any:
        if self.mode == "off":
            return obj
        self._collect(obj, "")
        return self._walk(obj, "")

    def _category(self, key: str, path: str) -> str | None:
        return field_category(self.pii_fields, path) or field_category(self.pii_fields, key)

    @staticmethod
    def _public_hosts(obj: dict) -> set[str]:
        """``*_host`` keys whose paired IP (``srcip_host`` -> ``srcip``) is public: that host name is
        an external FQDN (an IOC), not a customer asset."""
        out = set()
        for k, v in obj.items():
            if isinstance(k, str) and k.endswith("_host") and isinstance(v, str) and _is_public_fqdn(v):
                ip = obj.get(k[:-5])
                if isinstance(ip, str) and _looks_like_ip(ip.strip()) and not _is_private_ip(ip):
                    out.add(k)
        return out

    def _collect(self, obj: Any, path: str) -> None:
        """Phase 1: tokenize values of structured PII fields so phase 2 can find them in free text."""
        if isinstance(obj, dict):
            t = obj.get("type")
            obs_cat = _OBS_TYPES.get(t.lower()) if isinstance(t, str) and "value" in obj else None
            public = self._public_hosts(obj)
            for k, v in obj.items():
                key = str(k)
                child = f"{path}.{key}" if path else key
                if key in public:
                    continue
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
            public = self._public_hosts(obj)
            out = {}
            for k, v in obj.items():
                key = str(k)
                child = f"{path}.{key}" if path else key
                new_key = self.mask_text(key) if isinstance(k, str) else k
                if key in public:
                    out[new_key] = v
                    continue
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

    def mask_as(self, value: Any, cat: str) -> Any:
        """Mask a value whose PII category is known from context (pivot values, composite keys)."""
        if self.mode == "off" or not isinstance(value, str):
            return value
        return self._mask_field(value, cat)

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
                self._known_re = _boundary_pattern(list(self._known))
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
            s = _PROFILE_PATH_RE.sub(self._profile_user, s)
            s = _WIN_KV_RE.sub(lambda m: m.group(1) + self._mask_field(
                m.group(3), "HOST" if re.search(r"workstation|computer|client", m.group(2), re.I) else "USER"), s)
            s = _SSH_USER_RE.sub(lambda m: m.group(1) + self._mask_field(m.group(2), "USER"), s)
            s = _USER_KV_RE.sub(lambda m: m.group(1) + self._mask_field(m.group(2), "USER"), s)
        known = self._known_pattern()
        if known is not None:
            s = known.sub(lambda m: self._known.get(m.group(0).lower(), m.group(0)), s)
        return s

    def _profile_user(self, m: re.Match) -> str:
        name = m.group(2)
        if name.lower() in _PROFILE_NOT_USER or name.lower() in _NOT_PII or TOKEN_RE.fullmatch(name):
            return m.group(0)
        return m.group(1) + self._mask_field(name, "USER")

    def _domain_user(self, m: re.Match) -> str:
        # Lookarounds already exclude path segments such as C:\Windows\System32\svchost.exe.
        if _inside_spaced_path(m.string, m.start()):
            return m.group(0)
        return f"{m.group(1)}\\{self._mask_field(m.group(2), 'USER')}"
