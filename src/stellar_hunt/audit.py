"""Local JSONL audit trail. Parameters are written after masking and redaction."""

from __future__ import annotations

import json
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .fsutil import append_private, private_dir

RETENTION_DAYS = 90


class AuditLog:
    def __init__(self, directory: Path) -> None:
        self.dir = directory
        private_dir(self.dir)
        self._lock = threading.Lock()
        self._day = ""
        self._purge()

    def _purge(self) -> None:
        cutoff = time.time() - RETENTION_DAYS * 86400
        for f in self.dir.glob("audit-*.jsonl"):
            try:
                if f.stat().st_mtime < cutoff:
                    f.unlink()
            except OSError:
                pass

    def record(self, **fields: Any) -> None:
        now = datetime.now(UTC)
        line = json.dumps({"ts": now.isoformat(timespec="milliseconds"), **fields}, default=str)
        day = f"{now:%Y-%m-%d}"
        path = self.dir / f"audit-{day}.jsonl"
        with self._lock:
            if day != self._day:          # long-running servers purge once per day, not only at start
                self._day = day
                self._purge()
            append_private(path, line + "\n")
