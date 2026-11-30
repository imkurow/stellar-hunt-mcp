"""Local JSONL audit trail. Parameters are written after masking and redaction."""

from __future__ import annotations

import json
import os
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

RETENTION_DAYS = 90


class AuditLog:
    def __init__(self, directory: Path) -> None:
        self.dir = directory
        self.dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._lock = threading.Lock()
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
        path = self.dir / f"audit-{now:%Y-%m-%d}.jsonl"
        with self._lock:
            new = not path.exists()
            with path.open("a") as fh:
                fh.write(line + "\n")
            if new:
                os.chmod(path, 0o600)
