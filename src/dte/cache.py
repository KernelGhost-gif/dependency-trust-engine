"""Small corruption-tolerant JSON cache with atomic replacement."""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import time
from pathlib import Path
from typing import Any

MAX_CACHE_BYTES = 12 * 1024 * 1024


class JsonCache:
    def __init__(self, directory: Path | str, max_age_seconds: int = 7 * 86400):
        self.directory = Path(directory).expanduser()
        self.max_age_seconds = max_age_seconds
        self.warnings: list[str] = []

    def _path(self, namespace: str, key: str) -> Path:
        digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
        return self.directory / namespace / f"{digest}.json"

    def get(self, namespace: str, key: str, *, allow_stale: bool = False) -> Any | None:
        path = self._path(namespace, key)
        try:
            if not path.is_file() or path.stat().st_size > MAX_CACHE_BYTES:
                return None
            if not allow_stale and time.time() - path.stat().st_mtime > self.max_age_seconds:
                return None
            with path.open("r", encoding="utf-8") as stream:
                return json.load(stream)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            self.warnings.append(f"Ignored corrupt cache entry {path.name}: {exc}")
            return None

    def set(self, namespace: str, key: str, value: Any) -> None:
        path = self._path(namespace, key)
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        if len(payload.encode("utf-8")) > MAX_CACHE_BYTES:
            self.warnings.append(f"Skipped oversized cache entry in {namespace}.")
            return
        fd, temporary = tempfile.mkstemp(prefix=".dte-", suffix=".tmp", dir=path.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path)
        finally:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass
