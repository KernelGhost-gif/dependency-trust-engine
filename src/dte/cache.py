"""Small corruption-tolerant JSON cache with atomic replacement."""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import tempfile
import time
from pathlib import Path
from typing import Any

MAX_CACHE_BYTES = 12 * 1024 * 1024
_NAMESPACE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")


class JsonCache:
    def __init__(self, directory: Path | str, max_age_seconds: int = 7 * 86400):
        self.directory = Path(directory).expanduser()
        self.max_age_seconds = max(0, int(max_age_seconds))
        self.warnings: list[str] = []

    def _path(self, namespace: str, key: str) -> Path:
        if not _NAMESPACE.fullmatch(namespace):
            raise ValueError("cache namespace must be 1-32 lowercase ASCII letters, digits, '_' or '-'")
        digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
        return self.directory / namespace / f"{digest}.json"

    def get(self, namespace: str, key: str, *, allow_stale: bool = False) -> Any | None:
        path = self._path(namespace, key)
        fd = None
        try:
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(path, flags)
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_CACHE_BYTES:
                self.warnings.append(f"Ignored non-regular or oversized cache entry {path.name}.")
                return None
            if not allow_stale and time.time() - info.st_mtime > self.max_age_seconds:
                return None
            with os.fdopen(fd, "rb") as stream:
                fd = None
                raw = stream.read(MAX_CACHE_BYTES + 1)
            if len(raw) > MAX_CACHE_BYTES:
                self.warnings.append(f"Ignored oversized cache entry {path.name}.")
                return None
            return json.loads(raw.decode("utf-8"))
        except FileNotFoundError:
            return None
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            self.warnings.append(f"Ignored corrupt or unsafe cache entry {path.name}: {exc}")
            return None
        finally:
            if fd is not None:
                os.close(fd)

    def set(self, namespace: str, key: str, value: Any) -> None:
        path = self._path(namespace, key)
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        payload = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        if len(payload.encode("utf-8")) > MAX_CACHE_BYTES:
            self.warnings.append(f"Skipped oversized cache entry in {namespace}.")
            return
        fd, temporary = tempfile.mkstemp(prefix=".dte-", suffix=".tmp", dir=path.parent)
        try:
            os.chmod(temporary, 0o600)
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
