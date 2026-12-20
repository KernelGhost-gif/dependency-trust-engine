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


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON object key: {key}")
        result[key] = value
    return result


def _reject_constant(value: str):
    raise ValueError(f"non-standard JSON numeric constant: {value}")


def _strict_json_loads(value: str):
    return json.loads(
        value,
        object_pairs_hook=_unique_object,
        parse_constant=_reject_constant,
    )


class JsonCache:
    def __init__(self, directory: Path | str, max_age_seconds: int = 7 * 86400):
        if isinstance(max_age_seconds, bool) or not isinstance(max_age_seconds, int):
            raise ValueError("cache max_age_seconds must be a non-negative integer")
        if max_age_seconds < 0:
            raise ValueError("cache max_age_seconds must be a non-negative integer")
        self.directory = Path(directory).expanduser()
        self.max_age_seconds = max_age_seconds
        self.warnings: list[str] = []

    def _path(self, namespace: str, key: str) -> Path:
        if not isinstance(namespace, str) or not _NAMESPACE.fullmatch(namespace):
            raise ValueError("cache namespace must be 1-32 lowercase ASCII letters, digits, '_' or '-'")
        if not isinstance(key, str):
            raise ValueError("cache key must be a string")
        digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
        return self.directory / namespace / f"{digest}.json"

    def _namespace_dir(self, namespace: str, *, create: bool) -> Path | None:
        path = self.directory / namespace
        base = self.directory.resolve()
        try:
            if create:
                path.mkdir(parents=True, exist_ok=True, mode=0o700)
            elif not path.exists():
                return None
            if path.is_symlink():
                raise ValueError("cache namespace directory must not be a symlink")
            resolved = path.resolve(strict=True)
            if resolved.parent != base:
                raise ValueError("cache namespace directory resolves outside the cache root")
            if not stat.S_ISDIR(resolved.stat().st_mode):
                raise ValueError("cache namespace is not a directory")
            return resolved
        except FileNotFoundError:
            return None

    def get(self, namespace: str, key: str, *, allow_stale: bool = False) -> Any | None:
        path = self._path(namespace, key)
        fd = None
        try:
            namespace_dir = self._namespace_dir(namespace, create=False)
            if namespace_dir is None:
                return None
            path = namespace_dir / path.name
            if path.is_symlink():
                self.warnings.append(f"Ignored symbolic-link cache entry {path.name}.")
                return None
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
            return _strict_json_loads(raw.decode("utf-8"))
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
        namespace_dir = self._namespace_dir(namespace, create=True)
        if namespace_dir is None:
            raise ValueError("could not prepare cache namespace directory")
        path = namespace_dir / path.name
        try:
            payload = json.dumps(
                value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                allow_nan=False,
            )
        except (TypeError, ValueError) as exc:
            self.warnings.append(f"Skipped non-JSON cache value in {namespace}: {exc}")
            return
        if len(payload.encode("utf-8")) > MAX_CACHE_BYTES:
            self.warnings.append(f"Skipped oversized cache entry in {namespace}.")
            return
        fd, temporary = tempfile.mkstemp(prefix=".dte-", suffix=".tmp", dir=namespace_dir)
        try:
            os.chmod(temporary, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path)
            try:
                dir_fd = os.open(namespace_dir, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
            except OSError:
                # Directory fsync is unavailable on some supported platforms.
                pass
        finally:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass
