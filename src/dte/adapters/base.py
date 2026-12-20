from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from typing import Protocol
from ..models import ParsedProject

MAX_INPUT_BYTES = 16 * 1024 * 1024


class Adapter(Protocol):
    name: str
    ecosystem: str

    def detect(self, root: Path) -> bool: ...
    def parse(self, root: Path) -> ParsedProject: ...


def resolve_project_file(root: Path, path: Path | str) -> Path:
    """Resolve an input file and reject symlink escapes and non-regular files."""
    project_root = Path(root).expanduser().resolve()
    candidate = Path(path)
    if not candidate.is_absolute():
        candidate = project_root / candidate
    try:
        resolved = candidate.resolve(strict=True)
        resolved.relative_to(project_root)
        mode = resolved.stat().st_mode
    except (OSError, ValueError) as exc:
        raise ValueError(f"project input is missing or resolves outside the project root: {candidate}") from exc
    if not stat.S_ISREG(mode):
        raise ValueError(f"project input is not a regular file: {candidate}")
    return resolved


def read_text(path: Path) -> str:
    fd = None
    try:
        if stat.S_ISLNK(os.lstat(path).st_mode):
            raise ValueError(f"{path.name} must not be a symbolic link")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"{path.name} is not a regular file")
        with os.fdopen(fd, "rb") as stream:
            fd = None
            raw = stream.read(MAX_INPUT_BYTES + 1)
        if len(raw) > MAX_INPUT_BYTES:
            raise ValueError(f"{path.name} exceeds the {MAX_INPUT_BYTES}-byte input limit")
        return raw.decode("utf-8-sig", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError(f"{path.name} is not valid UTF-8") from exc
    except OSError as exc:
        raise ValueError(f"cannot safely read {path.name}: {exc}") from exc
    finally:
        if fd is not None:
            os.close(fd)


def read_project_text(root: Path, path: Path | str) -> str:
    return read_text(resolve_project_file(root, path))


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON object key: {key}")
        result[key] = value
    return result


def _reject_json_constant(value: str):
    raise ValueError(f"non-standard JSON numeric constant: {value}")


def strict_json_loads(value: str):
    return json.loads(value, object_pairs_hook=_unique_object, parse_constant=_reject_json_constant)


def parse_manifest(root: Path, name: str) -> dict:
    path = root / name
    if not path.is_file():
        return {}
    try:
        value = strict_json_loads(read_project_text(root, path))
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise ValueError(f"invalid {name}: {exc}") from exc
    if not isinstance(value, dict):
        raise ValueError(f"{name} must contain a JSON object")
    return value
