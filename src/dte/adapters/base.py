from __future__ import annotations

from pathlib import Path
from typing import Protocol
from ..models import ParsedProject

MAX_INPUT_BYTES = 16 * 1024 * 1024


class Adapter(Protocol):
    name: str
    ecosystem: str

    def detect(self, root: Path) -> bool: ...
    def parse(self, root: Path) -> ParsedProject: ...


def read_text(path: Path) -> str:
    try:
        with path.open("rb") as stream:
            raw = stream.read(MAX_INPUT_BYTES + 1)
        if len(raw) > MAX_INPUT_BYTES:
            raise ValueError(f"{path.name} exceeds the {MAX_INPUT_BYTES}-byte input limit")
        return raw.decode("utf-8-sig", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError(f"{path.name} is not valid UTF-8") from exc


def parse_manifest(root: Path, name: str) -> dict:
    import json
    path = root / name
    if not path.is_file():
        return {}
    try:
        value = json.loads(read_text(path))
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise ValueError(f"invalid {name}: {exc}") from exc
    if not isinstance(value, dict):
        raise ValueError(f"{name} must contain a JSON object")
    return value
