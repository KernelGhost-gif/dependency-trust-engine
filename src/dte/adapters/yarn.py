from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import urlparse
from ..models import Dependency, Edge, ParsedProject
from .base import Adapter, parse_manifest, read_project_text

MAX_YARN_PACKAGES = 100_000
from .npm import _sri_valid


def _selectors(header: str) -> list[str]:
    # Split comma-delimited selectors outside quotes.
    out = []; buf = ""; quote = None
    for ch in header:
        if ch in "'\"":
            quote = None if quote == ch else (ch if quote is None else quote)
        if ch == "," and quote is None:
            if buf.strip(): out.append(buf.strip().strip("'\""))
            buf = ""
        else:
            buf += ch
    if buf.strip(): out.append(buf.strip().strip("'\""))
    return out


def _selector_name(selector: str) -> str:
    # Yarn selectors: package@range, @scope/name@range, package@npm:range.
    if selector.startswith("@"):
        slash = selector.find("/")
        at = selector.find("@", slash + 1)
        return selector[:at] if at > 0 else selector
    return selector.rsplit("@", 1)[0] if "@" in selector else selector


class YarnAdapter:
    name = "yarn-lock"
    ecosystem = "npm"

    def detect(self, root: Path) -> bool:
        return (root / "yarn.lock").is_file()

    def parse(self, root: Path) -> ParsedProject:
        text = read_project_text(root, root / "yarn.lock")
        manifest = parse_manifest(root, "package.json")
        root_name = str(manifest.get("name") or root.name)
        root_version = str(manifest.get("version") or "")
        blocks: list[dict] = []; current = None; section = ""
        for raw in text.splitlines():
            if not raw.strip() or raw.lstrip().startswith("#"):
                continue
            indent = len(raw) - len(raw.lstrip(" ")); body = raw.strip()
            if indent == 0 and body.endswith(":"):
                if current: blocks.append(current)
                current = {"selectors": _selectors(body[:-1]), "version": "", "resolved": "", "integrity": "", "checksum": "", "deps": {}}
                section = ""
            elif current:
                if indent == 2 and body.endswith(":"):
                    section = body[:-1]
                elif indent == 2:
                    if ":" in body:
                        key, _, val = body.partition(":")
                    else:
                        parts = body.split(None, 1)
                        key, val = (parts[0], parts[1] if len(parts) > 1 else "")
                    val = val.strip().strip("'\"")
                    if key == "version": current["version"] = val
                    elif key == "resolved": current["resolved"] = val
                    elif key == "integrity": current["integrity"] = val
                    elif key == "checksum": current["checksum"] = val
                    elif key == "resolution": current["resolved"] = val
                elif indent >= 4 and section in ("dependencies", "optionalDependencies") and ":" in body:
                    key, _, val = body.partition(":")
                    current["deps"][key.strip().strip("'\"")] = val.strip().strip("'\"")
        if current: blocks.append(current)
        deps: list[Dependency] = []; edges: list[Edge] = []; warnings: list[str] = []
        if len(blocks) > MAX_YARN_PACKAGES:
            warnings.append(
                f"Yarn package block count exceeds {MAX_YARN_PACKAGES}; remaining entries were skipped."
            )
            blocks = blocks[:MAX_YARN_PACKAGES]
        selector_index: dict[str, Dependency] = {}; by_name: dict[str, list[Dependency]] = {}
        for block in blocks:
            if not block["version"] or block["selectors"] == ["__metadata"]:
                # Ignore Yarn v2 metadata pseudo-blocks, not package records.
                continue
            selector = block["selectors"][0] if block["selectors"] else "unknown"
            name = _selector_name(selector)
            resolved = block["resolved"]
            registry = ""
            if resolved:
                p = urlparse(resolved)
                if p.scheme and p.netloc: registry = f"{p.scheme}://{p.netloc}/"
            dep = Dependency("npm", name, block["version"], source=resolved or "npm-registry",
                             registry=registry, integrity=block["integrity"], resolved=resolved,
                             checksum=block["checksum"], dependency_path="yarn.lock",
                             metadata={"selectors": block["selectors"]})
            deps.append(dep); by_name.setdefault(name, []).append(dep)
            for sel in block["selectors"]: selector_index[sel] = dep
            if dep.integrity and not _sri_valid(dep.integrity):
                warnings.append(f"Malformed Yarn integrity field for {name}@{dep.version}.")
        root_id = f"root:{root_name}"
        for block in blocks:
            parent = selector_index.get(block["selectors"][0]) if block["selectors"] else None
            if not parent: continue
            for dep_name, selector_range in block["deps"].items():
                candidates = by_name.get(dep_name, [])
                # Resolve by matching a selector from the lockfile; for ambiguous ranges retain no edge.
                target = next((d for d in candidates if any(dep_name + "@" + selector_range == s or s.startswith(dep_name + "@") and selector_range in s for s in d.metadata.get("selectors", []))), None)
                if target is None and len(candidates) == 1: target = candidates[0]
                if target: edges.append(Edge(parent.id, target.id))
        for section, kind in (("dependencies", "runtime"), ("devDependencies", "dev"), ("optionalDependencies", "optional")):
            for name, spec in (manifest.get(section) or {}).items():
                candidates = by_name.get(name, [])
                target = next((d for d in candidates if any(s.startswith(name + "@") for s in d.metadata.get("selectors", []))), candidates[0] if len(candidates) == 1 else None)
                if target:
                    target.direct = True; target.specifier = str(spec); target.dev = kind == "dev"; target.optional = kind == "optional"
                    edges.append(Edge(root_id, target.id, kind))
        if not blocks:
            warnings.append("No supported package records found in yarn.lock.")
        return ParsedProject("npm", root_name, root_version, deps, edges, warnings,
                             [x for x in ("yarn.lock", "package.json") if (root / x).is_file()], self.name)
