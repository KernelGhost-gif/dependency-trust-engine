from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import urlparse
from ..models import Dependency, Edge, ParsedProject
from .base import Adapter, parse_manifest, read_project_text
from .npm import _sri_valid

MAX_PNPM_PACKAGES = 100_000


def _scalar(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        return value[1:-1]
    return value.split(" #", 1)[0].strip()


def _split_pkg_key(key: str) -> tuple[str, str]:
    key = key.lstrip("/").strip("'\"")
    m = re.match(r"^(@[^/]+/[^@]+|[^@]+)@(.+)$", key)
    if not m:
        return key, "unknown"
    version = m.group(2).split("(", 1)[0]
    return m.group(1), version


def _yaml_sections(text: str) -> dict[str, list[tuple[int, str]]]:
    sections: dict[str, list[tuple[int, str]]] = {}; active = ""
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" ")); body = raw.strip()
        if indent == 0 and body.endswith(":"):
            active = body[:-1]; sections[active] = []
        elif active:
            sections[active].append((indent, body))
    return sections


def _entries(lines: list[tuple[int, str]], min_indent: int = 2):
    out = []; current = None
    for indent, body in lines:
        if indent == min_indent and body.endswith(":"):
            if current:
                out.append(current)
            current = {"key": _scalar(body[:-1]), "fields": []}
        elif current:
            current["fields"].append((indent, body))
    if current:
        out.append(current)
    return out


class PnpmAdapter:
    name = "pnpm-lock"
    ecosystem = "npm"

    def detect(self, root: Path) -> bool:
        return (root / "pnpm-lock.yaml").is_file()

    def parse(self, root: Path) -> ParsedProject:
        text = read_project_text(root, root / "pnpm-lock.yaml")
        sections = _yaml_sections(text)
        manifest = parse_manifest(root, "package.json")
        root_name = str(manifest.get("name") or root.name)
        root_version = str(manifest.get("version") or "")
        deps: list[Dependency] = []; edges: list[Edge] = []; warnings: list[str] = []
        root_id = f"root:{root_name}"
        package_entries = _entries(sections.get("packages", []), 2)
        if len(package_entries) > MAX_PNPM_PACKAGES:
            warnings.append(
                f"pnpm package count exceeds {MAX_PNPM_PACKAGES}; remaining entries were skipped."
            )
            package_entries = package_entries[:MAX_PNPM_PACKAGES]
        by_key: dict[str, Dependency] = {}; by_name: dict[str, list[Dependency]] = {}
        for entry in package_entries:
            name, version = _split_pkg_key(entry["key"])
            fields = entry["fields"]
            resolved = ""; integrity = ""; git_commit = ""; optional = False; dev = False
            for indent, body in fields:
                if indent == 4 and body.startswith("resolution:"):
                    continue
                if indent >= 6 and body.startswith(("integrity:", "tarball:", "repo:", "commit:", "directory:")):
                    k, _, v = body.partition(":")
                    val = _scalar(v)
                    if k == "integrity": integrity = val
                    elif k in ("tarball", "repo"): resolved = val
                    elif k == "commit": git_commit = val
                if indent == 4 and body.startswith("dev:"): dev = _scalar(body.split(":", 1)[1]).lower() == "true"
                if indent == 4 and body.startswith("optional:"): optional = _scalar(body.split(":", 1)[1]).lower() == "true"
            source = resolved or "npm-registry"
            registry = ""
            try:
                p = urlparse(resolved); registry = f"{p.scheme}://{p.netloc}/" if p.scheme and p.netloc else ""
            except ValueError:
                pass
            dep = Dependency("npm", name, version, source=source, registry=registry,
                             integrity=integrity, git_commit=git_commit, resolved=resolved,
                             dev=dev, optional=optional, dependency_path="pnpm-lock.yaml",
                             metadata={"lock_key": entry["key"]})
            if integrity and not _sri_valid(integrity):
                warnings.append(f"Malformed pnpm integrity field for {name}@{version}.")
            deps.append(dep); by_key[entry["key"]] = dep; by_name.setdefault(name, []).append(dep)
        # Build each package's dependency relationship. Values may contain peer suffixes.
        for entry in package_entries:
            parent = by_key[entry["key"]]
            kind = "runtime"
            for indent, body in entry["fields"]:
                if indent == 4 and body in ("dependencies:", "optionalDependencies:"):
                    kind = "optional" if body.startswith("optional") else "runtime"
                    continue
                if indent == 6 and re.match(r"^['\"]?@?[^:]+['\"]?:", body) and "dependencies" not in body:
                    key, _, value = body.partition(":")
                    dep_name = _scalar(key)
                    dep_version = _scalar(value).lstrip("/ ")
                    candidates = by_name.get(dep_name, [])
                    target = next((d for d in candidates if d.version == dep_version or dep_version.startswith(d.version + "(")), None)
                    if target:
                        edges.append(Edge(parent.id, target.id, kind))
        # pnpm v9 stores dependency edges in a separate snapshots section.
        snapshot_entries = _entries(sections.get("snapshots", []), 2)
        if len(snapshot_entries) > MAX_PNPM_PACKAGES:
            warnings.append(
                f"pnpm snapshot count exceeds {MAX_PNPM_PACKAGES}; remaining entries were skipped."
            )
            snapshot_entries = snapshot_entries[:MAX_PNPM_PACKAGES]
        for entry in snapshot_entries:
            name, version = _split_pkg_key(entry["key"])
            parent = next((d for d in by_name.get(name, []) if d.version == version), None)
            if not parent: continue
            kind = "runtime"
            for indent, body in entry["fields"]:
                if indent == 4 and body in ("dependencies:", "optionalDependencies:"):
                    kind = "optional" if body.startswith("optional") else "runtime"
                elif indent == 6 and ":" in body:
                    key, _, value = body.partition(":")
                    dep_name = _scalar(key)
                    dep_version = _scalar(value).strip("'\" ").lstrip("/")
                    candidates = by_name.get(dep_name, [])
                    target = next((d for d in candidates if dep_version and (d.version == dep_version or dep_version.startswith(d.version + "("))), None)
                    if target: edges.append(Edge(parent.id, target.id, kind))
        # Importers identify direct root dependencies in pnpm v6+.
        importer_entries = _entries(sections.get("importers", []), 2)
        if len(importer_entries) > MAX_PNPM_PACKAGES:
            warnings.append(
                f"pnpm importer count exceeds {MAX_PNPM_PACKAGES}; remaining entries were skipped."
            )
            importer_entries = importer_entries[:MAX_PNPM_PACKAGES]
        root_importer = next((e for e in importer_entries if e["key"] in (".", "")), None)
        if root_importer:
            kind = "runtime"
            for indent, body in root_importer["fields"]:
                if indent == 4 and body in ("dependencies:", "devDependencies:", "optionalDependencies:"):
                    kind = {"dependencies:": "runtime", "devDependencies:": "dev", "optionalDependencies:": "optional"}[body]
                elif indent == 6 and ":" in body:
                    key, _, val = body.partition(":"); dep_name = _scalar(key)
                    val = _scalar(val)
                    m = re.search(r"(?:version:\s*)?([^\s(]+)", val)
                    wanted = m.group(1).lstrip("/") if m else ""
                    candidates = by_name.get(dep_name, [])
                    target = next((d for d in candidates if wanted and (d.version == wanted or wanted.startswith(d.version + "("))), candidates[0] if len(candidates) == 1 else None)
                    if target:
                        target.direct = True; target.specifier = val
                        edges.append(Edge(root_id, target.id, kind))
        else:
            warnings.append("No root importer was parsed from pnpm-lock.yaml; direct dependency labels may be incomplete.")
        if "packages" not in sections:
            warnings.append("pnpm lockfile does not expose a packages section; dependency graph may be incomplete.")
        return ParsedProject("npm", root_name, root_version, deps, edges, warnings,
                             [x for x in ("pnpm-lock.yaml", "package.json") if (root / x).is_file()], self.name)
