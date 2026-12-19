from __future__ import annotations

import re
import tomllib
from pathlib import Path
from urllib.parse import urlparse
from ..models import Dependency, Edge, ParsedProject
from .base import Adapter, read_text

_REQ = re.compile(r"^\s*([A-Za-z0-9_.-]+)(?:\[[^]]+\])?\s*(.*)$")


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _extract_hash(value: str) -> str:
    m = re.search(r"--hash=([A-Za-z0-9_-]+:[A-Za-z0-9+/=_-]+)", value)
    return m.group(1) if m else ""


def _parse_req_line(line: str, path: str) -> Dependency | None:
    stripped = line.strip()
    if not stripped or stripped.startswith("#") or stripped.startswith(("-e ", "--editable ", "-c ", "--constraint ")):
        return None
    if stripped.startswith(("-r ", "--requirement ")):
        return None
    if stripped.startswith("git+") or " @ git+" in stripped:
        name = "git-dependency"; url = stripped
        m = re.match(r"^([A-Za-z0-9_.-]+)\s*@\s*(git\+\S+)", stripped)
        if m: name, url = m.group(1), m.group(2)
        commit = ""
        if "@" in url:
            rev = url.rsplit("@", 1)[-1].split("#", 1)[0]
            if re.fullmatch(r"[0-9a-fA-F]{40,64}", rev): commit = rev.lower()
        return Dependency("PyPI", _norm(name), "unknown", source=url, git_commit=commit,
                          resolved=url, dependency_path=path)
    direct_url = ""
    m_direct = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^]]+\])?\s*@\s*(https?://\S+)", stripped)
    if m_direct:
        return Dependency("PyPI", _norm(m_direct.group(1)), "unknown", source=m_direct.group(2),
                          resolved=m_direct.group(2), dependency_path=path)
    match = _REQ.match(stripped)
    if not match:
        return None
    name, rest = match.group(1), match.group(2)
    rest = rest.split(";", 1)[0].split(" --hash=", 1)[0].strip()
    version = "unknown"
    pin = re.search(r"(?:===|==)\s*([^,\s;]+)", rest)
    if pin: version = pin.group(1)
    return Dependency("PyPI", _norm(name), version, source="pypi.org",
                      integrity=_extract_hash(stripped), specifier=rest,
                      dependency_path=path, metadata={"pinned": bool(pin)})


class PythonAdapter:
    name = "python-lock-and-requirements"
    ecosystem = "PyPI"

    def detect(self, root: Path) -> bool:
        return any((root / x).is_file() for x in ("poetry.lock", "requirements.txt", "requirements-dev.txt", "pyproject.toml"))

    def parse(self, root: Path) -> ParsedProject:
        pyproject = {}
        if (root / "pyproject.toml").is_file():
            try: pyproject = tomllib.loads(read_text(root / "pyproject.toml"))
            except tomllib.TOMLDecodeError as exc: raise ValueError(f"invalid pyproject.toml: {exc}") from exc
        tool_poetry = (pyproject.get("tool") or {}).get("poetry") or {}
        project = pyproject.get("project") or {}
        root_name = str(tool_poetry.get("name") or project.get("name") or root.name)
        root_version = str(tool_poetry.get("version") or project.get("version") or "")
        direct: dict[str, tuple[str, bool]] = {}
        for name, value in (tool_poetry.get("dependencies") or {}).items():
            if name == "python": continue
            spec = str(value.get("version", "*")) if isinstance(value, dict) else str(value)
            direct[_norm(name)] = (spec, False)
        for group in (tool_poetry.get("group") or {}).values():
            if isinstance(group, dict):
                for name, value in ((group.get("dependencies") or {}).items()):
                    spec = str(value.get("version", "*")) if isinstance(value, dict) else str(value)
                    direct[_norm(name)] = (spec, True)
        for raw in project.get("dependencies", []) or []:
            dep = _parse_req_line(str(raw), "pyproject.toml")
            if dep: direct[dep.name] = (dep.specifier, False)
        for values in (project.get("optional-dependencies") or {}).values():
            for raw in values:
                dep = _parse_req_line(str(raw), "pyproject.toml")
                if dep: direct[dep.name] = (dep.specifier, False)
        deps: list[Dependency] = []; edges: list[Edge] = []; warnings: list[str] = []
        root_id = f"root:{root_name}"
        files: list[str] = []
        lock = root / "poetry.lock"
        if lock.is_file():
            try: data = tomllib.loads(read_text(lock))
            except tomllib.TOMLDecodeError as exc: raise ValueError(f"invalid poetry.lock: {exc}") from exc
            packages = data.get("package", [])
            by_name: dict[str, list[Dependency]] = {}
            for item in packages:
                if not isinstance(item, dict) or not item.get("name") or not item.get("version"): continue
                name = _norm(str(item["name"])); source_info = item.get("source") or {}
                source = str(source_info.get("url") or source_info.get("type") or "pypi.org") if isinstance(source_info, dict) else str(source_info)
                resolved = str(source_info.get("url", "")) if isinstance(source_info, dict) else ""
                file_records = item.get("files") if isinstance(item.get("files"), list) else []
                checksum = str(file_records[0].get("hash", "")) if file_records and isinstance(file_records[0], dict) else ""
                dep = Dependency("PyPI", name, str(item["version"]), source=source,
                                 registry="pypi.org" if "pypi" in source.lower() else source,
                                 checksum=checksum, resolved=resolved, dependency_path="poetry.lock",
                                 metadata={"groups": item.get("groups", []), "python_constraint": item.get("python-versions", "")})
                spec, dev = direct.get(name, ("", False)); dep.direct = name in direct; dep.specifier = spec; dep.dev = dev
                deps.append(dep); by_name.setdefault(name, []).append(dep)
            for item in packages:
                parent_name = _norm(str(item.get("name", ""))); parent_candidates = by_name.get(parent_name, [])
                parent = next((d for d in parent_candidates if d.version == str(item.get("version", ""))), None)
                if not parent: continue
                requirements = item.get("dependencies") or {}
                if isinstance(requirements, dict):
                    for child_name in requirements:
                        candidates = by_name.get(_norm(str(child_name)), [])
                        if candidates: edges.append(Edge(parent.id, candidates[0].id))
                elif isinstance(requirements, list):
                    for child in requirements:
                        child_name = _norm(str(child.get("name", ""))) if isinstance(child, dict) else _norm(str(child))
                        candidates = by_name.get(child_name, [])
                        if candidates: edges.append(Edge(parent.id, candidates[0].id))
            files.append("poetry.lock")
            if pyproject: files.append("pyproject.toml")
            for dep in deps:
                if dep.direct: edges.append(Edge(root_id, dep.id, "dev" if dep.dev else "runtime"))
            if not direct: warnings.append("poetry.lock parsed without a usable pyproject.toml; direct dependencies are unknown.")
        else:
            req_files = [p for p in root.glob("requirements*.txt") if p.is_file()]
            for req_file in sorted(req_files):
                lines = read_text(req_file).splitlines()
                logical = []; continuation = ""
                for line in lines:
                    if line.rstrip().endswith("\\"):
                        continuation += line.rstrip()[:-1] + " "; continue
                    logical.append(continuation + line); continuation = ""
                if continuation: logical.append(continuation)
                for line in logical:
                    include = re.match(r"^\s*(?:-r|--requirement)\s+(.+)$", line)
                    if include:
                        target = (req_file.parent / include.group(1).strip()).resolve()
                        try: target.relative_to(root.resolve())
                        except ValueError:
                            warnings.append(f"Rejected requirements include outside project root: {include.group(1).strip()}"); continue
                        if target.is_file():
                            for included_line in read_text(target).splitlines():
                                dep = _parse_req_line(included_line, str(target.relative_to(root)))
                                if dep:
                                    dep.direct = True; deps.append(dep); edges.append(Edge(root_id, dep.id))
                        else: warnings.append(f"Requirements include not found: {include.group(1).strip()}")
                        continue
                    dep = _parse_req_line(line, str(req_file.relative_to(root)))
                    if dep:
                        dep.direct = True
                        spec, dev = direct.get(dep.name, (dep.specifier, "dev" in req_file.name))
                        dep.specifier = spec or dep.specifier; dep.dev = dev
                        deps.append(dep); edges.append(Edge(root_id, dep.id, "dev" if dep.dev else "runtime"))
                files.append(str(req_file.relative_to(root)))
            if pyproject and not req_files:
                for name, (spec, dev) in direct.items():
                    deps.append(Dependency("PyPI", name, "unknown", source="pypi.org", direct=True,
                                           specifier=spec, dev=dev, dependency_path="pyproject.toml"))
                    edges.append(Edge(root_id, deps[-1].id, "dev" if dev else "runtime"))
                files.append("pyproject.toml")
            warnings.append("No Poetry lockfile is present. Requirements/manifest dependencies are direct declarations only; transitive resolution is unavailable.")
        if not files and (root / "pyproject.toml").is_file(): files.append("pyproject.toml")
        return ParsedProject("PyPI", root_name, root_version, deps, edges, warnings, files, self.name)
