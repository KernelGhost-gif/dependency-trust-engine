from __future__ import annotations

import re
import tomllib
from pathlib import Path
from urllib.parse import urlparse
from ..models import Dependency, Edge, ParsedProject
from .base import Adapter, read_project_text, resolve_project_file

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
            try: pyproject = tomllib.loads(read_project_text(root, root / "pyproject.toml"))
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
            try: data = tomllib.loads(read_project_text(root, lock))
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
            visited: set[Path] = set()
            active: set[Path] = set()
            max_include_depth = 8
            max_requirement_files = 128

            def collect_requirements(req_path: Path, depth: int = 0) -> None:
                if depth > max_include_depth:
                    warnings.append(f"Requirements include depth exceeds {max_include_depth}: {req_path}")
                    return
                try:
                    resolved = resolve_project_file(root, req_path)
                except ValueError as exc:
                    warnings.append(f"Rejected requirements input {req_path}: {exc}")
                    return
                if resolved in active:
                    warnings.append(f"Requirements include cycle detected: {resolved.relative_to(root.resolve())}")
                    return
                if resolved in visited:
                    return
                if len(visited) >= max_requirement_files:
                    warnings.append(f"Requirements file count exceeds {max_requirement_files}; remaining includes were skipped.")
                    return
                visited.add(resolved)
                active.add(resolved)
                relative_name = str(resolved.relative_to(root.resolve()))
                files.append(relative_name)
                logical: list[str] = []
                continuation = ""
                for line in read_project_text(root, resolved).splitlines():
                    if line.rstrip().endswith("\\"):
                        continuation += line.rstrip()[:-1] + " "
                        continue
                    logical.append(continuation + line)
                    continuation = ""
                if continuation:
                    logical.append(continuation)

                for line in logical:
                    include = re.match(r"^\s*(?:-r|--requirement)(?:=|\s+)(.+?)\s*$", line)
                    if include:
                        include_value = include.group(1).strip()
                        if " #" in include_value:
                            include_value = include_value.split(" #", 1)[0].strip()
                        include_value = include_value.strip("\'\\\"")
                        if not include_value:
                            warnings.append(f"Empty requirements include in {relative_name}")
                            continue
                        collect_requirements(resolved.parent / include_value, depth + 1)
                        continue
                    dep = _parse_req_line(line, relative_name)
                    if dep:
                        dep.direct = True
                        spec, dev = direct.get(dep.name, (dep.specifier, "dev" in resolved.name))
                        dep.specifier = spec or dep.specifier
                        dep.dev = dev
                        deps.append(dep)
                active.remove(resolved)

            for req_file in sorted(req_files):
                collect_requirements(req_file)

            unique_dependencies: dict[str, Dependency] = {}
            for dep in deps:
                if dep.id in unique_dependencies:
                    warnings.append(f"Duplicate requirement {dep.name} from {dep.dependency_path} was collapsed.")
                    continue
                unique_dependencies[dep.id] = dep
            deps = list(unique_dependencies.values())
            for dep in deps:
                edges.append(Edge(root_id, dep.id, "dev" if dep.dev else "runtime"))
            if pyproject and not req_files:
                for name, (spec, dev) in direct.items():
                    deps.append(Dependency("PyPI", name, "unknown", source="pypi.org", direct=True,
                                           specifier=spec, dev=dev, dependency_path="pyproject.toml"))
                    edges.append(Edge(root_id, deps[-1].id, "dev" if dev else "runtime"))
                files.append("pyproject.toml")
            warnings.append("No Poetry lockfile is present. Requirements/manifest dependencies are direct declarations only; transitive resolution is unavailable.")
        if not files and (root / "pyproject.toml").is_file(): files.append("pyproject.toml")
        return ParsedProject("PyPI", root_name, root_version, deps, edges, warnings, files, self.name)
