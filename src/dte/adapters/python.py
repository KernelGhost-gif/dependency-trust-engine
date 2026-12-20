from __future__ import annotations

import re
import tomllib
from pathlib import Path
from urllib.parse import urlparse
from ..models import Dependency, Edge, ParsedProject
from .base import Adapter, read_project_text, resolve_project_file
from ..versioning import version_satisfies

MAX_POETRY_PACKAGES = 100_000
MAX_REQUIREMENT_FILES = 128
MAX_REQUIREMENT_INCLUDE_DEPTH = 8

_REQ = re.compile(r"^\s*([A-Za-z0-9_.-]+)(?:\[([^]]+)\])?\s*(.*)$")


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _extract_hash(value: str) -> str:
    m = re.search(r"--hash=([A-Za-z0-9_-]+:[A-Za-z0-9+/=_-]+)", value)
    return m.group(1) if m else ""


def _parse_req_line(line: str, path: str) -> Dependency | None:
    stripped = line.strip()
    if (
        not stripped
        or stripped.startswith("#")
        or stripped.startswith(("-e ", "--editable ", "-c ", "--constraint "))
    ):
        return None
    if stripped.startswith(("-r ", "--requirement ")):
        return None

    requirement, separator, marker = stripped.partition(";")
    requirement = requirement.strip()
    marker = marker.strip() if separator else ""

    def metadata(extras: str = "", direct_reference: str = "") -> dict:
        result = {}
        if extras:
            result["extras"] = sorted({item.strip().lower() for item in extras.split(",") if item.strip()})
        if marker:
            result["environment_marker"] = marker
        if direct_reference:
            result["direct_reference"] = direct_reference
        return result

    git_match = re.match(
        r"^([A-Za-z0-9_.-]+)(?:\[([^]]+)\])?\s*@\s*(git\+\S+)$",
        requirement,
    )
    if requirement.startswith("git+") or git_match:
        url = git_match.group(3) if git_match else requirement
        extras = git_match.group(2) if git_match else ""
        name = git_match.group(1) if git_match else ""
        if not name:
            egg = re.search(r"(?:[#&])egg=([^&]+)", url)
            name = egg.group(1) if egg else "git-dependency"
        commit = ""
        revision = url.rsplit("@", 1)[-1].split("#", 1)[0] if "@" in url else ""
        if re.fullmatch(r"[0-9a-fA-F]{40,64}", revision):
            commit = revision.lower()
        return Dependency(
            "PyPI", _norm(name), "unknown", source=url, git_commit=commit,
            resolved=url, dependency_path=path,
            metadata=metadata(extras, url) | {"direct_reference_kind": "git"},
        )

    direct_match = re.match(
        r"^([A-Za-z0-9_.-]+)(?:\[([^]]+)\])?\s*@\s*((?:https?|file)://\S+)$",
        requirement,
    )
    if direct_match:
        name, extras, url = direct_match.groups()
        return Dependency(
            "PyPI", _norm(name), "unknown", source=url,
            resolved=url, dependency_path=path,
            metadata=metadata(extras, url) | {"direct_reference_kind": "url"},
        )

    match = _REQ.match(requirement)
    if not match:
        return None
    name, extras, rest = match.group(1), match.group(2) or "", match.group(3)
    rest = rest.split(" --hash=", 1)[0].strip()
    version = "unknown"
    pin = re.search(r"(?:===|==)\s*([0-9][0-9A-Za-z.!+_*xX-]*)", rest)
    if pin and not any(marker in pin.group(1) for marker in ("*", "x", "X")):
        version = pin.group(1)
    return Dependency(
        "PyPI", _norm(name), version, source="pypi.org",
        integrity=_extract_hash(stripped), specifier=rest,
        dependency_path=path,
        metadata={
            "pinned": bool(pin and version != "unknown"),
            **metadata(extras),
        },
    )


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
        direct_metadata: dict[str, dict] = {}
        for name, value in (tool_poetry.get("dependencies") or {}).items():
            if name == "python": continue
            spec = str(value.get("version", "*")) if isinstance(value, dict) else str(value)
            normalized = _norm(name)
            direct[normalized] = (spec, False)
            if isinstance(value, dict):
                direct_metadata[normalized] = {
                    key: value[key]
                    for key in ("extras", "markers", "source", "python")
                    if key in value
                }
                if value.get("optional") is True:
                    direct_metadata[normalized]["optional"] = True
        for group_name, group in (tool_poetry.get("group") or {}).items():
            if isinstance(group, dict):
                for name, value in (group.get("dependencies") or {}).items():
                    spec = str(value.get("version", "*")) if isinstance(value, dict) else str(value)
                    normalized = _norm(name)
                    direct[normalized] = (spec, True)
                    direct_metadata.setdefault(normalized, {})["poetry_group"] = str(group_name)
                    if isinstance(value, dict):
                        for key in ("extras", "markers", "source", "python"):
                            if key in value:
                                direct_metadata[normalized][key] = value[key]
        for raw in project.get("dependencies", []) or []:
            dep = _parse_req_line(str(raw), "pyproject.toml")
            if dep:
                direct[dep.name] = (dep.specifier, False)
                direct_metadata[dep.name] = dict(dep.metadata)
        for group_name, values in (project.get("optional-dependencies") or {}).items():
            for raw in values:
                dep = _parse_req_line(str(raw), "pyproject.toml")
                if dep:
                    direct[dep.name] = (dep.specifier, False)
                    direct_metadata[dep.name] = dict(dep.metadata) | {
                        "optional": True,
                        "optional_dependency_group": str(group_name),
                    }
        deps: list[Dependency] = []; edges: list[Edge] = []; warnings: list[str] = []
        root_id = f"root:{root_name}"
        files: list[str] = []
        lock = root / "poetry.lock"
        if lock.is_file():
            try: data = tomllib.loads(read_project_text(root, lock))
            except tomllib.TOMLDecodeError as exc: raise ValueError(f"invalid poetry.lock: {exc}") from exc
            packages = data.get("package", [])
            if not isinstance(packages, list):
                raise ValueError("poetry.lock package section must be an array")
            if len(packages) > MAX_POETRY_PACKAGES:
                warnings.append(
                    f"Poetry package count exceeds {MAX_POETRY_PACKAGES}; remaining entries were skipped."
                )
                packages = packages[:MAX_POETRY_PACKAGES]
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
                                 metadata={
                                     "groups": item.get("groups", []),
                                     "python_constraint": item.get("python-versions", ""),
                                     **direct_metadata.get(name, {}),
                                 })
                spec, dev = direct.get(name, ("", False))
                dep.direct = False
                dep.specifier = spec
                dep.dev = dev
                dep.optional = bool(direct_metadata.get(name, {}).get("optional", False))
                deps.append(dep)
                by_name.setdefault(name, []).append(dep)
            for item in packages:
                parent_name = _norm(str(item.get("name", "")))
                parent_candidates = by_name.get(parent_name, [])
                parent = next((d for d in parent_candidates if d.version == str(item.get("version", ""))), None)
                if not parent:
                    continue
                requirements = item.get("dependencies") or {}
                if isinstance(requirements, dict):
                    iterable = requirements.items()
                elif isinstance(requirements, list):
                    iterable = []
                    for child in requirements:
                        if isinstance(child, dict):
                            iterable.append((child.get("name", ""), child))
                        else:
                            iterable.append((str(child), {}))
                else:
                    warnings.append(f"Unsupported Poetry dependency table for {parent.name}@{parent.version}.")
                    continue

                for child_name, child_spec in iterable:
                    normalized_child = _norm(str(child_name))
                    candidates = by_name.get(normalized_child, [])
                    if isinstance(child_spec, dict):
                        wanted = str(child_spec.get("version", "*") or "*")
                        edge_kind = "optional" if child_spec.get("optional") is True else "runtime"
                    elif isinstance(child_spec, str):
                        wanted = child_spec or "*"
                        edge_kind = "runtime"
                    else:
                        wanted = "*"
                        edge_kind = "runtime"
                    matching = [
                        candidate for candidate in candidates
                        if version_satisfies(candidate.version, wanted, "PyPI")
                    ]
                    if len(matching) == 1:
                        edges.append(Edge(parent.id, matching[0].id, edge_kind))
                    elif len(matching) > 1:
                        warnings.append(
                            f"Ambiguous Poetry edge {parent.name}@{parent.version} -> "
                            f"{normalized_child} ({wanted}); no edge was guessed."
                        )
                    elif len(candidates) == 1 and wanted == "*":
                        edges.append(Edge(parent.id, candidates[0].id, edge_kind))
                    elif candidates:
                        warnings.append(
                            f"No Poetry lock version matched {normalized_child} ({wanted}) "
                            f"required by {parent.name}@{parent.version}."
                        )

            # Mark only lockfile versions satisfying the direct declaration.
            for name, (specifier, dev) in direct.items():
                candidates = by_name.get(name, [])
                matching = [
                    candidate for candidate in candidates
                    if version_satisfies(candidate.version, specifier or "*", "PyPI")
                ]
                if len(matching) == 1:
                    matching[0].direct = True
                    matching[0].specifier = specifier
                    matching[0].dev = dev
                elif len(matching) > 1:
                    warnings.append(
                        f"Ambiguous direct Poetry dependency {name} ({specifier}); "
                        "multiple locked versions satisfy it."
                    )
                elif candidates:
                    warnings.append(
                        f"No Poetry lock version matched direct dependency {name} ({specifier})."
                    )
            files.append("poetry.lock")
            if pyproject: files.append("pyproject.toml")
            for dep in deps:
                if dep.direct:
                    kind = "dev" if dep.dev else "optional" if dep.optional else "runtime"
                    edges.append(Edge(root_id, dep.id, kind))
            if not direct: warnings.append("poetry.lock parsed without a usable pyproject.toml; direct dependencies are unknown.")
        else:
            req_files = sorted(p for p in root.glob("requirements*.txt") if p.is_file())
            if len(req_files) > MAX_REQUIREMENT_FILES:
                warnings.append(
                    f"Top-level requirements file count exceeds {MAX_REQUIREMENT_FILES}; remaining files were skipped."
                )
                req_files = req_files[:MAX_REQUIREMENT_FILES]
            visited: set[Path] = set()
            active: set[Path] = set()
            max_include_depth = MAX_REQUIREMENT_INCLUDE_DEPTH
            max_requirement_files = MAX_REQUIREMENT_FILES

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
                    metadata = dict(direct_metadata.get(name, {}))
                    optional = bool(metadata.get("optional", False))
                    deps.append(Dependency("PyPI", name, "unknown", source="pypi.org", direct=True,
                                           specifier=spec, dev=dev, optional=optional,
                                           dependency_path="pyproject.toml", metadata=metadata))
                    kind = "dev" if dev else "optional" if optional else "runtime"
                    edges.append(Edge(root_id, deps[-1].id, kind))
                files.append("pyproject.toml")
            warnings.append("No Poetry lockfile is present. Requirements/manifest dependencies are direct declarations only; transitive resolution is unavailable.")
        if not files and (root / "pyproject.toml").is_file(): files.append("pyproject.toml")
        return ParsedProject("PyPI", root_name, root_version, deps, edges, warnings, files, self.name)
