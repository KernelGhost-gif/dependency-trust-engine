from __future__ import annotations

import re
import tomllib
from pathlib import Path
from ..models import Dependency, Edge, ParsedProject
from .base import Adapter, read_project_text


MAX_CARGO_PACKAGES = 100_000


def _cargo_dep_ref(value: str):
    # Cargo.lock's dependency strings: name version (source), with optional `(*)`.
    value = value.strip().removesuffix(" (*)")
    m = re.match(r"^(.+?)\s+([^\s]+)(?:\s+\((.+)\))?$", value)
    return (m.group(1), m.group(2), m.group(3) or "") if m else (value, "", "")


class CargoAdapter:
    name = "cargo-lock"
    ecosystem = "cargo"

    def detect(self, root: Path) -> bool:
        return (root / "Cargo.lock").is_file() or (root / "Cargo.toml").is_file()

    def parse(self, root: Path) -> ParsedProject:
        has_lock = (root / "Cargo.lock").is_file()
        lock = tomllib.loads(read_project_text(root, root / "Cargo.lock")) if has_lock else {}
        manifest = {}
        for file in ("Cargo.toml",):
            if (root / file).is_file():
                manifest = tomllib.loads(read_project_text(root, root / file)); break
        root_pkg = manifest.get("package", {})
        root_name = root_pkg.get("name", root.name)
        root_version = str(root_pkg.get("version", ""))
        packages = lock.get("package", [])
        if not isinstance(packages, list):
            raise ValueError("Cargo.lock package section must be an array")
        warnings: list[str] = []
        if len(packages) > MAX_CARGO_PACKAGES:
            warnings.append(
                f"Cargo.lock package count exceeds {MAX_CARGO_PACKAGES}; remaining entries were skipped."
            )
            packages = packages[:MAX_CARGO_PACKAGES]
        deps: list[Dependency] = []
        index: dict[tuple[str, str, str], Dependency] = {}
        by_name: dict[str, list[Dependency]] = {}
        for p in packages:
            if not isinstance(p, dict) or not p.get("name") or not p.get("version"):
                continue
            source = str(p.get("source", ""))
            git_commit = ""
            if source.startswith("git+") and "#" in source:
                candidate = source.rsplit("#", 1)[-1]
                if re.fullmatch(r"[0-9a-fA-F]{40,64}", candidate):
                    git_commit = candidate.lower()
            checksum = str(p.get("checksum", ""))
            package_key = (str(p["name"]), str(p["version"]), source)
            if package_key in index:
                previous = index[package_key]
                if previous.checksum != checksum:
                    warnings.append(
                        f"Conflicting duplicate Cargo.lock package {p['name']}@{p['version']} "
                        f"from {source}; the later record was ignored."
                    )
                else:
                    warnings.append(
                        f"Duplicate Cargo.lock package {p['name']}@{p['version']} from {source} was collapsed."
                    )
                continue
            dep = Dependency("cargo", str(p["name"]), str(p["version"]), source=source,
                             registry="crates.io" if source.startswith("registry+") else source,
                             checksum=checksum, git_commit=git_commit,
                             dependency_path="Cargo.lock")
            deps.append(dep)
            index[package_key] = dep
            by_name.setdefault(dep.name, []).append(dep)
        edges: list[Edge] = []
        root_id = f"root:{root_name}"
        for p in packages:
            source = str(p.get("source", "")); parent = index.get((str(p.get("name", "")), str(p.get("version", "")), source))
            if not parent:
                continue
            for raw in p.get("dependencies", []) or []:
                name, version, target_source = _cargo_dep_ref(str(raw))
                candidates = [
                    candidate for candidate in by_name.get(name, [])
                    if (not version or candidate.version == version)
                    and (not target_source or candidate.source == target_source)
                ]
                if len(candidates) == 1:
                    edges.append(Edge(parent.id, candidates[0].id))
                elif len(candidates) > 1:
                    warnings.append(
                        f"Ambiguous Cargo.lock edge {parent.name}@{parent.version} -> "
                        f"{name} {version}; multiple sources match and no edge was guessed."
                    )
        direct_declarations: dict[str, dict] = {}
        for section, kind in (("dependencies", "runtime"), ("dev-dependencies", "dev"), ("build-dependencies", "build")):
            for alias, value in (manifest.get(section) or {}).items():
                entry = value if isinstance(value, dict) else {"version": str(value)}
                direct_declarations[str(alias)] = {"package": str(entry.get("package", alias)),
                                                   "version": str(entry.get("version", "*")),
                                                   "git": str(entry.get("git", "")),
                                                   "rev": str(entry.get("rev", "")),
                                                   "branch": str(entry.get("branch", "")),
                                                   "tag": str(entry.get("tag", "")),
                                                   "path": str(entry.get("path", "")), "kind": kind}
        for _, table in (manifest.get("target") or {}).items():
            if not isinstance(table, dict): continue
            for section, kind in (("dependencies", "runtime"), ("dev-dependencies", "dev"), ("build-dependencies", "build")):
                for alias, value in (table.get(section) or {}).items():
                    entry = value if isinstance(value, dict) else {"version": str(value)}
                    direct_declarations[str(alias)] = {"package": str(entry.get("package", alias)),
                                                       "version": str(entry.get("version", "*")),
                                                       "git": str(entry.get("git", "")),
                                                       "rev": str(entry.get("rev", "")),
                                                       "branch": str(entry.get("branch", "")),
                                                       "tag": str(entry.get("tag", "")),
                                                       "path": str(entry.get("path", "")), "kind": kind}
        for alias, declaration in direct_declarations.items():
            package_name = declaration["package"]
            candidates = by_name.get(package_name, []) or by_name.get(alias, [])
            spec = declaration["version"]
            matching = [
                candidate for candidate in candidates
                if not spec or spec == "*" or _cargo_match(candidate.version, spec)
            ]
            if len(matching) == 1:
                matching[0].direct = True
                matching[0].specifier = spec
                edges.append(Edge(root_id, matching[0].id, declaration["kind"]))
            elif len(matching) > 1:
                warnings.append(
                    f"Ambiguous direct Cargo dependency {alias} ({spec}); "
                    "multiple lock entries match and no edge was guessed."
                )
            elif has_lock:
                warnings.append(
                    f"No Cargo.lock package matched direct dependency {alias} ({spec})."
                )
            elif not has_lock:
                git_url = declaration["git"]
                rev = declaration["rev"]
                git_commit = rev.lower() if re.fullmatch(r"[0-9a-fA-F]{40,64}", rev) else ""
                source = ("git+" + git_url) if git_url else ("path:" + declaration["path"] if declaration["path"] else "crates.io")
                dep = Dependency("cargo", package_name, "unknown", source=source,
                                 registry="" if git_url or declaration["path"] else "crates.io",
                                 direct=True, specifier=spec, git_commit=git_commit,
                                 dependency_path="Cargo.toml", metadata={"alias": alias, "dependency_kind": declaration["kind"]})
                deps.append(dep); by_name.setdefault(package_name, []).append(dep)
                edges.append(Edge(root_id, dep.id, declaration["kind"]))
        if not has_lock:
            warnings.append("Cargo.toml parsed without Cargo.lock; only direct declarations are known and resolved versions are unpinned.")
        if not (root / "Cargo.toml").is_file():
            warnings.append("Cargo.lock found without Cargo.toml; direct/transitive labels may be incomplete.")
        for d in deps:
            if d.source.startswith("git+") and not d.git_commit:
                warnings.append(f"Git dependency {d.name} has no full commit in its lockfile source.")
            if not d.checksum and d.source.startswith("registry+"):
                warnings.append(f"Registry dependency {d.name}@{d.version} has no Cargo checksum.")
        return ParsedProject("cargo", root_name, root_version, deps, edges, warnings,
                             [x for x in ("Cargo.lock", "Cargo.toml") if (root / x).is_file()], self.name)


def _cargo_match(version: str, spec: str) -> bool:
    from ..versioning import version_satisfies
    # Cargo caret is the default for bare version strings.
    spec = spec.strip()
    if spec and not spec.startswith(("^", "~", ">", "<", "=", "!")) and "," not in spec:
        spec = "^" + spec
    return version_satisfies(version, spec, "cargo")
