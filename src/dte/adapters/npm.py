from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import urlparse
from ..models import Dependency, Edge, ParsedProject
from .base import Adapter, parse_manifest, read_project_text, strict_json_loads

DEFAULT_REGISTRY = "https://registry.npmjs.org/"
MAX_LOCK_PACKAGES = 100_000
MAX_LOCK_V1_ENTRIES = 100_000


def _registry_from_url(url: str) -> str:
    if not url:
        return ""
    parsed = urlparse(url)
    return f"{parsed.scheme}://{parsed.netloc}/" if parsed.scheme and parsed.netloc else ""


def _sri_valid(value: str) -> bool:
    import base64
    if not value:
        return False
    expected = {"sha1": 20, "sha256": 32, "sha384": 48, "sha512": 64}
    for token in value.split():
        token = token.split("?", 1)[0]
        match = re.fullmatch(r"(sha1|sha256|sha384|sha512)-([A-Za-z0-9+/]+={0,2})", token)
        if not match:
            continue
        try:
            digest = base64.b64decode(match.group(2), validate=True)
        except ValueError:
            continue
        if len(digest) == expected[match.group(1)]:
            return True
    return False


def _node_name(path: str) -> str:
    path = path.strip("/")
    if not path:
        return ""
    if path.startswith("node_modules/"):
        path = path[len("node_modules/"):]
    parts = path.split("/node_modules/")
    tail = parts[-1]
    segs = tail.split("/")
    if segs[0].startswith("@") and len(segs) > 1:
        return "/".join(segs[:2])
    return segs[0]


def _find_npm_target(parent_path: str, dep_name: str, path_to_dep: dict[str, Dependency]) -> Dependency | None:
    current = parent_path
    while True:
        candidate_path = (current + "/node_modules/" if current else "node_modules/") + dep_name
        if candidate_path in path_to_dep:
            return path_to_dep[candidate_path]
        if "/node_modules/" not in current:
            break
        current = current.rsplit("/node_modules/", 1)[0]
    return path_to_dep.get("node_modules/" + dep_name)


class NpmAdapter:
    name = "npm-lock"
    ecosystem = "npm"

    def detect(self, root: Path) -> bool:
        return any((root / x).is_file() for x in ("package-lock.json", "npm-shrinkwrap.json", "package.json"))

    def parse(self, root: Path) -> ParsedProject:
        lock_path = root / ("npm-shrinkwrap.json" if (root / "npm-shrinkwrap.json").is_file() else "package-lock.json")
        lock_name = lock_path.name
        import json
        if lock_path.is_file():
            try:
                lock = strict_json_loads(read_project_text(root, lock_path))
            except (ValueError, json.JSONDecodeError, RecursionError) as exc:
                raise ValueError(f"invalid {lock_name}: {exc}") from exc
        else:
            lock = {}
        if not isinstance(lock, dict):
            raise ValueError(f"{lock_name} must be a JSON object")
        manifest = parse_manifest(root, "package.json")
        root_name = str(manifest.get("name") or lock.get("name") or root.name)
        root_version = str(manifest.get("version") or lock.get("version") or "")
        deps: list[Dependency] = []; edges: list[Edge] = []; warnings: list[str] = []
        root_id = f"root:{root_name}"
        packages = lock.get("packages")
        if isinstance(packages, dict):
            path_to_dep: dict[str, Dependency] = {}
            for package_index, (path, item) in enumerate(packages.items()):
                if package_index >= MAX_LOCK_PACKAGES:
                    warnings.append(f"npm lockfile package count exceeds {MAX_LOCK_PACKAGES}; remaining entries were skipped.")
                    break
                if not path or not isinstance(item, dict):
                    continue
                name = str(item.get("name") or _node_name(str(path)))
                version = str(item.get("version") or "unknown")
                resolved = str(item.get("resolved") or "")
                integrity = str(item.get("integrity") or "")
                registry = _registry_from_url(resolved)
                source = resolved or registry or "npm-registry"
                git_commit = ""
                if resolved.startswith(("git+", "git://")) and "#" in resolved:
                    candidate = resolved.rsplit("#", 1)[-1]
                    if re.fullmatch(r"[0-9a-fA-F]{40,64}", candidate): git_commit = candidate.lower()
                dep = Dependency("npm", name, version, source=source, registry=registry,
                                 integrity=integrity, resolved=resolved, git_commit=git_commit,
                                 dev=bool(item.get("dev", False)), optional=bool(item.get("optional", False)),
                                 dependency_path=lock_name,
                                 metadata={"lock_path": str(path), "has_install_script": bool(item.get("hasInstallScript", False))})
                if item.get("inBundle"):
                    dep.metadata["bundled"] = True
                deps.append(dep); path_to_dep[str(path)] = dep
                if dep.integrity and not _sri_valid(dep.integrity):
                    warnings.append(f"Malformed npm integrity field for {name}@{version}.")
                if resolved and registry and registry != DEFAULT_REGISTRY:
                    dep.metadata["non_default_registry"] = True
            for package_index, (path, item) in enumerate(packages.items()):
                if package_index >= MAX_LOCK_PACKAGES:
                    break
                if not path or not isinstance(item, dict):
                    continue
                parent = path_to_dep.get(str(path))
                if not parent:
                    continue
                for kind, key in (("runtime", "dependencies"), ("optional", "optionalDependencies"), ("dev", "devDependencies"), ("peer", "peerDependencies")):
                    declarations = item.get(key) or {}
                    if not isinstance(declarations, dict):
                        warnings.append(f"Invalid npm {key} map for lockfile entry {path}; it was ignored.")
                        continue
                    for dep_name in declarations:
                        target = _find_npm_target(str(path), str(dep_name), path_to_dep)
                        if target:
                            edges.append(Edge(parent.id, target.id, kind))
            root_lock = packages.get("", {}) if isinstance(packages.get(""), dict) else {}
            for kind, key in (("runtime", "dependencies"), ("optional", "optionalDependencies"), ("dev", "devDependencies"), ("peer", "peerDependencies")):
                declarations = manifest.get(key) or root_lock.get(key) or lock.get(key) or {}
                if not isinstance(declarations, dict):
                    warnings.append(f"Invalid root npm {key} map; it was ignored.")
                    continue
                for dep_name in declarations:
                    target = _find_npm_target("", str(dep_name), path_to_dep)
                    if target:
                        target.direct = True
                        target.specifier = str(declarations.get(dep_name, ""))
                        edges.append(Edge(root_id, target.id, kind))
        else:
            # npm lockfile v1 dependency tree.
            stack = [(lock.get("dependencies") or {}, root_id, 1)]
            visited_entries = 0
            while stack:
                tree, parent_id, depth = stack.pop()
                if depth > 1000:
                    warnings.append("npm v1 dependency nesting exceeded 1000 levels; remaining entries were skipped.")
                    continue
                for name, item in (tree or {}).items():
                    if not isinstance(item, dict):
                        continue
                    visited_entries += 1
                    if visited_entries > MAX_LOCK_V1_ENTRIES:
                        warnings.append(f"npm v1 dependency count exceeded {MAX_LOCK_V1_ENTRIES} entries; remaining entries were skipped.")
                        stack.clear(); break
                    version = str(item.get("version") or "unknown")
                    resolved = str(item.get("resolved") or "")
                    dep = Dependency("npm", str(name), version, source=resolved or "npm-registry",
                                     registry=_registry_from_url(resolved), resolved=resolved,
                                     integrity=str(item.get("integrity") or ""), depth=depth,
                                     dev=bool(item.get("dev", False)), optional=bool(item.get("optional", False)),
                                     dependency_path=lock_name)
                    deps.append(dep); edges.append(Edge(parent_id, dep.id))
                    children = item.get("dependencies") or {}
                    if isinstance(children, dict): stack.append((children, dep.id, depth + 1))
            for key in ("dependencies", "devDependencies", "optionalDependencies"):
                direct_names = set((manifest.get(key) or {}).keys())
                for dep in deps:
                    if dep.name in direct_names:
                        dep.direct = True; dep.specifier = str((manifest.get(key) or {}).get(dep.name, ""))
        if not lock_path.is_file():
            for key, kind in (("dependencies", "runtime"), ("devDependencies", "dev"), ("optionalDependencies", "optional"), ("peerDependencies", "peer")):
                for alias, declaration in (manifest.get(key) or {}).items():
                    spec = str(declaration.get("version", "*")) if isinstance(declaration, dict) else str(declaration)
                    package_name = str(alias)
                    if spec.startswith("npm:"):
                        target = spec[len("npm:"):].split("@", 1)
                        if target[0].startswith("@"):  # scoped alias
                            scoped = spec[len("npm:"):]
                            package_name = scoped.rsplit("@", 1)[0]
                        else:
                            package_name = target[0]
                    url = spec if spec.startswith(("git+", "https://", "http://")) else ""
                    commit = ""
                    if url.startswith("git+") and "#" in url:
                        candidate = url.rsplit("#", 1)[-1]
                        if re.fullmatch(r"[0-9a-fA-F]{40,64}", candidate): commit = candidate.lower()
                    dep = Dependency("npm", package_name, "unknown", source=url or "npm-registry",
                                     registry=_registry_from_url(url), resolved=url, direct=True,
                                     specifier=spec, git_commit=commit, dev=kind == "dev", optional=kind == "optional",
                                     dependency_path="package.json", metadata={"pinned": False, "alias": str(alias)})
                    deps.append(dep); edges.append(Edge(root_id, dep.id, kind))
            warnings.append("package.json parsed without an npm lockfile; only declared direct dependencies are known and versions are not resolved.")
        elif not packages:
            warnings.append("npm lockfile has no v2/v3 packages map; using the v1 nested dependency tree.")
        for dep in deps:
            if dep.metadata.get("has_install_script"):
                warnings.append(f"{dep.name}@{dep.version} declares an install script in the lockfile; execution was not attempted.")
        if not manifest:
            warnings.append("package.json is absent; root-level direct dependency classification may be incomplete.")
        return ParsedProject("npm", root_name, root_version, deps, edges, warnings,
                             [x for x in (lock_name, "package.json") if (root / x).is_file()], self.name)
