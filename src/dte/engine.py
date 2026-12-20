"""Dependency discovery, graph construction and explainable evidence analysis."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import stat
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from .advisories import (load_malicious_intel, load_osv_database, malicious_matches,
                         match_offline_advisories, query_osv, registry_metadata)
from .cache import JsonCache
from .models import Dependency, Edge, Evidence, ParsedProject, ScanResult, redact_text
from .adapters import DEFAULT_ADAPTERS
from .versioning import version_satisfies

MAX_TOTAL_DEPENDENCIES = 100_000
MAX_TOTAL_EDGES = 500_000
MAX_GRAPH_DEPTH = 100_000


TRUST_POINTS = {
    "malicious_intel": 70,
    "integrity_mismatch": 75,
    "invalid_integrity": 45,
    "unpinned_git": 25,
    "unpinned_dependency": 18,
    "source_change": 20,
    "maintainer_roster_change": 12,
    "release_burst": 10,
    "stale_release": 8,
    "install_script": 6,
    "non_default_registry": 5,
    "missing_integrity": 5,
    "missing_checksum": 5,
    "new_dependency": 5,
}


def _safe_artifact_path(root: Path, dep: Dependency) -> Path | None:
    """Derive an artifact path and reject traversal or symlink escapes."""
    if dep.ecosystem == "npm":
        parts = dep.name.split("/") if dep.name.startswith("@") else [dep.name]
        relative = Path("npm", *parts, dep.version + ".tgz")
    elif dep.ecosystem == "cargo":
        relative = Path("cargo", f"{dep.name}-{dep.version}.crate")
    else:
        relative = Path("PyPI", dep.name, dep.version + ".artifact")
    try:
        base = Path(root).expanduser().resolve()
        candidate = base / relative
        target = candidate.resolve(strict=False)
        target.relative_to(base)
        return target
    except (OSError, ValueError):
        return None


def _hash_artifact(artifact: Path, algorithm: str) -> bytes | None:
    """Hash a regular, non-symlink artifact; None means it could not be verified."""
    fd = None
    try:
        if stat.S_ISLNK(os.lstat(artifact).st_mode):
            return None
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(artifact, flags)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > 1024 * 1024 * 1024:
            return None
        hasher = hashlib.new(algorithm)
        total = 0
        with os.fdopen(fd, "rb") as stream:
            fd = None
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                total += len(chunk)
                if total > 1024 * 1024 * 1024:
                    return None
                hasher.update(chunk)
        return hasher.digest()
    except (OSError, ValueError):
        return None
    finally:
        if fd is not None:
            os.close(fd)


def _verify_sri(value: str, artifact: Path) -> bool | None:
    """Stream a local artifact through strongest supported SRI digests."""
    tokens = []
    for token in (value or "").split():
        token = token.split("?", 1)[0]
        if "-" not in token:
            continue
        algorithm, digest = token.split("-", 1)
        if algorithm not in {"sha1", "sha256", "sha384", "sha512"}:
            continue
        try:
            expected = base64.b64decode(digest, validate=True)
        except ValueError:
            continue
        expected_len = {"sha1": 20, "sha256": 32, "sha384": 48, "sha512": 64}[algorithm]
        if len(expected) == expected_len:
            tokens.append((algorithm, expected))
    if not tokens:
        return None
    strength = {"sha1": 1, "sha256": 2, "sha384": 3, "sha512": 4}
    strongest = max(strength[algorithm] for algorithm, _ in tokens)
    selected = [(algorithm, expected) for algorithm, expected in tokens if strength[algorithm] == strongest]
    actual = _hash_artifact(artifact, selected[0][0])
    if actual is None:
        return None
    return any(hmac.compare_digest(actual, expected) for _, expected in selected)


def _verify_checksum(value: str, artifact: Path) -> bool | None:
    return _verify_hex_digest(value, artifact, "sha256")


def _verify_hex_digest(value: str, artifact: Path, algorithm: str) -> bool | None:
    expected_lengths = {"sha256": 64, "sha512": 128}
    if algorithm not in expected_lengths or not re.fullmatch(
        rf"[0-9a-fA-F]{{{expected_lengths[algorithm]}}}", value or ""
    ):
        return False
    actual = _hash_artifact(artifact, algorithm)
    if actual is None:
        return None
    return hmac.compare_digest(actual.hex().lower(), value.lower())


def _validate_edges(root_name: str, dependencies: list[Dependency], edges: list[Edge], warnings: list[str]) -> list[Edge]:
    """Drop dangling/self edges and collapse duplicate graph relationships."""
    root_id = f"root:{root_name}"
    known = {dep.id for dep in dependencies}
    seen: set[tuple[str, str, str]] = set()
    valid: list[Edge] = []
    for edge_index, edge in enumerate(edges):
        if edge_index >= MAX_TOTAL_EDGES:
            warnings.append(
                f"Dependency graph edge count exceeds {MAX_TOTAL_EDGES}; remaining edges were skipped."
            )
            break
        if edge.target not in known:
            warnings.append(f"Dropped dependency edge with unknown target: {edge.target}")
            continue
        if edge.source != root_id and edge.source not in known:
            warnings.append(f"Dropped dependency edge with unknown source: {edge.source}")
            continue
        if edge.source == edge.target:
            warnings.append(f"Dropped self-referential dependency edge: {edge.source}")
            continue
        key = (edge.source, edge.target, edge.kind)
        if key in seen:
            warnings.append(f"Collapsed duplicate dependency edge: {edge.source} -> {edge.target}")
            continue
        seen.add(key)
        valid.append(edge)
    return valid


def _compute_depths(root_name: str, dependencies: list[Dependency], edges: list[Edge]) -> None:
    root_id = f"root:{root_name}"
    by_id = {d.id: d for d in dependencies}
    adjacency: dict[str, list[str]] = {}
    for edge in edges: adjacency.setdefault(edge.source, []).append(edge.target)
    depths = {root_id: 0}; queue = deque([root_id])
    while queue:
        current = queue.popleft()
        for target in adjacency.get(current, []):
            next_depth = depths[current] + 1
            if next_depth > MAX_GRAPH_DEPTH:
                continue
            if target not in depths or next_depth < depths[target]:
                depths[target] = next_depth
                queue.append(target)
    for dep in dependencies:
        dep.depth = depths.get(dep.id, -1)
        dep.direct = dep.direct or dep.depth == 1
        if dep.depth < 0: dep.metadata["reachable_from_root"] = False


def _add(evidence: list[Evidence], dep: Dependency, kind: str, title: str, detail: str,
         *, source: str = "local analysis", confidence: str = "medium", severity: str = "low",
         recommendation: str = "Review the evidence before making a policy decision.", advisory_id: str = "", score: float | None = None):
    evidence.append(Evidence(dep.id, kind, title, detail, source, confidence, severity,
                             recommendation, advisory_id, score))


def _version_is_exact(spec: str) -> bool:
    spec = (spec or "").strip()
    if not spec: return False
    if spec.startswith("==="): return True
    return bool(re.fullmatch(r"(?:==|=)?\s*v?\d+(?:\.\d+){1,3}(?:[-+][0-9A-Za-z.-]+)?", spec))


def _analyse_integrity(dep: Dependency, evidence: list[Evidence], artifact_dir: Path | None) -> None:
    if dep.ecosystem == "npm":
        if dep.integrity:
            valid_shape = any(re.fullmatch(r"(?:sha1|sha256|sha384|sha512)-[A-Za-z0-9+/]+={0,2}(?:\?.*)?", token) for token in dep.integrity.split())
            if not valid_shape:
                _add(evidence, dep, "invalid_integrity", "Malformed lockfile integrity field",
                     "The lockfile integrity value does not match a recognized SRI token format.", severity="medium", confidence="high",
                     recommendation="Regenerate the lockfile from a trusted registry and verify the artifact independently.")
            elif artifact_dir:
                artifact = _safe_artifact_path(artifact_dir, dep)
                checked = _verify_sri(dep.integrity, artifact) if artifact else None
                if checked is False:
                    _add(evidence, dep, "integrity_mismatch", "Package artifact does not match lockfile integrity",
                         f"The local artifact {artifact} failed all recorded SRI digests.", severity="critical", confidence="high",
                         recommendation="Quarantine the artifact and obtain it again from a trusted source.")
        elif dep.checksum:
            checksum = dep.checksum.rsplit("/", 1)[-1]
            algorithm = "sha512" if re.fullmatch(r"[0-9a-fA-F]{128}", checksum) else "sha256" if re.fullmatch(r"[0-9a-fA-F]{64}", checksum) else ""
            if not algorithm:
                _add(evidence, dep, "invalid_integrity", "Malformed Yarn package checksum",
                     "The Yarn checksum is not a recognized SHA-256 or SHA-512 hexadecimal digest.", severity="medium", confidence="high")
            elif artifact_dir:
                artifact = _safe_artifact_path(artifact_dir, dep)
                checked = _verify_hex_digest(checksum, artifact, algorithm) if artifact else None
                if checked is False:
                    _add(evidence, dep, "integrity_mismatch", "Yarn package artifact checksum mismatch",
                         f"Local package artifact {artifact} differs from the Yarn checksum.", severity="critical", confidence="high",
                         recommendation="Quarantine the artifact and obtain it again from a trusted source.")
        else:
            _add(evidence, dep, "missing_integrity", "Lockfile has no package integrity hash",
                 "No SRI digest or Yarn checksum is recorded. This is an integrity/reproducibility gap, not evidence of tampering.", severity="low", confidence="high",
                 recommendation="Use a lockfile generated by a package manager that records integrity metadata.")
    elif dep.ecosystem == "cargo":
        if dep.checksum:
            if not re.fullmatch(r"[0-9a-fA-F]{64}", dep.checksum):
                _add(evidence, dep, "invalid_integrity", "Malformed Cargo checksum", "Cargo.lock checksum is not a 64-character SHA-256 hex digest.", severity="medium", confidence="high")
            elif artifact_dir and dep.source.startswith("registry+"):
                artifact = _safe_artifact_path(artifact_dir, dep)
                checked = _verify_checksum(dep.checksum, artifact) if artifact else None
                if checked is False:
                    _add(evidence, dep, "integrity_mismatch", "Crate artifact checksum mismatch", f"Local crate artifact {artifact} differs from Cargo.lock.", severity="critical", confidence="high")
        elif dep.source.startswith("registry+"):
            _add(evidence, dep, "missing_checksum", "Registry package has no Cargo checksum",
                 "Cargo.lock contains a registry-sourced package without a checksum.", severity="medium", confidence="high")
    elif dep.ecosystem == "PyPI":
        digest = dep.integrity or dep.checksum
        if digest:
            match = re.fullmatch(r"sha256[:=]([0-9a-fA-F]{64})", digest)
            if not match:
                _add(evidence, dep, "invalid_integrity", "Malformed Python package hash",
                     "The recorded requirement/Poetry hash is not a supported SHA-256 digest.", severity="medium", confidence="high")
            elif artifact_dir:
                artifact = _safe_artifact_path(artifact_dir, dep)
                checked = _verify_checksum(match.group(1), artifact) if artifact else None
                if checked is False:
                    _add(evidence, dep, "integrity_mismatch", "Python artifact hash mismatch",
                         f"Local Python artifact {artifact} differs from its recorded SHA-256 hash.", severity="critical", confidence="high")
                elif checked is None:
                    _add(evidence, dep, "missing_integrity", "Python package hash not verified",
                         "A SHA-256 hash is recorded, but no matching local artifact was found for byte-level verification.", severity="info", confidence="high")
        elif dep.dependency_path == "poetry.lock":
            _add(evidence, dep, "missing_checksum", "Poetry lock entry has no distribution hash",
                 "This lock entry contains no distribution hash. Hash coverage depends on the lockfile generation and package source.", severity="low", confidence="medium")


def _registry_release_analysis(dep: Dependency, metadata: dict | None, evidence: list[Evidence]) -> None:
    if not metadata: return
    timestamps = metadata.get("release_times") or []
    parsed = []
    for item in timestamps:
        try:
            value = datetime.fromisoformat(str(item).replace("Z", "+00:00"))
            if value.tzinfo is None: value = value.replace(tzinfo=timezone.utc)
            parsed.append(value)
        except ValueError: pass
    if parsed:
        age_days = (datetime.now(timezone.utc) - max(parsed)).days
        if age_days >= 730:
            _add(evidence, dep, "stale_release", "No recent registry release observed",
                 f"The newest release timestamp in the fetched registry metadata is approximately {age_days} days old. Inactivity alone does not prove abandonment.",
                 source=metadata.get("url", "registry metadata"), confidence="medium", severity="low",
                 recommendation="Assess project maintenance needs and whether the dependency remains suitable.")
        recent = [stamp for stamp in parsed if (datetime.now(timezone.utc) - stamp).total_seconds() <= 3600]
        if len(recent) >= 5:
            _add(evidence, dep, "release_burst", "Unusually dense release activity",
                 f"Registry metadata shows {len(recent)} release timestamps within the last hour. This is a review signal, not proof of compromise.",
                 source=metadata.get("url", "registry metadata"), confidence="low", severity="low")
    roster_change = metadata.get("maintainer_roster_changed")
    if roster_change:
        _add(evidence, dep, "maintainer_roster_change", "Registry maintainer roster changed since cached snapshot",
             f"Previous observed roster: {roster_change.get('previous')}. Current roster: {roster_change.get('current')}. This compares two observations, not authoritative ownership history.",
             source=metadata.get("url", "registry metadata"), confidence="medium", severity="medium",
             recommendation="Verify the maintainer change against the registry's authoritative account and package history.")


def _risk_scores(dependencies: list[Dependency], evidence: list[Evidence]) -> dict[str, dict]:
    by_dep: dict[str, list[Evidence]] = {}
    for item in evidence:
        if item.kind != "vulnerability":
            by_dep.setdefault(item.dependency_id, []).append(item)
    scores = {}
    for dep in dependencies:
        items = by_dep.get(dep.id, [])
        # A transparent heuristic: strongest signal plus a discounted contribution from independent signals.
        weights = sorted((TRUST_POINTS.get(item.kind, 0) for item in items), reverse=True)
        score = min(100, round((weights[0] if weights else 0) + sum(weights[1:]) * 0.25))
        severity = "critical" if score >= 80 else "high" if score >= 60 else "medium" if score >= 35 else "low" if score else "none"
        scores[dep.id] = {"trust_risk_score": score, "trust_risk_band": severity,
                          "signals": [item.kind for item in items],
                          "explanation": "Heuristic trust-risk score; vulnerability severity is reported separately and is excluded from this score."}
    return scores


def scan_project(root: Path | str = ".", *, online: bool = False, cache_dir: Path | str | None = None,
                 advisory_file: Path | str | None = None, malicious_intel_file: Path | str | None = None,
                 artifact_dir: Path | str | None = None, registry_intel: bool = False,
                 adapters: Iterable | None = None) -> ScanResult:
    project_root = Path(root).expanduser().resolve()
    if not project_root.is_dir(): raise ValueError(f"project path is not a directory: {project_root}")
    registry = list(adapters or DEFAULT_ADAPTERS)
    detected = [adapter for adapter in registry if adapter.detect(project_root)]
    # Multiple JS lockfiles are usually competing resolutions. Prefer pnpm, then npm, then Yarn.
    js = [a for a in detected if a.ecosystem == "npm"]
    if len(js) > 1:
        # package.json is a fallback adapter, not a competing lockfile. Prefer the
        # lockfile selected by the project, in a deterministic package-manager order.
        names = {a.name: a for a in js}
        if "pnpm-lock" in names and (project_root / "pnpm-lock.yaml").is_file():
            selected = names["pnpm-lock"]
        elif "npm-lock" in names and any((project_root / f).is_file() for f in ("package-lock.json", "npm-shrinkwrap.json")):
            selected = names["npm-lock"]
        elif "yarn-lock" in names and (project_root / "yarn.lock").is_file():
            selected = names["yarn-lock"]
        else:
            selected = names.get("npm-lock", js[0])
        detected = [a for a in detected if a.ecosystem != "npm" or a is selected]
    if not detected:
        raise ValueError("no supported dependency files found (Cargo.lock, npm/pnpm/Yarn lockfile, poetry.lock, requirements*.txt, or pyproject.toml)")
    parsed: list[ParsedProject] = []; warnings: list[str] = []
    for adapter in detected:
        try:
            parsed.append(adapter.parse(project_root))
        except (OSError, ValueError, TypeError, KeyError, RecursionError) as exc:
            warnings.append(f"Adapter {adapter.name} could not parse its input safely: {exc}")
    if not parsed:
        raise ValueError("all detected dependency files were malformed; see warnings: " + "; ".join(warnings))
    dependencies: list[Dependency] = []
    edges: list[Edge] = []
    root_names = []
    seen: set[str] = set()
    dependency_limit_reported = False
    edge_limit_reported = False
    for project in parsed:
        root_names.append(project.root_name)
        warnings.extend(project.warnings)
        for dep in project.dependencies:
            if dep.id in seen:
                continue
            if len(dependencies) >= MAX_TOTAL_DEPENDENCIES:
                if not dependency_limit_reported:
                    warnings.append(
                        f"Resolved dependency count exceeds {MAX_TOTAL_DEPENDENCIES}; "
                        "remaining adapter entries were skipped."
                    )
                    dependency_limit_reported = True
                break
            dependencies.append(dep)
            seen.add(dep.id)
        if len(edges) < MAX_TOTAL_EDGES:
            remaining_edges = MAX_TOTAL_EDGES - len(edges)
            edges.extend(project.edges[:remaining_edges])
            if len(project.edges) > remaining_edges and not edge_limit_reported:
                warnings.append(
                    f"Dependency graph edge count exceeds {MAX_TOTAL_EDGES}; "
                    "remaining adapter edges were skipped."
                )
                edge_limit_reported = True
        elif project.edges and not edge_limit_reported:
            warnings.append(
                f"Dependency graph edge count exceeds {MAX_TOTAL_EDGES}; "
                "remaining adapter edges were skipped."
            )
            edge_limit_reported = True
    root_name = root_names[0] if len(root_names) == 1 else project_root.name
    if len(root_names) > 1:
        root_id = f"root:{root_name}"
        edges = [Edge(root_id if edge.source.startswith("root:") else edge.source, edge.target, edge.kind) for edge in edges]
    edges = _validate_edges(root_name, dependencies, edges, warnings)
    _compute_depths(root_name, dependencies, edges)
    for dep in dependencies:
        if dep.metadata.get("reachable_from_root") is False:
            # An orphaned lockfile entry can be a platform-specific or optional edge; do not assign risk.
            continue
    evidence: list[Evidence] = []
    artifact_root = Path(artifact_dir).expanduser().resolve() if artifact_dir else None
    for dep in dependencies:
        _analyse_integrity(dep, evidence, artifact_root)
        if dep.git_commit:
            dep.metadata["git_commit_pinned"] = True
        elif dep.source.startswith("git+") or dep.resolved.startswith("git+") or dep.source.startswith("git://"):
            _add(evidence, dep, "unpinned_git", "Git dependency is not pinned to a full commit",
                 "The lockfile source does not expose a full 40- or 64-character commit reference.", severity="high", confidence="high",
                 recommendation="Pin the Git dependency to an immutable commit SHA and regenerate the lockfile.")
        if dep.direct and dep.version in ("unknown", "", "*") and not dep.git_commit:
            _add(evidence, dep, "unpinned_dependency", "Direct dependency has no resolved version",
                 f"Declared constraint is {dep.specifier or '(unspecified)'} and no concrete locked version was found.", severity="medium", confidence="high",
                 recommendation="Resolve the dependency and commit a lockfile with a concrete version.")
        if dep.direct and dep.version not in ("unknown", "", "*") and dep.metadata.get("pinned") is False and not dep.dependency_path.endswith(("lock", ".lock")):
            _add(evidence, dep, "unpinned_dependency", "Direct requirement is not version-pinned",
                 f"Requirement specifier {dep.specifier or '(unspecified)'} allows more than one version and no lockfile resolution was discovered.", severity="medium", confidence="high",
                 recommendation="Use a lockfile or constrain the dependency to a reviewed resolution.")
        if dep.metadata.get("has_install_script"):
            _add(evidence, dep, "install_script", "Package declares an installation lifecycle script",
                 "The lockfile records a package install script. The script was not executed or inspected dynamically.", severity="low", confidence="high",
                 recommendation="Inspect the package's install hook and source before allowing it in a sensitive build.")
        if dep.ecosystem == "npm" and dep.registry:
            from urllib.parse import urlparse
            try:
                registry_url = urlparse(dep.registry)
                approved = (
                    registry_url.scheme == "https"
                    and registry_url.hostname in {"registry.npmjs.org", "registry.yarnpkg.com"}
                    and registry_url.port in (None, 443)
                    and registry_url.username is None
                    and registry_url.password is None
                )
            except ValueError:
                approved = False
            if not approved:
                dep.metadata["non_default_registry"] = True
        elif dep.ecosystem == "cargo" and dep.source.startswith("registry+"):
            from urllib.parse import urlparse
            try:
                registry_url = urlparse(dep.source[len("registry+"):])
                approved = registry_url.scheme == "https" and registry_url.port in (None, 443)
                approved = approved and (
                    (registry_url.hostname == "index.crates.io" and registry_url.path in ("", "/"))
                    or (registry_url.hostname == "github.com" and registry_url.path.rstrip("/") == "/rust-lang/crates.io-index")
                )
            except ValueError:
                approved = False
            if not approved:
                dep.metadata["non_default_registry"] = True
        if dep.metadata.get("non_default_registry"):
            _add(evidence, dep, "non_default_registry", "Package resolved from a non-default registry host",
                 f"Resolved source: {dep.resolved or dep.source}. Custom registries may be legitimate; verify that this host is intended.", severity="low", confidence="high",
                 recommendation="Confirm the registry host against the project's approved registry configuration.")
    cache_path = Path(cache_dir).expanduser() if cache_dir else Path.home() / ".cache" / "dte"
    cache = JsonCache(cache_path)
    offline_records = load_osv_database(advisory_file)
    offline_matches = match_offline_advisories(dependencies, offline_records)
    online_matches, osv_warnings = query_osv(dependencies, cache, online)
    warnings.extend(osv_warnings)
    for dep in dependencies:
        advisories = {a.id: a for a in offline_matches.get(dep.id, []) + online_matches.get(dep.id, [])}
        for advisory in advisories.values():
            detail = advisory.summary or advisory.details[:500] or "OSV advisory affects this package version."
            if advisory.affected_ranges:
                detail += " Affected ranges: " + "; ".join(advisory.affected_ranges[:8])
            if advisory.fixed_versions:
                detail += " Fixed versions: " + ", ".join(advisory.fixed_versions)
            if advisory.references:
                detail += " References: " + ", ".join(advisory.references[:8])
            _add(evidence, dep, "vulnerability", f"Known vulnerability: {advisory.id}", detail,
                 source=advisory.source, confidence="high", severity=advisory.severity,
                 recommendation="Upgrade to a fixed version or apply a documented mitigation; validate affected paths.",
                 advisory_id=advisory.id, score=advisory.score)
            exploit_refs = [ref for ref in advisory.references if re.search(r"exploit|proof.of.concept|poc|metasploit", ref, re.I)]
            exploit_text = " ".join((advisory.summary, advisory.details))
            if exploit_refs or re.search(r"proof.of.concept|public exploit|exploited in the wild|metasploit", exploit_text, re.I):
                _add(evidence, dep, "exploit_reference", f"Exploit-related references mentioned by {advisory.id}",
                     "The advisory includes exploit/PoC indicators. Links and descriptions are not independently validated by DTE.",
                     source=advisory.source, confidence="medium", severity=advisory.severity,
                     recommendation="Review the referenced exploit information and assess practical reachability.", advisory_id=advisory.id, score=advisory.score)
    malicious_records = load_malicious_intel(malicious_intel_file)
    for dep_id, records in malicious_matches(dependencies, malicious_records).items():
        dep = next((d for d in dependencies if d.id == dep_id), None)
        if not dep: continue
        for record in records:
            _add(evidence, dep, "malicious_intel", "Package matches supplied threat-intelligence data",
                 str(record["evidence"]), source=str(record.get("source") or malicious_intel_file),
                 confidence=str(record.get("confidence") or "medium"), severity=str(record.get("severity") or "high"),
                 recommendation="Treat this as an intelligence match, validate the feed's provenance, and quarantine pending review.")
    if registry_intel and online:
        for dep in dependencies:
            meta, warning = registry_metadata(dep, cache, True)
            if warning: warnings.append(warning)
            if meta: _registry_release_analysis(dep, meta, evidence)
    warnings.extend(cache.warnings)
    _compute_depths(root_name, dependencies, edges)
    risk_scores = _risk_scores(dependencies, evidence)
    ecosystems = sorted({d.ecosystem for d in dependencies})
    return ScanResult(str(project_root), root_name, ecosystems, dependencies, edges, evidence,
                      sorted(set(warnings)), datetime.now(timezone.utc).isoformat(), online,
                      [p.adapter for p in parsed], risk_scores)


def compare_projects(old: ScanResult, new: ScanResult) -> dict:
    def exact(dep: Dependency): return (dep.ecosystem.lower(), dep.name.lower(), dep.version, dep.source)
    def version_key(dep: Dependency): return (dep.ecosystem.lower(), dep.name.lower(), dep.version)
    def package_source_key(dep: Dependency): return (dep.ecosystem.lower(), dep.name.lower(), dep.source)
    old_exact = {exact(d): d for d in old.dependencies}; new_exact = {exact(d): d for d in new.dependencies}
    old_versions: dict[tuple, list[Dependency]] = {}; new_versions: dict[tuple, list[Dependency]] = {}
    old_identity: dict[tuple, list[Dependency]] = {}; new_identity: dict[tuple, list[Dependency]] = {}
    for dep in old.dependencies:
        old_versions.setdefault(version_key(dep), []).append(dep)
        old_identity.setdefault((dep.ecosystem.lower(), dep.name.lower(), dep.version), []).append(dep)
    for dep in new.dependencies:
        new_versions.setdefault(version_key(dep), []).append(dep)
        new_identity.setdefault((dep.ecosystem.lower(), dep.name.lower(), dep.version), []).append(dep)
    source_changes = []; consumed_old = set(); consumed_new = set()
    integrity_changes = []
    relationship_changes = []
    for identity in old_identity.keys() & new_identity.keys():
        before_list, after_list = old_identity[identity], new_identity[identity]
        if len(before_list) != 1 or len(after_list) != 1:
            continue
        before, after = before_list[0], after_list[0]
        before_digest = before.integrity or before.checksum
        after_digest = after.integrity or after.checksum
        if before_digest != after_digest:
            integrity_changes.append({
                "ecosystem": after.ecosystem, "name": after.name, "version": after.version,
                "source": redact_text(after.source), "from_integrity": before_digest,
                "to_integrity": after_digest,
                "review_note": "The same locked package identity has a different integrity value. Verify the lockfile change and artifact provenance.",
            })
        before_relationship = (before.direct, before.dev, before.optional, before.depth)
        after_relationship = (after.direct, after.dev, after.optional, after.depth)
        if before_relationship != after_relationship:
            relationship_changes.append({
                "ecosystem": after.ecosystem, "name": after.name, "version": after.version,
                "from": {"direct": before.direct, "dev": before.dev, "optional": before.optional, "depth": before.depth},
                "to": {"direct": after.direct, "dev": after.dev, "optional": after.optional, "depth": after.depth},
            })
    for item in old_versions.keys() & new_versions.keys():
        before, after = old_versions[item], new_versions[item]
        if len(before) == len(after) == 1 and before[0].source != after[0].source:
            source_changes.append({"ecosystem": after[0].ecosystem, "name": after[0].name,
                                   "version": after[0].version, "from_source": redact_text(before[0].source),
                                   "to_source": redact_text(after[0].source),
                                   "review_note": "The same package version now resolves from a different source. Verify registry and provenance configuration."})
            consumed_old.add(exact(before[0])); consumed_new.add(exact(after[0]))
    old_by_source: dict[tuple, list[Dependency]] = {}; new_by_source: dict[tuple, list[Dependency]] = {}
    for dep in old.dependencies: old_by_source.setdefault(package_source_key(dep), []).append(dep)
    for dep in new.dependencies: new_by_source.setdefault(package_source_key(dep), []).append(dep)
    version_changes = []
    for item in old_by_source.keys() & new_by_source.keys():
        before, after = old_by_source[item], new_by_source[item]
        if len(before) == len(after) == 1 and before[0].version != after[0].version:
            previous, current = before[0], after[0]
            major_jump = False
            try:
                from .versioning import Version
                major_jump = abs(Version(current.version).major - Version(previous.version).major) > 1
            except ValueError: pass
            version_changes.append({"ecosystem": current.ecosystem, "name": current.name,
                                    "source": redact_text(current.source), "from": previous.version,
                                    "to": current.version, "major_version_jump": major_jump,
                                    "review_note": "Major version jump spans more than one major version." if major_jump else "Version changed."})
            consumed_old.add(exact(previous)); consumed_new.add(exact(current))
    additions = [dep.to_dict() for item, dep in new_exact.items() if item not in old_exact and item not in consumed_new]
    removals = [dep.to_dict() for item, dep in old_exact.items() if item not in new_exact and item not in consumed_old]
    integrity_changes.sort(key=lambda item: (item["ecosystem"], item["name"], item["version"]))
    relationship_changes.sort(key=lambda item: (item["ecosystem"], item["name"], item["version"]))
    version_changes.sort(key=lambda item: (item["ecosystem"], item["name"], item["from"], item["to"]))
    source_changes.sort(key=lambda item: (item["ecosystem"], item["name"], item["version"]))
    additions.sort(key=lambda item: (item["ecosystem"], item["name"], item["version"]))
    removals.sort(key=lambda item: (item["ecosystem"], item["name"], item["version"]))
    return {
        "old_root": old.root, "new_root": new.root,
        "added": additions, "removed": removals,
        "version_changes": version_changes, "source_changes": source_changes,
        "integrity_changes": integrity_changes,
        "relationship_changes": relationship_changes,
        "summary": {
            "added": len(additions), "removed": len(removals),
            "version_changes": len(version_changes), "source_changes": len(source_changes),
            "integrity_changes": len(integrity_changes),
            "relationship_changes": len(relationship_changes),
        },
    }

