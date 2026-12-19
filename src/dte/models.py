"""Typed domain models for Dependency Trust Engine."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from hashlib import sha256
from typing import Any


def stable_id(ecosystem: str, name: str, version: str, source: str = "") -> str:
    raw = "\0".join((ecosystem.lower(), name.lower(), version, source))
    return sha256(raw.encode("utf-8", "replace")).hexdigest()[:20]


@dataclass(slots=True)
class Dependency:
    ecosystem: str
    name: str
    version: str
    source: str = ""
    registry: str = ""
    integrity: str = ""
    checksum: str = ""
    direct: bool = False
    depth: int = 0
    git_commit: str = ""
    specifier: str = ""
    dev: bool = False
    optional: bool = False
    resolved: str = ""
    dependency_path: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def id(self) -> str:
        return stable_id(self.ecosystem, self.name, self.version, self.source or self.resolved)

    @property
    def purl(self) -> str:
        ecosystem = {"npm": "npm", "cargo": "cargo", "PyPI": "pypi"}.get(self.ecosystem, self.ecosystem.lower())
        name = self.name
        if ecosystem == "npm" and name.startswith("@"):
            name = "%40" + name[1:].replace("/", "/", 1)
        return f"pkg:{ecosystem}/{name}@{self.version}"

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result["id"] = self.id
        result["purl"] = self.purl
        return result


@dataclass(slots=True)
class Edge:
    source: str
    target: str
    kind: str = "runtime"

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass(slots=True)
class Evidence:
    dependency_id: str
    kind: str
    title: str
    detail: str
    source: str = "local analysis"
    confidence: str = "medium"
    severity: str = "info"
    recommendation: str = "Review the evidence in its stated context."
    advisory_id: str = ""
    score: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class Advisory:
    id: str
    summary: str
    details: str
    aliases: list[str]
    references: list[str]
    severity: str
    score: float | None
    modified: str = ""
    source: str = "OSV"
    affected_ranges: list[str] = field(default_factory=list)
    fixed_versions: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ParsedProject:
    ecosystem: str
    root_name: str
    root_version: str = ""
    dependencies: list[Dependency] = field(default_factory=list)
    edges: list[Edge] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    files: list[str] = field(default_factory=list)
    adapter: str = ""


@dataclass(slots=True)
class ScanResult:
    root: str
    root_name: str
    ecosystems: list[str]
    dependencies: list[Dependency]
    edges: list[Edge]
    evidence: list[Evidence]
    warnings: list[str]
    generated_at: str
    online: bool = False
    adapters: list[str] = field(default_factory=list)
    risk_scores: dict[str, dict[str, Any]] = field(default_factory=dict)

    def by_id(self) -> dict[str, Dependency]:
        return {item.id: item for item in self.dependencies}

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "https://kernelghost-gif.github.io/dependency-trust-engine/schema/scan-v1.json",
            "tool": {"name": "Dependency Trust Engine", "version": "0.1.0"},
            "generated_at": self.generated_at,
            "root": self.root,
            "root_name": self.root_name,
            "online": self.online,
            "ecosystems": self.ecosystems,
            "adapters": self.adapters,
            "summary": {
                "dependency_count": len(self.dependencies),
                "direct_count": sum(1 for d in self.dependencies if d.direct),
                "transitive_count": sum(1 for d in self.dependencies if not d.direct),
                "evidence_count": len(self.evidence),
                "vulnerability_count": sum(1 for e in self.evidence if e.kind == "vulnerability"),
                "highest_trust_risk_score": max((v.get("trust_risk_score", 0) for v in self.risk_scores.values()), default=0),
                "high_or_critical_trust_risk_count": sum(1 for v in self.risk_scores.values() if v.get("trust_risk_score", 0) >= 60),
            },
            "dependencies": [d.to_dict() for d in self.dependencies],
            "edges": [e.to_dict() for e in self.edges],
            "evidence": [e.to_dict() for e in self.evidence],
            "risk_scores": self.risk_scores,
            "warnings": self.warnings,
        }
