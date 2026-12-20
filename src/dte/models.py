"""Typed domain models for Dependency Trust Engine."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from hashlib import sha256
import re
from typing import Any
from urllib.parse import parse_qsl, quote, urlsplit, urlunsplit, urlencode

_SECRET_QUERY_KEYS = {
    "access_token", "api_key", "apikey", "auth", "authorization",
    "credential", "credentials", "key", "password", "secret", "signature",
    "sig", "token", "x_amz_credential", "x_amz_signature",
    "x_amz_security_token", "x_goog_credential", "x_goog_signature",
    "private_token", "deploy_token", "auth_token", "client_secret",
    "client_assertion", "session", "session_id", "sessionid", "jwt",
    "oauth_token", "refresh_token", "id_token", "passwd",
}


def redact_url(value: str) -> str:
    """Remove URL userinfo and well-known secret query parameters."""
    try:
        parsed = urlsplit(value)
        if not parsed.scheme or not parsed.netloc:
            return value
        host = parsed.hostname or ""
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        try:
            port = parsed.port
        except ValueError:
            return "<invalid-url>"
        netloc = host + (f":{port}" if port is not None else "")
        query = []
        for key, item in parse_qsl(parsed.query, keep_blank_values=True):
            normalized = re.sub(r"[-.]", "_", key).lower()
            query.append((key, "<redacted>" if normalized in _SECRET_QUERY_KEYS else item))
        return urlunsplit((parsed.scheme, netloc, parsed.path, urlencode(query), parsed.fragment))
    except (TypeError, ValueError):
        return "<invalid-url>"


_URL_RE = re.compile(r"(?:git\+)?(?:https?|ssh)://[^\s<>\"'\x60]+")


def redact_text(value: str) -> str:
    """Redact credential-bearing URLs embedded in free text."""
    def replace(match):
        token = match.group(0)
        suffix = ""
        while token and token[-1] in ".,;)]}":
            suffix = token[-1] + suffix
            token = token[:-1]
        return redact_url(token) + suffix
    return _URL_RE.sub(replace, str(value))


def _redact_nested(value):
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, list):
        return [_redact_nested(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _redact_nested(item) for key, item in value.items()}
    return value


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
        ecosystem = {"npm": "npm", "cargo": "cargo", "PyPI": "pypi"}.get(
            self.ecosystem, self.ecosystem.lower()
        )
        name = quote(self.name, safe="/._-~")
        version = quote(self.version, safe="._-~")
        return f"pkg:{ecosystem}/{name}@{version}"

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result["source"] = redact_text(self.source)
        result["registry"] = redact_text(self.registry)
        result["resolved"] = redact_text(self.resolved)
        result["metadata"] = _redact_nested(result["metadata"])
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
        result = asdict(self)
        for key in ("title", "detail", "source", "recommendation"):
            result[key] = redact_text(result[key])
        return result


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
            "root": redact_text(self.root),
            "root_name": redact_text(self.root_name),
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
            "warnings": [redact_text(warning) for warning in self.warnings],
        }
