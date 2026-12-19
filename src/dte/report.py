"""Stable machine-readable output formats: SARIF and CycloneDX inventory."""
from __future__ import annotations

from collections import defaultdict
import re
from .models import ScanResult


def to_sarif(scan: ScanResult) -> dict:
    deps = scan.by_id(); results = []; rules = {}
    level_map = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note", "unknown": "warning"}
    for item in scan.evidence:
        rule_id = f"DTE.{item.kind.upper()}"
        rules.setdefault(rule_id, {"id": rule_id, "name": item.kind.replace("_", " ").title(),
                                   "shortDescription": {"text": item.title},
                                   "help": {"text": item.recommendation},
                                   "defaultConfiguration": {"level": level_map.get(item.severity, "warning")}})
        dep = deps.get(item.dependency_id)
        result = {"ruleId": rule_id, "level": level_map.get(item.severity, "warning"),
                  "message": {"text": f"{item.title}: {item.detail}"},
                  "properties": {"dependencyId": item.dependency_id, "kind": item.kind,
                                 "severity": item.severity, "confidence": item.confidence,
                                 "source": item.source, "recommendation": item.recommendation,
                                 "advisoryId": item.advisory_id, "score": item.score}}
        if dep:
            result["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": dep.dependency_path or "dependency-lockfile"}},
                                    "logicalLocations": [{"name": f"{dep.ecosystem}:{dep.name}@{dep.version}", "kind": "module"}]}]
        results.append(result)
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "Dependency Trust Engine", "version": "0.1.0",
                                            "informationUri": "https://github.com/KernelGhost-gif/dependency-trust-engine",
                                            "rules": list(rules.values())}},
                      "results": results,
                      "properties": {"root": scan.root, "online": scan.online,
                                     "dependencyCount": len(scan.dependencies)}}]}


def to_cyclonedx(scan: ScanResult) -> dict:
    deps = scan.by_id(); components = []; relationships = defaultdict(list)
    bom_refs = {dep.id: f"urn:dte:dependency:{dep.id}" for dep in scan.dependencies}
    import hashlib
    root_ref = "urn:dte:root:" + hashlib.sha256(scan.root_name.encode("utf-8")).hexdigest()[:20]
    for dep in scan.dependencies:
        component = {"type": "library", "bom-ref": bom_refs[dep.id], "name": dep.name,
                     "version": dep.version, "purl": dep.purl,
                     "scope": "optional" if dep.dev or dep.optional else "required",
                     "properties": [{"name": "dte:ecosystem", "value": dep.ecosystem},
                                    {"name": "dte:direct", "value": str(dep.direct).lower()},
                                    {"name": "dte:depth", "value": str(dep.depth)},
                                    {"name": "dte:source", "value": dep.source}]}
        digest = dep.integrity or dep.checksum
        if dep.ecosystem == "cargo" and re.fullmatch(r"[0-9a-fA-F]{64}", digest or ""):
            component["hashes"] = [{"alg": "SHA-256", "content": digest}]
        elif dep.ecosystem == "PyPI" and re.fullmatch(r"sha256[:=][0-9a-fA-F]{64}", digest or ""):
            component["hashes"] = [{"alg": "SHA-256", "content": digest.split(":", 1)[-1].split("=", 1)[-1]}]
        elif dep.ecosystem == "npm":
            import base64
            for token in (digest or "").split():
                token = token.split("?", 1)[0]
                if "-" not in token: continue
                algorithm, content = token.split("-", 1)
                alg = {"sha1": "SHA-1", "sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512"}.get(algorithm)
                try: decoded = base64.b64decode(content, validate=True)
                except ValueError: continue
                if alg:
                    component["hashes"] = [{"alg": alg, "content": decoded.hex()}]; break
        components.append(component)
        relationships[bom_refs[dep.id]] = []
    for edge in scan.edges:
        source = deps.get(edge.source); target = deps.get(edge.target)
        if target:
            key = bom_refs[source.id] if source else root_ref
            relationships.setdefault(key, []).append(bom_refs[target.id])
    dependency_entries = [{"ref": key, "dependsOn": sorted(set(values))} for key, values in relationships.items()]
    if not any(entry["ref"] == root_ref for entry in dependency_entries):
        dependency_entries.append({"ref": root_ref, "dependsOn": []})
    vulnerabilities = []
    for finding in scan.evidence:
        if finding.kind != "vulnerability": continue
        dep = deps.get(finding.dependency_id)
        if not dep: continue
        vulnerability = {"id": finding.advisory_id or finding.title, "source": {"name": finding.source},
                         "description": finding.detail, "affects": [{"ref": bom_refs[dep.id]}],
                         "analysis": {"state": "in_triage", "detail": finding.recommendation}}
        if finding.score is not None:
            vulnerability["ratings"] = [{"source": {"name": finding.source}, "score": finding.score,
                                          "severity": finding.severity.upper(), "method": "other"}]
        vulnerabilities.append(vulnerability)
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "metadata": {"tools": [{"vendor": "KernelGhost-gif", "name": "Dependency Trust Engine", "version": "0.1.0"}],
                         "component": {"type": "application", "bom-ref": root_ref, "name": scan.root_name}},
            "components": components, "dependencies": dependency_entries,
            **({"vulnerabilities": vulnerabilities} if vulnerabilities else {})}


def to_markdown(scan: ScanResult) -> str:
    scores = scan.risk_scores
    by_id = scan.by_id()
    lines = [f"# Dependency Trust Engine report: {scan.root_name}", "",
             f"Generated: {scan.generated_at}", f"Online intelligence: {'enabled' if scan.online else 'offline'}",
             f"Dependencies: {len(scan.dependencies)} | Direct: {sum(d.direct for d in scan.dependencies)} | Transitive: {sum(not d.direct for d in scan.dependencies)}",
             f"Evidence findings: {len(scan.evidence)}", "", "## Dependency inventory", "",
             "| Ecosystem | Package | Version | Relationship | Depth | Trust risk |", "|---|---|---:|---|---:|---:|"]
    for dep in sorted(scan.dependencies, key=lambda d: (d.ecosystem, d.name, d.version)):
        risk = scores.get(dep.id, {}).get("trust_risk_score", 0)
        lines.append(f"| {dep.ecosystem} | `{dep.name}` | `{dep.version}` | {'direct' if dep.direct else 'transitive'} | {dep.depth} | {risk}/100 |")
    lines.extend(["", "## Evidence", ""])
    if not scan.evidence: lines.append("No findings were produced by the enabled data sources and checks.")
    for item in scan.evidence:
        dep = by_id.get(item.dependency_id)
        label = f"{dep.name}@{dep.version}" if dep else item.dependency_id
        lines.extend([f"### {item.title} — `{label}`", "", f"- Type: `{item.kind}` | Severity: `{item.severity}` | Confidence: `{item.confidence}`",
                      f"- Source: {item.source}", f"- Detail: {item.detail}", f"- Recommendation: {item.recommendation}", ""])
    if scan.warnings:
        lines.extend(["## Parser and intelligence warnings", ""])
        lines.extend(f"- {warning}" for warning in scan.warnings)
    lines.extend(["", "## Scoring note", "", "Trust risk scores are heuristic evidence summaries, not probabilities. Vulnerability findings and their severities are reported separately and excluded from trust-risk scoring. Missing data is not treated as proof of malicious behavior.", ""])
    return "\n".join(lines)
