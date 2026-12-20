from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

from . import __version__
from .engine import compare_projects, scan_project
from .policy import check_policy, load_policy
from .report import to_cyclonedx, to_markdown, to_sarif
from .models import redact_text


def _common(parser):
    parser.add_argument("path", nargs="?", default=".", help="project directory (default: current directory)")
    parser.add_argument("--online", action="store_true", help="explicitly allow HTTPS lookups to OSV")
    parser.add_argument("--registry-intel", action="store_true", help="with --online, query npm/PyPI release metadata")
    parser.add_argument("--advisories", help="offline OSV-format JSON advisory database")
    parser.add_argument("--malicious-intel", help="local JSON threat-intelligence package list")
    parser.add_argument("--cache-dir", help="intelligence cache directory")
    parser.add_argument("--artifact-dir", help="local package artifacts for cryptographic lockfile hash verification")


def _scan(args):
    return scan_project(args.path, online=args.online, cache_dir=args.cache_dir,
                        advisory_file=args.advisories, malicious_intel_file=args.malicious_intel,
                        artifact_dir=args.artifact_dir, registry_intel=args.registry_intel)


def _sanitize_output(value):
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, list):
        return [_sanitize_output(item) for item in value]
    if isinstance(value, tuple):
        return [_sanitize_output(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _sanitize_output(item) for key, item in value.items()}
    return value


def _emit(data, output=None):
    data = _sanitize_output(data)
    text = data if isinstance(data, str) else json.dumps(data, indent=2, sort_keys=True, allow_nan=False)
    rendered = text + ("" if text.endswith("\n") else "\n")
    if output:
        import os
        import tempfile
        target = Path(output)
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, temporary = tempfile.mkstemp(prefix=".dte-report-", suffix=".tmp", dir=target.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write(rendered)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, target)
        finally:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass
    else:
        print(text)


def _terminal_text(value: object) -> str:
    text = str(value)
    text = re.sub(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\))", "", text)
    return "".join(
        char if ord(char) >= 32 and not 0x7F <= ord(char) <= 0x9F
        else f"\\x{ord(char):02x}"
        for char in text
    )


def _human(scan):
    print(f"Dependency Trust Engine {__version__} — {_terminal_text(scan.root_name)}")
    print(f"{len(scan.dependencies)} dependencies | {sum(d.direct for d in scan.dependencies)} direct | {sum(not d.direct for d in scan.dependencies)} transitive | {'online' if scan.online else 'offline'}")
    print("-" * 90)
    if not scan.dependencies:
        print("No dependencies were resolved.")
    for dep in sorted(scan.dependencies, key=lambda d: (d.ecosystem, d.name, d.version)):
        score = scan.risk_scores.get(dep.id, {}).get("trust_risk_score", 0)
        vulnerability = max(
            (e.severity for e in scan.evidence if e.dependency_id == dep.id and e.kind == "vulnerability"),
            key=lambda x: {"critical": 5, "high": 4, "medium": 3, "low": 2, "unknown": 1}.get(x, 0),
            default="none",
        )
        print(
            f"{_terminal_text(dep.ecosystem):<6} {_terminal_text(dep.name):<34.34} "
            f"{_terminal_text(dep.version):<18.18} {'direct' if dep.direct else 'transitive':<10} "
            f"depth={dep.depth:<3} trust={score:>3}/100 vuln={vulnerability}"
        )
    print("-" * 90)
    if scan.evidence:
        print(f"Evidence ({len(scan.evidence)}):")
        by_id = scan.by_id()
        for item in scan.evidence:
            dep = by_id.get(item.dependency_id)
            label = f"{dep.name}@{dep.version}" if dep else item.dependency_id
            print(f"[{_terminal_text(item.severity).upper():8}] {_terminal_text(label)}: {_terminal_text(item.title)}")
            print(f"           {_terminal_text(item.detail)}")
            print(f"           confidence={_terminal_text(item.confidence)}; source={_terminal_text(item.source)}")
    else:
        print("No findings from the enabled evidence sources and checks.")
    if scan.warnings:
        print("Warnings:")
        for warning in scan.warnings:
            print(f"  - {_terminal_text(warning)}")
    print("Trust scores are heuristic; vulnerability severities are separate and excluded from trust scoring.")


def build_parser():
    parser = argparse.ArgumentParser(prog="dte", description="Explainable dependency trust and supply-chain intelligence")
    parser.add_argument("--version", action="version", version=f"dte {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    for command in ("scan", "audit", "report"):
        p = sub.add_parser(command, help={"scan": "analyze dependency manifests and lockfiles", "audit": "run a full dependency audit", "report": "generate a dependency security report"}[command])
        _common(p); p.add_argument("--format", choices=("human", "json", "sarif", "inventory", "markdown"), default="human" if command != "report" else "markdown")
        p.add_argument("-o", "--output", help="write report to a file")
    p = sub.add_parser("graph", help="render the resolved dependency graph")
    _common(p); p.add_argument("--format", choices=("dot", "mermaid", "json"), default="dot"); p.add_argument("-o", "--output")
    p = sub.add_parser("inspect", help="show evidence for one package")
    p.add_argument("package", help="package name or purl")
    p.add_argument("--project", default=".")
    p.add_argument("--online", action="store_true")
    p.add_argument("--registry-intel", action="store_true")
    p.add_argument("--artifact-dir")
    p.add_argument("--advisories")
    p.add_argument("--malicious-intel")
    p.add_argument("--cache-dir")
    p.add_argument("--format", choices=("json", "human"), default="json")
    p.add_argument("-o", "--output")
    p = sub.add_parser("diff", help="compare dependency sets in two project directories")
    p.add_argument("old"); p.add_argument("new")
    p.add_argument("--online", action="store_true")
    p.add_argument("--registry-intel", action="store_true")
    p.add_argument("--artifact-dir")
    p.add_argument("--advisories")
    p.add_argument("--malicious-intel")
    p.add_argument("--cache-dir")
    p.add_argument("--format", choices=("human", "json"), default="human")
    p.add_argument("-o", "--output")
    p = sub.add_parser("policy"); policy_sub = p.add_subparsers(dest="policy_command", required=True)
    check = policy_sub.add_parser("check", help="evaluate scan evidence against policy")
    _common(check); check.add_argument("--policy"); check.add_argument("-o", "--output")
    p = sub.add_parser("inventory", help="export CycloneDX dependency inventory")
    _common(p); p.add_argument("-o", "--output")
    return parser


def _graph_output(scan, fmt):
    if fmt == "json":
        return {
            "root": scan.root_name,
            "dependencies": [d.to_dict() for d in scan.dependencies],
            "edges": [e.to_dict() for e in scan.edges],
        }
    deps = scan.by_id()
    lines = ["flowchart TD" if fmt == "mermaid" else "digraph dependencies {"]

    def quoted(value):
        safe = _terminal_text(value).replace("\\", "\\\\").replace('"', '\\"')
        return '"' + safe + '"'

    root_label = quoted(scan.root_name)
    for dep in scan.dependencies:
        node_id = "n" + dep.id
        label = f"{dep.name}@{dep.version}\\n{dep.ecosystem} depth={dep.depth}"
        label = quoted(label)
        lines.append(
            f"  {node_id}[{label}]"
            if fmt == "mermaid"
            else f"  {node_id} [label={label}];"
        )
    for edge in scan.edges:
        source = "root" if edge.source == f"root:{scan.root_name}" or edge.source.startswith("root:") else "n" + edge.source
        target = "n" + edge.target
        lines.append(f"  {source} --> {target}" if fmt == "mermaid" else f"  {source} -> {target};")
    if fmt == "mermaid":
        lines.insert(1, f"  root(({root_label}))")
    else:
        lines.insert(1, f"  root [shape=box,label={root_label}];")
        lines.append("}")
    return "\n".join(lines)


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command in {"scan", "audit", "report", "graph", "inventory", "inspect", "diff", "policy"}:
            if args.command == "inspect":
                scan = scan_project(
                    args.project, online=args.online, registry_intel=args.registry_intel,
                    cache_dir=args.cache_dir, advisory_file=args.advisories,
                    malicious_intel_file=args.malicious_intel, artifact_dir=args.artifact_dir,
                )
                matches = [d for d in scan.dependencies if d.name.lower() == args.package.lower() or d.purl.lower() == args.package.lower()]
                if not matches:
                    print(f"Package not found: {_terminal_text(args.package)}", file=sys.stderr); return 2
                deps = {d.id: d for d in matches}
                data = {"packages": [d.to_dict() for d in matches],
                        "risk_scores": {k: scan.risk_scores.get(k, {}) for k in deps},
                        "evidence": [e.to_dict() for e in scan.evidence if e.dependency_id in deps],
                        "warnings": scan.warnings}
                if args.format == "json":
                    _emit(data, args.output)
                else:
                    lines = [f"{_terminal_text(d.ecosystem)}:{_terminal_text(d.name)}@{_terminal_text(d.version)} trust={scan.risk_scores.get(d.id, {}).get('trust_risk_score', 0)}/100" for d in matches]
                    lines.extend(f"[{_terminal_text(e.severity.upper())}] {_terminal_text(e.title)}: {_terminal_text(e.detail)}" for e in scan.evidence if e.dependency_id in deps)
                    _emit("\n".join(lines), args.output)
                return 0
            if args.command == "inventory":
                scan = _scan(args); _emit(to_cyclonedx(scan), args.output); return 0
            if args.command == "graph":
                scan = _scan(args); data = _graph_output(scan, args.format); _emit(data, args.output); return 0
            if args.command == "diff":
                scan_options = {
                    "online": args.online, "registry_intel": args.registry_intel,
                    "cache_dir": args.cache_dir, "advisory_file": args.advisories,
                    "malicious_intel_file": args.malicious_intel, "artifact_dir": args.artifact_dir,
                }
                old = scan_project(args.old, **scan_options)
                new = scan_project(args.new, **scan_options)
                data = compare_projects(old, new)
                if args.format == "json":
                    _emit(data, args.output)
                else:
                    lines = [
                        "Dependency diff",
                        f"Added: {len(data['added'])} | Removed: {len(data['removed'])} | Version changes: {len(data['version_changes'])} | Source changes: {len(data['source_changes'])} | Integrity changes: {len(data.get('integrity_changes', []))} | Relationship changes: {len(data.get('relationship_changes', []))}",
                    ]
                    lines.extend(f"  + {_terminal_text(dep['ecosystem'])}:{_terminal_text(dep['name'])}@{_terminal_text(dep['version'])}" for dep in data["added"])
                    lines.extend(f"  - {_terminal_text(dep['ecosystem'])}:{_terminal_text(dep['name'])}@{_terminal_text(dep['version'])}" for dep in data["removed"])
                    lines.extend(f"  ~ {_terminal_text(item['ecosystem'])}:{_terminal_text(item['name'])} {_terminal_text(item['from'])} -> {_terminal_text(item['to'])}" for item in data["version_changes"])
                    lines.extend(f"  ! {_terminal_text(item['ecosystem'])}:{_terminal_text(item['name'])}@{_terminal_text(item['version'])} source changed" for item in data["source_changes"])
                    lines.extend(f"  # {_terminal_text(item['ecosystem'])}:{_terminal_text(item['name'])}@{_terminal_text(item['version'])} integrity changed" for item in data.get("integrity_changes", []))
                    lines.extend(f"  * {_terminal_text(item['ecosystem'])}:{_terminal_text(item['name'])}@{_terminal_text(item['version'])} relationship changed" for item in data.get("relationship_changes", []))
                    _emit("\n".join(lines), args.output)
                return 0
            scan = _scan(args)
            if args.command == "policy":
                result = check_policy(scan, load_policy(args.policy)); _emit(result, args.output)
                return 0 if result["passed"] else 1
            fmt = args.format
            if fmt == "human":
                if args.output:
                    from contextlib import redirect_stdout
                    from io import StringIO
                    buffer = StringIO()
                    with redirect_stdout(buffer):
                        _human(scan)
                    _emit(buffer.getvalue(), args.output)
                else:
                    _human(scan)
            elif fmt == "json": _emit(scan.to_dict(), args.output)
            elif fmt == "sarif": _emit(to_sarif(scan), args.output)
            elif fmt == "inventory": _emit(to_cyclonedx(scan), args.output)
            elif fmt == "markdown": _emit(to_markdown(scan), args.output)
            return 0
    except (OSError, ValueError, TypeError, RecursionError, OverflowError) as exc:
        print(f"dte: error: {exc}", file=sys.stderr); return 2
    return 2
