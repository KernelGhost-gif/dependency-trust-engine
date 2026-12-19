"""Policy evaluation kept separate from scanner scoring."""
from __future__ import annotations

import tomllib
from pathlib import Path

from .models import ScanResult

DEFAULT_POLICY = {
    "version": 1,
    "thresholds": {"fail_on_vulnerability": ["critical", "high"], "max_trust_risk_score": 70},
    "block": ["integrity_mismatch", "malicious_intel", "unpinned_git"],
}


def load_policy(path: Path | str | None) -> dict:
    if not path: return DEFAULT_POLICY
    file = Path(path)
    if file.stat().st_size > 1024 * 1024: raise ValueError("policy file exceeds 1 MiB")
    try: data = tomllib.loads(file.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc: raise ValueError(f"invalid policy file: {exc}") from exc
    if not isinstance(data, dict) or data.get("version", 1) != 1: raise ValueError("unsupported policy version; expected version = 1")
    thresholds = data.get("thresholds") or {}
    blocked = data.get("block", DEFAULT_POLICY["block"])
    fail_levels = thresholds.get("fail_on_vulnerability", DEFAULT_POLICY["thresholds"]["fail_on_vulnerability"])
    if not isinstance(blocked, list) or not all(isinstance(x, str) for x in blocked):
        raise ValueError("policy block must be an array of evidence kind strings")
    if not isinstance(fail_levels, list) or not all(isinstance(x, str) for x in fail_levels):
        raise ValueError("thresholds.fail_on_vulnerability must be an array of severity strings")
    try: max_score = int(thresholds.get("max_trust_risk_score", DEFAULT_POLICY["thresholds"]["max_trust_risk_score"]))
    except (TypeError, ValueError) as exc: raise ValueError("max_trust_risk_score must be an integer from 0 to 100") from exc
    if not 0 <= max_score <= 100: raise ValueError("max_trust_risk_score must be between 0 and 100")
    return {"version": 1,
            "thresholds": {"fail_on_vulnerability": [x.lower() for x in fail_levels], "max_trust_risk_score": max_score},
            "block": list(blocked)}


def check_policy(result: ScanResult, policy: dict) -> dict:
    failures = []; warnings = []
    fail_levels = {str(x).lower() for x in policy["thresholds"].get("fail_on_vulnerability", [])}
    blocked = {str(x) for x in policy.get("block", [])}
    max_score = int(policy["thresholds"].get("max_trust_risk_score", 100))
    deps = result.by_id()
    for item in result.evidence:
        dep = deps.get(item.dependency_id)
        label = f"{dep.ecosystem}:{dep.name}@{dep.version}" if dep else item.dependency_id
        if item.kind == "vulnerability" and item.severity.lower() in fail_levels:
            failures.append({"dependency": label, "reason": item.title, "kind": item.kind, "severity": item.severity})
        elif item.kind in blocked:
            failures.append({"dependency": label, "reason": item.title, "kind": item.kind, "severity": item.severity})
        elif item.severity in {"medium", "high", "critical"}:
            warnings.append({"dependency": label, "reason": item.title, "kind": item.kind, "severity": item.severity})
    for dep_id, score in result.risk_scores.items():
        if score["trust_risk_score"] > max_score:
            dep = deps.get(dep_id)
            failures.append({"dependency": f"{dep.ecosystem}:{dep.name}@{dep.version}" if dep else dep_id,
                             "reason": f"Trust risk score {score['trust_risk_score']} exceeds configured maximum {max_score}",
                             "kind": "trust_risk_threshold", "severity": score["trust_risk_band"]})
    return {"policy_version": policy.get("version", 1), "passed": not failures,
            "failure_count": len(failures), "warning_count": len(warnings),
            "failures": failures, "warnings": warnings}
