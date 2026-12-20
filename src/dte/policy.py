"""Strict, deterministic policy evaluation kept separate from scanner scoring."""
from __future__ import annotations

import copy
import tomllib
from pathlib import Path

from .models import ScanResult

DEFAULT_POLICY = {
    "version": 1,
    "thresholds": {
        "fail_on_vulnerability": ["critical", "high"],
        "max_trust_risk_score": 70,
    },
    "block": ["integrity_mismatch", "malicious_intel", "unpinned_git"],
}
_VALID_SEVERITIES = {"critical", "high", "medium", "low", "unknown", "info"}
_VALID_POLICY_KEYS = {"version", "thresholds", "block"}
_VALID_THRESHOLD_KEYS = {"fail_on_vulnerability", "max_trust_risk_score"}


def _validate_policy(data: object) -> dict:
    if not isinstance(data, dict):
        raise ValueError("policy must be a TOML table")
    unknown = set(data) - _VALID_POLICY_KEYS
    if unknown:
        raise ValueError("unknown policy key(s): " + ", ".join(sorted(map(str, unknown))))
    version = data.get("version", 1)
    if isinstance(version, bool) or not isinstance(version, int) or version != 1:
        raise ValueError("unsupported policy version; expected integer version = 1")
    thresholds = data.get("thresholds", {})
    if not isinstance(thresholds, dict):
        raise ValueError("policy thresholds must be a TOML table")
    unknown_thresholds = set(thresholds) - _VALID_THRESHOLD_KEYS
    if unknown_thresholds:
        raise ValueError("unknown threshold key(s): " + ", ".join(sorted(map(str, unknown_thresholds))))
    blocked = data.get("block", copy.deepcopy(DEFAULT_POLICY["block"]))
    if not isinstance(blocked, list) or not all(
        isinstance(item, str) and item.strip() for item in blocked
    ):
        raise ValueError("policy block must be an array of non-empty evidence kind strings")
    blocked = [item.strip() for item in blocked]
    if len(blocked) != len(set(blocked)):
        raise ValueError("policy block must not contain duplicate evidence kinds")
    fail_levels = thresholds.get(
        "fail_on_vulnerability",
        copy.deepcopy(DEFAULT_POLICY["thresholds"]["fail_on_vulnerability"]),
    )
    if not isinstance(fail_levels, list) or not all(
        isinstance(item, str) and item.lower() in _VALID_SEVERITIES
        for item in fail_levels
    ):
        raise ValueError(
            "thresholds.fail_on_vulnerability must contain valid severity strings"
        )
    fail_levels = [item.lower() for item in fail_levels]
    if len(fail_levels) != len(set(fail_levels)):
        raise ValueError("fail_on_vulnerability must not contain duplicate severities")
    max_score = thresholds.get(
        "max_trust_risk_score",
        DEFAULT_POLICY["thresholds"]["max_trust_risk_score"],
    )
    if isinstance(max_score, bool) or not isinstance(max_score, int):
        raise ValueError("max_trust_risk_score must be an integer from 0 to 100")
    if not 0 <= max_score <= 100:
        raise ValueError("max_trust_risk_score must be between 0 and 100")
    return {
        "version": 1,
        "thresholds": {
            "fail_on_vulnerability": fail_levels,
            "max_trust_risk_score": max_score,
        },
        "block": blocked,
    }


def load_policy(path: Path | str | None) -> dict:
    if not path:
        return copy.deepcopy(DEFAULT_POLICY)
    file = Path(path).expanduser()
    try:
        with file.open("rb") as stream:
            raw = stream.read(1024 * 1024 + 1)
    except OSError as exc:
        raise ValueError(f"cannot read policy file: {exc}") from exc
    if len(raw) > 1024 * 1024:
        raise ValueError("policy file exceeds 1 MiB")
    try:
        data = tomllib.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ValueError(f"invalid policy file: {exc}") from exc
    return _validate_policy(data)


def check_policy(result: ScanResult, policy: dict) -> dict:
    normalized = _validate_policy(policy)
    failures = []
    warnings = []
    fail_levels = set(normalized["thresholds"]["fail_on_vulnerability"])
    blocked = set(normalized["block"])
    max_score = normalized["thresholds"]["max_trust_risk_score"]
    deps = result.by_id()
    seen_failures = set()
    seen_warnings = set()

    def add_unique(target, seen, item):
        key = (item["dependency"], item["kind"], item["reason"], item.get("severity", ""))
        if key not in seen:
            seen.add(key)
            target.append(item)

    for item in result.evidence:
        dep = deps.get(item.dependency_id)
        label = f"{dep.ecosystem}:{dep.name}@{dep.version}" if dep else item.dependency_id
        finding = {
            "dependency": label,
            "reason": item.title,
            "kind": item.kind,
            "severity": item.severity,
        }
        severity = str(item.severity).lower()
        if item.kind == "vulnerability" and severity in fail_levels:
            add_unique(failures, seen_failures, finding)
        elif item.kind in blocked:
            add_unique(failures, seen_failures, finding)
        elif severity in {"medium", "high", "critical"}:
            add_unique(warnings, seen_warnings, finding)

    for dep_id, score_data in result.risk_scores.items():
        dep = deps.get(dep_id)
        label = f"{dep.ecosystem}:{dep.name}@{dep.version}" if dep else dep_id
        score = score_data.get("trust_risk_score") if isinstance(score_data, dict) else None
        band = score_data.get("trust_risk_band", "unknown") if isinstance(score_data, dict) else "unknown"
        if isinstance(score, bool) or not isinstance(score, int) or not 0 <= score <= 100:
            add_unique(
                failures, seen_failures,
                {"dependency": label, "reason": "Malformed trust risk score; refusing to silently pass policy.",
                 "kind": "invalid_trust_risk_score", "severity": "unknown"},
            )
        elif score > max_score:
            add_unique(
                failures, seen_failures,
                {"dependency": label,
                 "reason": f"Trust risk score {score} exceeds configured maximum {max_score}",
                 "kind": "trust_risk_threshold", "severity": str(band)},
            )

    failures.sort(key=lambda item: (item["dependency"], item["kind"], item["reason"]))
    warnings.sort(key=lambda item: (item["dependency"], item["kind"], item["reason"]))
    return {
        "policy_version": normalized["version"],
        "passed": not failures,
        "failure_count": len(failures),
        "warning_count": len(warnings),
        "failures": failures,
        "warnings": warnings,
    }
