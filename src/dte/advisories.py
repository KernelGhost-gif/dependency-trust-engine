"""OSV and optional registry intelligence. All network access is opt-in."""
from __future__ import annotations

import hashlib
import json
import re
import time
from datetime import datetime, timezone
import math
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .cache import JsonCache
from .models import Advisory, Dependency, Evidence
from .versioning import osv_range_matches, version_satisfies

MAX_RESPONSE = 8 * 1024 * 1024
MAX_FEED = 16 * 1024 * 1024


def _unique_json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON object key: {key}")
        result[key] = value
    return result


def _reject_json_constant(value: str):
    raise ValueError(f"non-standard JSON numeric constant: {value}")


def _strict_json_loads(raw: str):
    return json.loads(raw, object_pairs_hook=_unique_json_object, parse_constant=_reject_json_constant)


def _read_json_file(path: Path, limit: int, label: str) -> Any:
    """Read bounded UTF-8 JSON without trusting a prior stat() size check."""
    try:
        with path.open("rb") as stream:
            raw = stream.read(limit + 1)
    except OSError as exc:
        raise ValueError(f"cannot read {label}: {exc}") from exc
    if len(raw) > limit:
        raise ValueError(f"{label} exceeds {limit}-byte limit")
    try:
        return _strict_json_loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise ValueError(f"cannot parse {label} as UTF-8 JSON: {exc}") from exc


def _valid_osv_record(record: Any) -> bool:
    """Validate the OSV fields DTE consumes, while allowing unrelated schema fields."""
    if not isinstance(record, dict) or not isinstance(record.get("id"), str) or not record["id"].strip():
        return False
    for key in ("aliases", "affected", "references", "severity"):
        if key in record and not isinstance(record[key], list):
            return False
    if not all(isinstance(x, str) for x in record.get("aliases", [])):
        return False
    for affected in record.get("affected", []):
        if not isinstance(affected, dict) or not isinstance(affected.get("package"), dict):
            return False
        package = affected["package"]
        if not all(isinstance(package.get(key), str) and package[key] for key in ("ecosystem", "name")):
            return False
        if "versions" in affected and (not isinstance(affected["versions"], list) or not all(isinstance(x, str) for x in affected["versions"])):
            return False
        if "ranges" in affected and not isinstance(affected["ranges"], list):
            return False
        for version_range in affected.get("ranges", []):
            if not isinstance(version_range, dict) or not isinstance(version_range.get("events", []), list):
                return False
            for event in version_range.get("events", []):
                if (
                    not isinstance(event, dict)
                    or len(event) != 1
                    or next(iter(event)) not in {"introduced", "fixed", "last_affected", "limit"}
                    or any(not isinstance(v, str) or not v for v in event.values())
                ):
                    return False
        if not affected.get("versions") and not affected.get("ranges"):
            return False
    for reference in record.get("references", []):
        if not isinstance(reference, dict) or ("url" in reference and not isinstance(reference["url"], str)):
            return False
    for severity in record.get("severity", []):
        if not isinstance(severity, dict) or ("score" in severity and not isinstance(severity["score"], (str, int, float))):
            return False
        if "score" in severity:
            score_value = severity["score"]
            if isinstance(score_value, bool):
                return False
            if isinstance(score_value, (int, float)) and (
                not math.isfinite(float(score_value)) or not 0 <= float(score_value) <= 10
            ):
                return False
            if isinstance(score_value, str):
                try:
                    numeric_score = float(score_value)
                except ValueError:
                    numeric_score = None
                if numeric_score is not None and (
                    not math.isfinite(numeric_score) or not 0 <= numeric_score <= 10
                ):
                    return False
    return True


_ALLOWED_INTELLIGENCE_HOSTS = {"api.osv.dev", "registry.npmjs.org", "pypi.org"}


class _HTTPSOnlyRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        original = urlsplit(req.full_url)
        redirected = urlsplit(newurl)
        if (
            redirected.scheme != "https"
            or not redirected.hostname
            or redirected.hostname.lower() != (original.hostname or "").lower()
            or redirected.port not in (None, 443)
            or redirected.username is not None
            or redirected.password is not None
        ):
            raise ValueError("refused an unsafe or cross-host intelligence redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _https_json(url: str, *, method: str = "GET", payload: dict | None = None, timeout: float = 12.0) -> Any:
    parsed = urlsplit(url)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.hostname.lower() not in _ALLOWED_INTELLIGENCE_HOSTS
        or parsed.username is not None
        or parsed.password is not None
        or parsed.port not in (None, 443)
    ):
        raise ValueError("intelligence URL must use HTTPS on an approved host without embedded credentials")
    if method not in {"GET", "POST"}:
        raise ValueError("unsupported intelligence HTTP method")
    body = json.dumps(payload, separators=(",", ":"), allow_nan=False).encode("utf-8") if payload is not None else None
    headers = {"Accept": "application/json", "User-Agent": "dependency-trust-engine/0.1.0"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    request = Request(url, data=body, headers=headers, method=method)
    opener = build_opener(_HTTPSOnlyRedirect())
    with opener.open(request, timeout=timeout) as response:
        if response.status < 200 or response.status >= 300:
            raise ValueError(f"intelligence endpoint returned HTTP {response.status}")
        raw = response.read(MAX_RESPONSE + 1)
    if len(raw) > MAX_RESPONSE:
        raise ValueError("intelligence response exceeds size limit")
    try:
        value = _strict_json_loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise ValueError("intelligence endpoint returned invalid UTF-8 JSON") from exc
    return value


def _ecosystem_for_osv(dep: Dependency) -> str:
    return {"npm": "npm", "cargo": "crates.io", "PyPI": "PyPI"}.get(dep.ecosystem, dep.ecosystem)


def load_osv_database(path: Path | str | None) -> list[dict]:
    if not path:
        return []
    file = Path(path)
    data = _read_json_file(file, MAX_FEED, "offline advisory database")
    if isinstance(data, dict) and isinstance(data.get("vulns"), list):
        records = data["vulns"]
    elif isinstance(data, list):
        records = data
    else:
        raise ValueError("offline advisory file must be an OSV {vulns:[...]} object or an array")
    if not all(_valid_osv_record(item) for item in records):
        raise ValueError("offline advisory database contains a malformed OSV record")
    unique = {}
    for record in records:
        advisory_id = record["id"]
        canonical = json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=False)
        if advisory_id in unique and unique[advisory_id] != canonical:
            raise ValueError(f"offline advisory database contains conflicting duplicate ID: {advisory_id}")
        unique[advisory_id] = canonical
    return [json.loads(value) for value in unique.values()]


def _cvss3_vector_score(vector: str) -> float | None:
    """Compute a CVSS v3.0/v3.1 base score from a published vector string."""
    parts = vector.split("/")
    if not parts or parts[0] not in {"CVSS:3.0", "CVSS:3.1"}:
        return None
    metrics = {}
    for part in parts[1:]:
        if ":" not in part:
            return None
        key, value = part.split(":", 1)
        if key in metrics or not key or not value:
            return None
        metrics[key] = value
    required = {"AV", "AC", "PR", "UI", "S", "C", "I", "A"}
    allowed = required | {"E", "RL", "RC"}
    if not required.issubset(metrics) or set(metrics) - allowed:
        return None
    try:
        av = {"N": .85, "A": .62, "L": .55, "P": .2}[metrics["AV"]]
        ac = {"L": .77, "H": .44}[metrics["AC"]]
        scope = metrics["S"]
        pr_table = {"U": {"N": .85, "L": .62, "H": .27}, "C": {"N": .85, "L": .68, "H": .5}}
        pr = pr_table[scope][metrics["PR"]]
        ui = {"N": .85, "R": .62}[metrics["UI"]]
        impact_values = {"N": 0.0, "L": .22, "H": .56}
        c, i, a = (impact_values[metrics[key]] for key in ("C", "I", "A"))
    except (KeyError, TypeError):
        return None
    isc = 1 - (1 - c) * (1 - i) * (1 - a)
    if scope == "U":
        impact = 6.42 * isc
    else:
        impact = 6.42 * (isc - .029) - 3.25 * ((isc - .02) ** 15)
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * av * ac * pr * ui
    score = min(impact + exploitability, 10.0) if scope == "U" else min(1.08 * (impact + exploitability), 10.0)
    return math.ceil(score * 10 - 1e-10) / 10


def _cvss_score(vuln: dict) -> float | None:
    for item in vuln.get("severity", []) or []:
        if not isinstance(item, dict): continue
        raw = str(item.get("score", ""))
        try:
            score = float(raw)
            if math.isfinite(score) and 0 <= score <= 10: return score
        except ValueError:
            pass
        calculated = _cvss3_vector_score(raw)
        if calculated is not None: return calculated
    database = vuln.get("database_specific") or {}
    for key in ("cvss", "cvss_score", "severity_score"):
        raw_score = database.get(key)
        if isinstance(raw_score, bool):
            continue
        try:
            score = float(raw_score)
            if math.isfinite(score) and 0 <= score <= 10:
                return score
        except (TypeError, ValueError):
            continue
    return None


def _severity(score: float | None, vuln: dict) -> str:
    if score is not None:
        if score >= 9: return "critical"
        if score >= 7: return "high"
        if score >= 4: return "medium"
        return "low"
    for item in vuln.get("severity", []) or []:
        if not isinstance(item, dict):
            continue
        label = str(item.get("score", "")).lower()
        if label in {"critical", "high", "moderate", "medium", "low"}:
            return "medium" if label == "moderate" else label
    label = str((vuln.get("database_specific") or {}).get("severity", "")).lower()
    return label if label in {"critical", "high", "medium", "low"} else "unknown"


def _advisory(vuln: dict) -> Advisory:
    score = _cvss_score(vuln)
    affected_ranges = []; fixed_versions = []
    for affected in vuln.get("affected", []) or []:
        package = affected.get("package") or {}
        package_label = f"{package.get('ecosystem', '')}:{package.get('name', '')}"
        for item in affected.get("ranges", []) or []:
            events = item.get("events", []) or []
            introduced = "0"
            for event in events:
                if "introduced" in event: introduced = str(event["introduced"])
                for end_key in ("fixed", "last_affected", "limit"):
                    if end_key in event:
                        end = str(event[end_key])
                        affected_ranges.append(f"{package_label} {item.get('type', 'ECOSYSTEM')}: {introduced} to {end} ({end_key})")
                        if end_key == "fixed": fixed_versions.append(end)
            if events and not any(any(key in event for key in ("fixed", "last_affected", "limit")) for event in events):
                affected_ranges.append(f"{package_label} {item.get('type', 'ECOSYSTEM')}: {introduced} onwards")
    return Advisory(str(vuln.get("id", "OSV-UNKNOWN")), str(vuln.get("summary", "")),
                    str(vuln.get("details", ""))[:4000], list(vuln.get("aliases") or []),
                    [str(x.get("url")) for x in (vuln.get("references") or []) if isinstance(x, dict) and x.get("url")],
                    _severity(score, vuln), score, str(vuln.get("modified", "")),
                    affected_ranges=affected_ranges, fixed_versions=sorted(set(fixed_versions)))


def query_osv(dependencies: list[Dependency], cache: JsonCache, online: bool) -> tuple[dict[str, list[Advisory]], list[str]]:
    matched: dict[str, list[Advisory]] = {}; warnings: list[str] = []
    candidates = [d for d in dependencies if d.version not in ("", "unknown", "*") and d.ecosystem in {"npm", "cargo", "PyPI"}]
    unique: dict[tuple[str, str, str], list[Dependency]] = {}
    for dep in candidates:
        unique.setdefault((_ecosystem_for_osv(dep), dep.name, dep.version), []).append(dep)
    items = list(unique.items())
    for start in range(0, len(items), 100):
        batch = items[start:start + 100]
        query_key = json.dumps([key for key, _ in batch], separators=(",", ":"))
        response = cache.get("osv", query_key)
        if response is None and online:
            queries = [{"package": {"name": name, "ecosystem": eco}, "version": version}
                       for (eco, name, version), _ in batch]
            try:
                response = _https_json("https://api.osv.dev/v1/querybatch", method="POST", payload={"queries": queries})
                if not isinstance(response, dict) or not isinstance(response.get("results"), list) or len(response["results"]) != len(batch):
                    raise ValueError("OSV batch response shape/count did not match the request")
                cache.set("osv", query_key, response)
            except (HTTPError, URLError, TimeoutError, OSError, ValueError) as exc:
                warnings.append(f"OSV lookup failed for batch {start // 100 + 1}: {exc}")
                continue
        if response is None:
            continue
        if not isinstance(response, dict) or not isinstance(response.get("results"), list) or len(response["results"]) != len(batch):
            warnings.append("Ignored malformed or mismatched cached OSV response.")
            continue
        for ((ecosystem, name, version), linked), result in zip(batch, response["results"]):
            if not isinstance(result, dict) or not isinstance(result.get("vulns", []), list):
                warnings.append("Ignored malformed advisory result from OSV or cache.")
                continue
            for vuln in result.get("vulns", []) or []:
                if not _valid_osv_record(vuln):
                    warnings.append("Ignored a malformed OSV advisory record.")
                    continue
                adv = _advisory(vuln)
                for dep in linked:
                    matched.setdefault(dep.id, []).append(adv)
    for dep_id, advisories in matched.items():
        unique = {}
        for advisory in advisories:
            unique.setdefault(advisory.id, advisory)
        matched[dep_id] = list(unique.values())
    return matched, warnings


def match_offline_advisories(dependencies: list[Dependency], records: list[dict]) -> dict[str, list[Advisory]]:
    matched: dict[str, list[Advisory]] = {}
    for dep in dependencies:
        for record in records:
            applies = False
            for affected in record.get("affected", []) or []:
                package = affected.get("package") or {}
                ecosystem = str(package.get("ecosystem", ""))
                name = str(package.get("name", ""))
                if ecosystem.lower() not in {_ecosystem_for_osv(dep).lower(), dep.ecosystem.lower()}:
                    continue
                if _normalize_package_name(ecosystem, name) != _normalize_package_name(dep.ecosystem, dep.name):
                    continue
                if osv_range_matches(dep.version, affected, dep.ecosystem):
                    applies = True; break
            if applies:
                matched.setdefault(dep.id, []).append(_advisory(record))
    for dep_id, advisories in matched.items():
        unique = {}
        for advisory in advisories:
            unique.setdefault(advisory.id, advisory)
        matched[dep_id] = list(unique.values())
    return matched


def load_malicious_intel(path: Path | str | None) -> list[dict]:
    if not path:
        return []
    file = Path(path)
    data = _read_json_file(file, MAX_FEED, "malicious intelligence file")
    records = data.get("packages") if isinstance(data, dict) else None
    if not isinstance(records, list):
        raise ValueError("malicious intelligence must have a packages array")
    seen_records = set()
    for item in records:
        if not isinstance(item, dict):
            raise ValueError("each malicious intelligence item must be an object")
        if not all(isinstance(item.get(key), str) and item[key].strip() for key in ("name", "ecosystem", "evidence")):
            raise ValueError("each malicious intelligence item requires string ecosystem, name, and evidence")
        if "versions" in item and (not isinstance(item["versions"], list) or not all(isinstance(x, str) and x for x in item["versions"])):
            raise ValueError("malicious intelligence versions must be an array of non-empty strings")
        if "ranges" in item and (
            not isinstance(item["ranges"], list)
            or not all(isinstance(x, str) and x.strip() for x in item["ranges"])
        ):
            raise ValueError("malicious intelligence ranges must be an array of non-empty version specifiers")
        confidence = item.get("confidence", "medium")
        severity = item.get("severity", "high")
        if not isinstance(confidence, str) or confidence not in {"low", "medium", "high"}:
            raise ValueError("malicious intelligence confidence must be low, medium, or high")
        if not isinstance(severity, str) or severity not in {"info", "low", "medium", "high", "critical", "unknown"}:
            raise ValueError("malicious intelligence severity is invalid")
        if "source" in item and not isinstance(item["source"], str):
            raise ValueError("malicious intelligence source must be a string")
        signature = (
            item["ecosystem"].lower(),
            item["name"].lower(),
            tuple(item.get("versions") or []),
            tuple(item.get("ranges") or []),
            str(item["evidence"]),
            str(item.get("source", "")),
        )
        if signature in seen_records:
            raise ValueError(f"duplicate malicious intelligence record: {item['ecosystem']}:{item['name']}")
        seen_records.add(signature)
    return records


def _normalize_package_name(ecosystem: str, name: str) -> str:
    if ecosystem.lower() == "pypi":
        return re.sub(r"[-_.]+", "-", name).lower()
    return name.lower()


def malicious_matches(dependencies: list[Dependency], records: list[dict]) -> dict[str, list[dict]]:
    result: dict[str, list[dict]] = {}
    for dep in dependencies:
        for item in records:
            if _normalize_package_name(str(item["ecosystem"]), str(item["name"])) != _normalize_package_name(dep.ecosystem, dep.name):
                continue
            versions = item.get("versions") or []
            ranges = item.get("ranges") or []
            if versions or ranges:
                exact_match = dep.version in versions
                range_match = any(
                    version_satisfies(dep.version, spec, dep.ecosystem)
                    for spec in ranges
                )
                if not (exact_match or range_match):
                    continue
            result.setdefault(dep.id, []).append(item)
    return result


def _official_registry_url(dep: Dependency) -> str | None:
    """Return an official metadata endpoint only for the canonical public registry."""
    if dep.ecosystem == "npm":
        candidates = [dep.registry, dep.source]
        official = {"registry.npmjs.org", "registry.yarnpkg.com"}
        usable = False
        for candidate in candidates:
            if not candidate:
                continue
            if candidate in {"npm-registry", "registry.npmjs.org"}:
                usable = True
                continue
            parsed = urlsplit(candidate)
            if parsed.scheme in {"git+", "git"}:
                return None
            if parsed.scheme in {"http", "https"} and parsed.hostname:
                try:
                    port_ok = parsed.port in (None, 443)
                except ValueError:
                    return None
                if parsed.scheme == "https" and parsed.hostname.lower() in official and port_ok and not parsed.username and not parsed.password:
                    usable = True
                else:
                    return None
        if not usable and (dep.registry or dep.source):
            return None
        return "https://registry.npmjs.org/" + quote(dep.name, safe="")
    if dep.ecosystem == "PyPI":
        candidates = [dep.registry, dep.source]
        for candidate in candidates:
            if candidate and candidate not in {"pypi.org", "https://pypi.org/"}:
                parsed = urlsplit(candidate if "://" in candidate else "https://" + candidate)
                try:
                    if parsed.scheme != "https" or parsed.hostname != "pypi.org" or parsed.port not in (None, 443) or parsed.username or parsed.password:
                        return None
                except ValueError:
                    return None
        return "https://pypi.org/pypi/" + quote(dep.name, safe="") + "/json"
    return None


def _valid_registry_snapshot(value: Any, expected_url: str) -> bool:
    if not isinstance(value, dict) or value.get("url") != expected_url:
        return False
    if not isinstance(value.get("maintainers"), list) or not all(isinstance(x, str) for x in value["maintainers"]):
        return False
    if not isinstance(value.get("release_times"), list) or not all(isinstance(x, str) for x in value["release_times"]):
        return False
    if len(value["maintainers"]) > 500 or len(value["release_times"]) > 100:
        return False
    for release_time in value["release_times"]:
        try:
            parsed_time = datetime.fromisoformat(release_time.replace("Z", "+00:00"))
            if parsed_time.tzinfo is None:
                return False
        except ValueError:
            return False
    if not isinstance(value.get("latest_version", ""), str):
        return False
    try:
        timestamp = datetime.fromisoformat(str(value["fetched_at"]).replace("Z", "+00:00"))
        if timestamp.tzinfo is None:
            return False
    except (KeyError, TypeError, ValueError):
        return False
    return True


def registry_metadata(dep: Dependency, cache: JsonCache, online: bool) -> tuple[dict | None, str | None]:
    if not online or dep.version in ("", "unknown", "*"):
        return None, None
    url = _official_registry_url(dep)
    if url is None:
        return None, None
    cached = cache.get("registry", url)
    if cached is not None:
        if _valid_registry_snapshot(cached, url):
            return cached, None
        return None, f"Ignored malformed or mismatched cached registry metadata for {dep.name}."
    try:
        raw = _https_json(url, timeout=10)
        if not isinstance(raw, dict):
            raise ValueError("registry returned a non-object JSON response")
        if dep.ecosystem == "npm":
            raw_maintainers = raw.get("maintainers", [])
            times = raw.get("time", {})
            tags = raw.get("dist-tags", {})
            if not isinstance(raw_maintainers, list) or not isinstance(times, dict) or not isinstance(tags, dict):
                raise ValueError("npm registry metadata has invalid maintainer, time, or dist-tag fields")
            maintainers = sorted({
                str(item.get("name", "")).strip()
                for item in raw_maintainers
                if isinstance(item, dict) and isinstance(item.get("name"), str) and item.get("name").strip()
            })
            releases = sorted(
                value for key, value in times.items()
                if key not in {"created", "modified"} and isinstance(value, str)
            )
            latest = str(tags.get("latest", "")) if isinstance(tags.get("latest", ""), str) else ""
        else:
            info = raw.get("info", {})
            release_data = raw.get("releases", {})
            if not isinstance(info, dict) or not isinstance(release_data, dict):
                raise ValueError("PyPI registry metadata has invalid info or releases fields")
            author = info.get("author_email") or info.get("author") or ""
            maintainers = [str(author)] if isinstance(author, str) and author.strip() else []
            releases = sorted(
                str(item.get("upload_time_iso_8601") or item.get("upload_time"))
                for values in release_data.values()
                if isinstance(values, list)
                for item in values
                if isinstance(item, dict) and (item.get("upload_time_iso_8601") or item.get("upload_time"))
            )
            latest = str(info.get("version", "")) if isinstance(info.get("version", ""), str) else ""
        result = {
            "maintainers": maintainers[:500],
            "release_times": releases[-100:],
            "latest_version": latest,
            "fetched_at": datetime.now(timezone.utc).isoformat(),
            "url": url,
        }
        if not _valid_registry_snapshot(result, url):
            raise ValueError("registry metadata failed local validation")
        previous = cache.get("registry-history", url, allow_stale=True)
        cache.set("registry-history", url, result)
        cache.set("registry", url, result)
        if _valid_registry_snapshot(previous, url) and previous.get("maintainers") != maintainers:
            result["maintainer_roster_changed"] = {
                "previous": previous.get("maintainers", []),
                "current": maintainers,
            }
        return result, None
    except (HTTPError, URLError, TimeoutError, OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        return None, f"Registry metadata unavailable for {dep.name}: {exc}"
