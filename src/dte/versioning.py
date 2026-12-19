"""Small, dependency-free version/range helpers.

This deliberately supports common npm semver and Python/Cargo comparator forms; it
fails closed (unknown range => no positive match) instead of guessing.
"""
from __future__ import annotations

import re
from functools import total_ordering


@total_ordering
class Version:
    def __init__(self, value: str):
        self.raw = str(value).strip().lstrip("vV")
        match = re.match(r"^(\d+)(?:\.(\d+))?(?:\.(\d+))?(.*)$", self.raw)
        if not match:
            raise ValueError(f"unsupported version: {value}")
        self.major, self.minor, self.patch = (int(match.group(i) or 0) for i in (1, 2, 3))
        tail = match.group(4) or ""
        self.prerelease = ""
        self.build = ""
        if "+" in tail:
            tail, self.build = tail.split("+", 1)
        if tail.startswith("-"):
            self.prerelease = tail[1:]
        elif tail:
            # PEP 440 suffixes such as .post1 or .rc1 are retained as a prerelease.
            self.prerelease = tail.lstrip(".-")

    def _key(self):
        return self.major, self.minor, self.patch, (1, "") if not self.prerelease else (0, self.prerelease.lower())

    def __eq__(self, other):
        try:
            return self._key() == Version(str(other))._key()
        except (ValueError, TypeError):
            return False

    def __lt__(self, other):
        return self._key() < Version(str(other))._key()

    def __str__(self):
        return self.raw


def _compare(version: str, op: str, target: str) -> bool:
    try:
        left, right = Version(version), Version(target)
    except ValueError:
        return False
    return {"=": left == right, "==": left == right, "===": left.raw == right.raw,
            ">": left > right, ">=": left >= right, "<": left < right,
            "<=": left <= right, "!=": left != right}[op]


def version_satisfies(version: str, specifier: str, ecosystem: str = "npm") -> bool:
    """Evaluate a conservative subset of npm semver and PEP 440/Cargo ranges."""
    spec = (specifier or "*").strip()
    if not spec or spec in {"*", "x", "X", "latest"}:
        return True
    # OSV events and registry selectors can use OR-separated alternatives.
    alternatives = [part.strip() for part in re.split(r"\s*\|\|\s*", spec)]
    for alt in alternatives:
        if not alt:
            continue
        if alt.startswith("workspace:"):
            alt = alt.split(":", 1)[1]
        if alt.startswith("npm:"):
            alt = alt.split(":", 1)[1]
        if alt.startswith("git+") or alt.startswith("https:") or alt.startswith("http:"):
            continue
        # PEP 440 comma-separated comparators.
        parts = [p.strip() for p in alt.split(",") if p.strip()]
        if len(parts) > 1 or re.match(r"^(===|==|!=|>=|<=|>|<)\s*", alt):
            ok = True
            for part in parts:
                m = re.match(r"^(===|==|!=|>=|<=|>|<)\s*([0-9][0-9A-Za-z.+_-]*)$", part)
                if not m or not _compare(version, m.group(1), m.group(2)):
                    ok = False
                    break
            if ok:
                return True
            continue
        # npm caret/tilde/wildcards.
        m = re.match(r"^(\^|~|~>)\s*(\d+(?:\.\d+){0,2}(?:[-+][0-9A-Za-z.-]+)?)$", alt)
        if m:
            try:
                base = Version(m.group(2)); current = Version(version)
                if current < base:
                    continue
                if m.group(1) == "^":
                    upper = Version(f"{base.major + 1}.0.0" if base.major else (f"0.{base.minor + 1}.0" if base.minor else f"0.0.{base.patch + 1}"))
                else:
                    upper = Version(f"{base.major}.{base.minor + 1}.0")
                if current < upper:
                    return True
            except ValueError:
                pass
            continue
        wildcard = re.match(r"^(\d+)(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?$", alt)
        if wildcard and any((wildcard.group(i) or "").lower() in {"x", "*"} for i in (2, 3)):
            vals = [wildcard.group(i) for i in (1, 2, 3)]
            current = version.split("-")[0].split("+")[0].split(".")
            if current and current[0] == vals[0] and (vals[1] in (None, "x", "X", "*") or len(current) > 1 and current[1] == vals[1]) and (vals[2] in (None, "x", "X", "*") or len(current) > 2 and current[2] == vals[2]):
                return True
            continue
        # Bare exact release is the most common lockfile/OSV version form.
        if _compare(version, "==", alt):
            return True
    return False


def osv_range_matches(version: str, affected: dict, ecosystem: str) -> bool:
    """Match OSV explicit versions or any introduced/fixed event interval."""
    if version in (affected.get("versions") or []):
        return True
    try:
        current = Version(version)
    except ValueError:
        return False
    for version_range in affected.get("ranges") or []:
        range_type = str(version_range.get("type", "")).upper()
        events = version_range.get("events") or []
        active = False
        for event in events:
            if "introduced" in event:
                boundary = event["introduced"]
                if boundary == "0":
                    active = True
                else:
                    try: active = current >= Version(boundary)
                    except ValueError: active = False
            elif "fixed" in event:
                boundary = event["fixed"]
                try:
                    if active and current < Version(boundary): return True
                except ValueError: pass
                active = False
            elif "last_affected" in event:
                boundary = event["last_affected"]
                try:
                    if active and current <= Version(boundary): return True
                except ValueError: pass
                active = False
            elif "limit" in event:
                boundary = event["limit"]
                try:
                    if active and current < Version(boundary): return True
                except ValueError: pass
                active = False
        if active:
            # A range with an introduced event and no closing event has no upper bound.
            if range_type != "GIT": return True
    return False
