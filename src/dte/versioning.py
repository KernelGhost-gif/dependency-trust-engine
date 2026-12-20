"""Conservative ecosystem version matching.

Only implemented range forms are evaluated. Unsupported syntax returns False;
it is never guessed to be a match.
"""
from __future__ import annotations

import re
from functools import total_ordering


@total_ordering
class Version:
    """A small SemVer/PEP-440-like comparator for common registry versions."""

    _pattern = re.compile(
        r"^(?:(\d+)!)?[vV]?(\d+)(?:\.(\d+))?(?:\.(\d+))?(.*)$"
    )

    def __init__(self, value: str):
        self.raw = str(value).strip()
        match = self._pattern.fullmatch(self.raw)
        if not match:
            raise ValueError(f"unsupported version: {value}")
        self.epoch = int(match.group(1) or 0)
        self.major, self.minor, self.patch = (
            int(match.group(i) or 0) for i in (2, 3, 4)
        )
        tail = (match.group(5) or "").split("+", 1)[0]
        self.phase = 0
        self.prerelease: tuple[tuple[int, object], ...] = ()
        self.post = 0
        # Distinguish PEP 440 dot-delimited post/dev releases from SemVer
        # hyphen prereleases (e.g. 1.0.0-dev.1 is a SemVer prerelease).
        post = re.fullmatch(r"\.(?:post|rev|r)(\d*)", tail, re.IGNORECASE)
        dev = re.fullmatch(r"\.dev(\d*)", tail, re.IGNORECASE)
        if post:
            self.phase = 1
            self.post = int(post.group(1) or 0)
        elif dev:
            self.phase = -2
            self.prerelease = ((0, int(dev.group(1) or 0)),)
        elif tail:
            self.phase = -1
            suffix = tail.lstrip(".-").lower()
            parts = re.findall(r"[0-9]+|[a-z]+", suffix)
            if not parts:
                raise ValueError(f"unsupported version suffix: {value}")
            self.prerelease = tuple(
                (0, int(part)) if part.isdigit() else (1, part)
                for part in parts
            )

    def _key(self):
        return (
            self.epoch, self.major, self.minor, self.patch,
            self.phase, self.prerelease, self.post,
        )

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
    except (ValueError, TypeError):
        return False
    if op == "===":
        return left.raw == right.raw
    return {
        "=": left == right,
        "==": left == right,
        "!=": left != right,
        ">": left > right,
        ">=": left >= right,
        "<": left < right,
        "<=": left <= right,
    }[op]


def _upper_for_caret(base: Version, source: str = "") -> Version:
    precision = len(source.split("+", 1)[0].split("-", 1)[0].split(".")) if source else 3
    if base.major:
        return Version(f"{base.major + 1}.0.0")
    if precision == 1:
        return Version("1.0.0")
    if base.minor:
        return Version(f"0.{base.minor + 1}.0")
    if precision == 2:
        return Version("0.1.0")
    return Version(f"0.0.{base.patch + 1}")


def _upper_for_tilde(version_text: str, operator: str) -> Version:
    base = Version(version_text)
    parts = version_text.lstrip("vV").split("+", 1)[0].split("-", 1)[0].split(".")
    precision = len(parts)
    if operator == "~=" and precision <= 2:
        return Version(f"{base.major + 1}.0.0")
    if operator == "~>" and precision <= 2:
        return Version(f"{base.major + 1}.0.0")
    if precision <= 1:
        return Version(f"{base.major + 1}.0.0")
    return Version(f"{base.major}.{base.minor + 1}.0")


def _partial_wildcard_matches(version: str, spec: str) -> bool | None:
    match = re.fullmatch(
        r"[vV]?(\d+)(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?",
        spec,
    )
    if not match:
        return None
    values = [match.group(i) for i in (1, 2, 3)]
    has_wildcard = any(v is None or v.lower() in {"x", "*"} for v in values[1:])
    if not has_wildcard:
        return None
    try:
        current = Version(version)
    except ValueError:
        return False
    if current.major != int(values[0]):
        return False
    if values[1] is not None and values[1].lower() not in {"x", "*"}:
        if current.minor != int(values[1]):
            return False
        if values[2] is not None and values[2].lower() not in {"x", "*"}:
            return current.patch == int(values[2])
    return True


def _comparison_set_matches(version: str, expression: str) -> bool:
    tokens = re.findall(
        r"(?:===|==|!=|>=|<=|>|<|=)\s*[^,\s]+|[^,\s]+",
        expression.strip(),
    )
    if not tokens:
        return False
    for token in tokens:
        if token in {"*", "x", "X"}:
            continue
        match = re.fullmatch(r"(===|==|!=|>=|<=|>|<|=)\s*([^\s,]+)", token)
        if not match:
            return False
        operator, target = match.groups()
        prefix_match = re.fullmatch(r"(\d+(?:\.\d+)*)\.\*", target)
        if prefix_match and operator in {"==", "!="}:
            try:
                current = Version(version)
            except ValueError:
                return False
            prefix = tuple(int(x) for x in prefix_match.group(1).split("."))
            current_parts = (current.major, current.minor, current.patch)[:len(prefix)]
            matches = current_parts == prefix
            if matches == (operator == "!="):
                return False
            continue
        if not _compare(version, operator, target):
            return False
    return True


def _alternative_matches(version: str, alt: str, ecosystem: str) -> bool:
    alt = alt.strip()
    if not alt:
        return False
    for prefix in ("workspace:", "npm:"):
        if alt.startswith(prefix):
            alt = alt[len(prefix):].strip()
    if alt.startswith(("git+", "git://", "http:", "https:", "file:", "path:")):
        return False
    if alt in {"*", "x", "X"}:
        return True
    if alt == "latest":
        return False

    hyphen = re.fullmatch(r"\s*([^\s]+)\s+-\s+([^\s]+)\s*", alt)
    if hyphen:
        return _compare(version, ">=", hyphen.group(1)) and _compare(version, "<=", hyphen.group(2))

    if re.search(r"(?:^|[\s,])(===|==|!=|>=|<=|>|<|=)", alt):
        return _comparison_set_matches(version, alt)

    compatible = re.fullmatch(r"(\^|~|~>|~=)\s*(\d+(?:\.\d+){0,2}(?:[-+][0-9A-Za-z.-]+)?)", alt)
    if compatible:
        operator, base_text = compatible.groups()
        try:
            base = Version(base_text)
            current = Version(version)
            if operator == "~=" and len(base_text.split("-", 1)[0].split(".")) < 2:
                return False
            upper = _upper_for_caret(base, base_text) if operator == "^" else _upper_for_tilde(base_text, operator)
            return current >= base and current < upper
        except ValueError:
            return False

    wildcard = _partial_wildcard_matches(version, alt)
    if wildcard is not None:
        return wildcard
    if ecosystem.lower() == "npm" and re.fullmatch(r"[vV]?\d+(?:\.\d+)?", alt):
        expanded = alt + (".x" if alt.count(".") == 1 else ".x.x")
        return _partial_wildcard_matches(version, expanded) is True
    return _compare(version, "==", alt)


def _npm_prerelease_allowed(version: str, specifier: str) -> bool:
    """SemVer excludes prereleases unless a comparator names that release tuple."""
    try:
        current = Version(version)
    except (ValueError, TypeError):
        return False
    if current.phase >= 0:
        return True
    candidates = re.findall(
        r"(?<![A-Za-z0-9])v?(\d+\.\d+\.\d+-[0-9A-Za-z.-]+)",
        specifier,
    )
    for candidate in candidates:
        try:
            reference = Version(candidate)
        except ValueError:
            continue
        if (
            reference.phase < 0
            and (reference.epoch, reference.major, reference.minor, reference.patch)
            == (current.epoch, current.major, current.minor, current.patch)
        ):
            return True
    return False


def version_satisfies(version: str, specifier: str, ecosystem: str = "npm") -> bool:
    """Evaluate the documented conservative npm, PyPI and Cargo range subset."""
    spec = (specifier or "*").strip()
    if not spec:
        return True
    alternatives = [part.strip() for part in re.split(r"\s*\|\|\s*", spec)]
    for alternative in alternatives:
        if ecosystem.lower() == "npm" and not _npm_prerelease_allowed(version, alternative):
            continue
        if _alternative_matches(version, alternative, ecosystem):
            return True
    return False


def osv_range_matches(version: str, affected: dict, ecosystem: str) -> bool:
    """Match OSV explicit versions or introduced/fixed event intervals."""
    if not isinstance(affected, dict):
        return False
    explicit = affected.get("versions") or []
    if isinstance(explicit, list) and version in explicit:
        return True
    ranges = affected.get("ranges") or []
    if not isinstance(ranges, list):
        return False
    try:
        current = Version(version)
    except (ValueError, TypeError):
        return False
    for version_range in ranges:
        if not isinstance(version_range, dict):
            continue
        if str(version_range.get("type", "")).upper() == "GIT":
            continue
        events = version_range.get("events") or []
        if not isinstance(events, list):
            continue
        active = False
        for event in events:
            if not isinstance(event, dict) or len(event) != 1:
                return False
            key, boundary = next(iter(event.items()))
            if not isinstance(boundary, str):
                return False
            if key == "introduced":
                if boundary == "0":
                    active = True
                else:
                    try:
                        active = current >= Version(boundary)
                    except ValueError:
                        active = False
            elif key in {"fixed", "last_affected", "limit"}:
                try:
                    cutoff = Version(boundary)
                except ValueError:
                    active = False
                    continue
                if active and (
                    current < cutoff if key in {"fixed", "limit"} else current <= cutoff
                ):
                    return True
                active = False
            else:
                active = False
        if active:
            return True
    return False
