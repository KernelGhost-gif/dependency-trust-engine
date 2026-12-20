from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from urllib.parse import unquote

from dte.adapters.cargo import CargoAdapter
from dte.adapters.npm import NpmAdapter
from dte.adapters.python import PythonAdapter, _parse_req_line
from dte.cache import JsonCache
from dte.engine import _safe_artifact_path, _verify_hex_digest
from dte.models import Dependency, redact_url
from dte.policy import _validate_policy
from dte.versioning import Version, osv_range_matches, version_satisfies


GENERATED_CASE_COUNTS = {
    "npm_wildcard": 250,
    "caret": 200,
    "tilde": 200,
    "comparators": 160,
    "osv_intervals": 120,
    "npm_prerelease": 50,
    "precedence": 30,
    "purl": 30,
    "url_redaction": 30,
    "cache_valid_namespace": 30,
    "cache_invalid_namespace": 30,
    "policy_score": 51,
    "artifact_traversal": 50,
    "sha256_integrity": 50,
}
GENERATED_CASE_TOTAL = sum(GENERATED_CASE_COUNTS.values())
assert GENERATED_CASE_TOTAL == 1281


def _install(test_case, group, index, check, *args):
    def generated(self):
        check(self, *args)
    generated.__name__ = f"test_{group}_{index:04d}"
    setattr(test_case, generated.__name__, generated)


def _wildcard_case(self, major, minor):
    spec = f"{major}.{minor}.x"
    self.assertTrue(version_satisfies(f"{major}.{minor}.0", spec, "npm"))
    self.assertTrue(version_satisfies(f"{major}.{minor}.97", spec, "npm"))
    self.assertFalse(version_satisfies(f"{major}.{minor + 1}.0", spec, "npm"))
    self.assertFalse(version_satisfies(f"{major + 1}.0.0", spec, "npm"))


def _caret_case(self, major, minor, patch):
    spec = f"^{major}.{minor}.{patch}"
    self.assertTrue(version_satisfies(f"{major}.{minor}.{patch}", spec, "npm"))
    self.assertTrue(version_satisfies(f"{major}.{minor}.{patch + 1}", spec, "npm"))
    self.assertFalse(version_satisfies(f"{major + 1}.0.0", spec, "npm"))


def _zero_caret_case(self, minor, patch):
    spec = f"^0.{minor}.{patch}"
    self.assertTrue(version_satisfies(f"0.{minor}.{patch}", spec, "npm"))
    self.assertTrue(version_satisfies(f"0.{minor}.{patch + 1}", spec, "npm"))
    self.assertFalse(version_satisfies(f"0.{minor + 1}.0", spec, "npm"))


def _tilde_case(self, major, minor, patch):
    spec = f"~{major}.{minor}.{patch}"
    self.assertTrue(version_satisfies(f"{major}.{minor}.{patch}", spec, "npm"))
    self.assertTrue(version_satisfies(f"{major}.{minor}.99", spec, "npm"))
    self.assertFalse(version_satisfies(f"{major}.{minor + 1}.0", spec, "npm"))


def _comparator_case(self, major, minor, patch):
    spec = f">={major}.{minor}.{patch} <{major}.{minor + 1}.0"
    self.assertTrue(version_satisfies(f"{major}.{minor}.{patch}", spec, "npm"))
    self.assertTrue(version_satisfies(f"{major}.{minor}.99", spec, "npm"))
    self.assertFalse(version_satisfies(f"{major}.{minor + 1}.0", spec, "npm"))
    self.assertFalse(version_satisfies(f"{major}.{minor}.{max(0, patch - 1)}", spec, "npm"))


def _osv_case(self, major, minor):
    affected = {
        "ranges": [{
            "type": "SEMVER",
            "events": [
                {"introduced": f"{major}.{minor}.0"},
                {"fixed": f"{major}.{minor + 1}.0"},
            ],
        }]
    }
    self.assertTrue(osv_range_matches(f"{major}.{minor}.99", affected, "npm"))
    self.assertFalse(osv_range_matches(f"{major}.{minor + 1}.0", affected, "npm"))
    self.assertFalse(osv_range_matches(f"{major}.{minor}.0-beta.1", affected, "npm"))
    previous = f"{major}.{minor - 1}.99" if minor else (
        f"{major - 1}.99.99" if major else "0.0.0-beta.1"
    )
    self.assertFalse(osv_range_matches(previous, affected, "npm"))


def _prerelease_case(self, major, minor):
    stable_range = f"^{major}.{minor}.0"
    prerelease = f"{major}.{minor}.1-beta.2"
    self.assertFalse(version_satisfies(prerelease, stable_range, "npm"))
    prerelease_range = f"^{major}.{minor}.1-beta.1"
    self.assertTrue(version_satisfies(prerelease, prerelease_range, "npm"))


_PRECEDENCE = [
    ("1.0.0-dev.1", "1.0.0-alpha.1"),
    ("1.0.0-alpha.1", "1.0.0-alpha.2"),
    ("1.0.0-alpha.2", "1.0.0-alpha.10"),
    ("1.0.0-alpha.10", "1.0.0-beta.1"),
    ("1.0.0-beta.1", "1.0.0-rc.1"),
    ("1.0.0-rc.1", "1.0.0"),
    ("1.0.0", "1.0.0.post1"),
    ("1.0.0.dev1", "1.0.0a1"),
    ("1.0.0a1", "1.0.0b1"),
    ("1.0.0b1", "1.0.0rc1"),
    ("1.0.0rc1", "1.0.0"),
    ("1.0.0", "1.0.1"),
    ("1.0.1", "1.1.0"),
    ("1.1.0", "2.0.0"),
    ("0.0.9", "0.1.0"),
    ("0.9.9", "1.0.0"),
    ("1!0.0.0", "2!0.0.0"),
    ("1.0.0-alpha.9", "1.0.0-alpha.10"),
    ("2.0.0-rc.1", "2.0.0"),
    ("2.0.0", "2.0.0.post1"),
    ("3.2.1.dev1", "3.2.1a1"),
    ("3.2.1a1", "3.2.1b1"),
    ("3.2.1b1", "3.2.1rc1"),
    ("3.2.1rc1", "3.2.1"),
    ("4.0.0-alpha.1", "4.0.0-alpha.2"),
    ("4.0.0-alpha.2", "4.0.0-beta.1"),
    ("4.0.0-beta.1", "4.0.0-rc.1"),
    ("5.0.0-dev.9", "5.0.0-dev.10"),
    ("1.0.0+build.1", "1.0.0+build.2"),
    ("1.0.0", "1.0.0+metadata"),
]


def _precedence_case(self, left, right):
    if left.split("+", 1)[0] == right.split("+", 1)[0]:
        self.assertEqual(Version(left), Version(right))
    else:
        self.assertLess(Version(left), Version(right))


def _purl_case(self, name, version, ecosystem):
    dep = Dependency(ecosystem, name, version)
    purl = dep.purl
    encoded = purl.split("/", 1)[1]
    encoded_name, encoded_version = encoded.rsplit("@", 1)
    self.assertEqual(unquote(encoded_name), name)
    self.assertEqual(unquote(encoded_version), version)
    expected_ecosystem = {"npm": "npm", "PyPI": "pypi", "cargo": "cargo"}[ecosystem]
    self.assertTrue(purl.startswith(f"pkg:{expected_ecosystem}/"))


_SECRET_KEYS = [
    "token", "access_token", "api_key", "apikey", "auth", "authorization",
    "credential", "credentials", "key", "password", "secret", "signature",
    "sig", "x-amz-credential", "x-amz-signature", "x-amz-security-token",
    "x-goog-credential", "x-goog-signature", "private_token", "deploy_token",
    "auth_token", "client_secret", "client_assertion", "session", "session_id",
    "sessionid", "jwt", "oauth_token", "refresh_token", "id_token",
]


def _redaction_case(self, key):
    url = f"https://user:password@example.invalid/pkg?{key}=unique-secret-value&channel=stable"
    safe = redact_url(url)
    self.assertNotIn("unique-secret-value", safe)
    self.assertNotIn("user:", safe)
    self.assertNotIn("password@", safe)
    self.assertIn("channel=stable", safe)


def _cache_valid_case(self, index):
    with tempfile.TemporaryDirectory() as temp:
        cache = JsonCache(temp)
        namespace = f"matrix_{index:02d}"
        cache.set(namespace, "key", {"case": index})
        self.assertEqual(cache.get(namespace, "key"), {"case": index})


def _cache_invalid_case(self, namespace):
    with tempfile.TemporaryDirectory() as temp:
        cache = JsonCache(temp)
        with self.assertRaises(ValueError):
            cache._path(namespace, "key")


def _policy_score_case(self, score):
    result = _validate_policy({"thresholds": {"max_trust_risk_score": score}})
    self.assertEqual(result["thresholds"]["max_trust_risk_score"], score)


def _artifact_name_case(self, index):
    with tempfile.TemporaryDirectory() as temp:
        dep = Dependency("npm", f"../../escape-{index}", "1.0.0")
        self.assertIsNone(_safe_artifact_path(Path(temp), dep))


def _artifact_version_case(self, index):
    with tempfile.TemporaryDirectory() as temp:
        dep = Dependency("npm", "safe-package", f"../../../../escape-{index}")
        self.assertIsNone(_safe_artifact_path(Path(temp), dep))


def _hash_case(self, index):
    payload = f"dte-assurance-artifact-{index}".encode("utf-8")
    digest = hashlib.sha256(payload).hexdigest()
    with tempfile.TemporaryDirectory() as temp:
        artifact = Path(temp) / "artifact.bin"
        artifact.write_bytes(payload)
        self.assertIs(_verify_hex_digest(digest, artifact, "sha256"), True)
        wrong = hashlib.sha256(payload + b"-different").hexdigest()
        self.assertIs(_verify_hex_digest(wrong, artifact, "sha256"), False)


class GeneratedVersionAndOSVMatrix(unittest.TestCase):
    pass


_index = 0
for _major in range(10):
    for _minor in range(25):
        _index += 1
        _install(GeneratedVersionAndOSVMatrix, "npm_wildcard", _index, _wildcard_case, _major, _minor)

_index = 0
for _major in range(1, 11):
    for _minor in range(10):
        _index += 1
        _install(GeneratedVersionAndOSVMatrix, "caret", _index, _caret_case, _major, _minor, 3)
for _minor in range(1, 11):
    for _patch in range(10):
        _index += 1
        _install(GeneratedVersionAndOSVMatrix, "caret", _index, _zero_caret_case, _minor, _patch)

_index = 0
for _major in range(10):
    for _minor in range(20):
        _index += 1
        _install(GeneratedVersionAndOSVMatrix, "tilde", _index, _tilde_case, _major, _minor, 3)

_index = 0
for _major in range(8):
    for _minor in range(20):
        _index += 1
        _install(GeneratedVersionAndOSVMatrix, "comparators", _index, _comparator_case, _major, _minor, 3)

_index = 0
for _major in range(6):
    for _minor in range(20):
        _index += 1
        _install(GeneratedVersionAndOSVMatrix, "osv_intervals", _index, _osv_case, _major, _minor)

_index = 0
for _major in range(1, 6):
    for _minor in range(10):
        _index += 1
        _install(GeneratedVersionAndOSVMatrix, "npm_prerelease", _index, _prerelease_case, _major, _minor)

for _index, _pair in enumerate(_PRECEDENCE, 1):
    _install(GeneratedVersionAndOSVMatrix, "precedence", _index, _precedence_case, *_pair)


_PURL_VALUES = [
    ("plain-name", "1.0.0", "npm"),
    ("@scope/package", "2.3.4", "npm"),
    ("name with spaces", "1.2.3", "PyPI"),
    ("under_score.name", "0.0.1", "PyPI"),
    ("name%percent", "1.0.0+build", "cargo"),
    ("name#fragment", "3.4.5", "npm"),
    ("name?query", "4.5.6", "PyPI"),
    ("unicode-λ", "5.6.7", "npm"),
    ("mixed/namespace/name", "6.7.8", "cargo"),
    ("name:colon", "7.8.9", "PyPI"),
    ("name;semicolon", "8.9.0", "npm"),
    ("name&and", "9.0.1", "cargo"),
    ("name=equals", "10.1.2", "PyPI"),
    ("name+plus", "11.2.3+meta", "npm"),
    ("name,comma", "12.3.4", "cargo"),
    ("name(paren)", "13.4.5", "PyPI"),
    ("name[bracket]", "14.5.6", "npm"),
    ("name{brace}", "15.6.7", "cargo"),
    ("name!bang", "16.7.8", "PyPI"),
    ("name'apostrophe", "17.8.9", "npm"),
    ("name~tilde", "18.9.0", "cargo"),
    ("name$money", "19.0.1", "PyPI"),
    ("name^caret", "20.1.2", "npm"),
    ("name|pipe", "21.2.3", "cargo"),
    ("name<less", "22.3.4", "PyPI"),
    ("name>greater", "23.4.5", "npm"),
    ("name_tick", "24.5.6", "cargo"),
    ("name\\backslash", "25.6.7", "PyPI"),
    ("@two-word/scope", "26.7.8", "npm"),
    ("pkg/with/path", "27.8.9", "cargo"),
]
for _index, _values in enumerate(_PURL_VALUES, 1):
    _install(GeneratedVersionAndOSVMatrix, "purl", _index, _purl_case, *_values)

for _index, _key in enumerate(_SECRET_KEYS, 1):
    _install(GeneratedVersionAndOSVMatrix, "url_redaction", _index, _redaction_case, _key)


class GeneratedStorageAndPolicyMatrix(unittest.TestCase):
    pass


for _index in range(30):
    _install(GeneratedStorageAndPolicyMatrix, "cache_valid_namespace", _index + 1, _cache_valid_case, _index)

_INVALID_NAMESPACES = [
    "", "UPPER", "has space", "dot.name", "../escape", "a/b", "a\\b",
    "-leading", "_leading", "trailing.", "ümlaut", "a?b", "a#b", "a:b",
    "x" * 33, "A" * 32, "name.name", "name/name", "name name", "name\t",
    ".", "..", "%2e%2e", "a+b", "a=b", "a&b", "a;b", "a,b", "a[b]",
    "a{b}",
]
for _index, _namespace in enumerate(_INVALID_NAMESPACES, 1):
    _install(GeneratedStorageAndPolicyMatrix, "cache_invalid_namespace", _index, _cache_invalid_case, _namespace)

for _score in range(51):
    _install(GeneratedStorageAndPolicyMatrix, "policy_score", _score + 1, _policy_score_case, _score)


class GeneratedArtifactMatrix(unittest.TestCase):
    pass


for _index in range(25):
    _install(GeneratedArtifactMatrix, "artifact_name_traversal", _index + 1, _artifact_name_case, _index)
for _index in range(25):
    _install(GeneratedArtifactMatrix, "artifact_version_traversal", _index + 1, _artifact_version_case, _index)
for _index in range(50):
    _install(GeneratedArtifactMatrix, "sha256_integrity", _index + 1, _hash_case, _index)


_GENERATED_TEST_METHODS = sum(
    name.startswith("test_")
    for test_case in (
        GeneratedVersionAndOSVMatrix,
        GeneratedStorageAndPolicyMatrix,
        GeneratedArtifactMatrix,
    )
    for name in test_case.__dict__
)
assert _GENERATED_TEST_METHODS == GENERATED_CASE_TOTAL


class FocusedRegressionTests(unittest.TestCase):
    def test_npm_stable_range_excludes_next_patch_prerelease(self):
        self.assertFalse(version_satisfies("1.2.4-beta.1", "^1.2.3", "npm"))

    def test_npm_prerelease_comparator_allows_same_release_tuple(self):
        self.assertTrue(version_satisfies("1.2.3-beta.2", "^1.2.3-beta.1", "npm"))

    def test_npm_prerelease_admission_is_per_or_branch(self):
        self.assertFalse(
            version_satisfies(
                "1.2.3-beta.1",
                "^1.2.3-beta.2 || >=1.0.0",
                "npm",
            )
        )

    def test_npm_prerelease_admission_uses_matching_or_branch(self):
        self.assertTrue(
            version_satisfies(
                "1.2.3-beta.3",
                "^1.2.3-beta.2 || >=1.0.0",
                "npm",
            )
        )
        self.assertTrue(
            version_satisfies(
                "2.0.0-beta.2",
                "^1.2.3 || ^2.0.0-beta.1",
                "npm",
            )
        )

    def test_npm_wildcard_range_excludes_prerelease_without_matching_tuple(self):
        self.assertFalse(version_satisfies("1.2.4-beta.1", "1.2.x", "npm"))

    def test_semver_hyphen_dev_is_not_pep440_dev_release(self):
        self.assertLess(Version("1.0.0-dev.1"), Version("1.0.0-alpha.1"))

    def test_pep440_dot_dev_precedes_alpha(self):
        self.assertLess(Version("1.0.0.dev1"), Version("1.0.0a1"))

    def test_cargo_partial_caret_zero_zero(self):
        self.assertTrue(version_satisfies("0.0.9", "^0.0", "cargo"))
        self.assertFalse(version_satisfies("0.1.0", "^0.0", "cargo"))

    def test_cargo_partial_caret_zero(self):
        self.assertTrue(version_satisfies("0.9.9", "^0", "cargo"))
        self.assertFalse(version_satisfies("1.0.0", "^0", "cargo"))

    def test_comparator_operator_can_be_spaced_from_version(self):
        self.assertTrue(version_satisfies("1.5.0", ">= 1.0.0 < 2.0.0", "PyPI"))

    def test_pep440_compatible_operator_requires_two_release_parts(self):
        self.assertFalse(version_satisfies("1.0.0", "~=1", "PyPI"))

    def test_requirement_parser_preserves_extras_and_environment_marker(self):
        dep = _parse_req_line(
            "Alpha_Pkg[Security,Speed]>=1.2; python_version < '3.12'",
            "requirements.txt",
        )
        self.assertIsNotNone(dep)
        self.assertEqual(dep.name, "alpha-pkg")
        self.assertEqual(dep.metadata["extras"], ["security", "speed"])
        self.assertEqual(dep.metadata["environment_marker"], "python_version < '3.12'")

    def test_requirement_parser_preserves_https_direct_reference_marker(self):
        dep = _parse_req_line(
            "demo[fast] @ https://example.invalid/demo.whl; sys_platform == 'linux'",
            "requirements.txt",
        )
        self.assertEqual(dep.metadata["direct_reference_kind"], "url")
        self.assertEqual(dep.metadata["extras"], ["fast"])
        self.assertEqual(dep.metadata["environment_marker"], "sys_platform == 'linux'")

    def test_requirement_parser_extracts_git_egg_name(self):
        dep = _parse_req_line(
            "git+https://example.invalid/repo.git@0123456789abcdef0123456789abcdef01234567#egg=sample_pkg",
            "requirements.txt",
        )
        self.assertEqual(dep.name, "sample-pkg")
        self.assertEqual(dep.metadata["direct_reference_kind"], "git")
        self.assertEqual(dep.git_commit, "0123456789abcdef0123456789abcdef01234567")

    def test_requirement_parser_keeps_wildcard_pin_unresolved(self):
        dep = _parse_req_line("sample==1.2.*", "requirements.txt")
        self.assertEqual(dep.version, "unknown")
        self.assertFalse(dep.metadata["pinned"])

    def test_pyproject_dependency_metadata_survives_without_lockfile(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "pyproject.toml").write_text(
                """[project]
name="demo"
version="0.1.0"
dependencies=["Alpha_Pkg[Security]>=1.2; python_version < '3.12'"]

[project.optional-dependencies]
perf=["beta[fast]>=2.0; sys_platform == 'linux'"]
""",
                encoding="utf-8",
            )
            parsed = PythonAdapter().parse(root)
            alpha = next(item for item in parsed.dependencies if item.name == "alpha-pkg")
            beta = next(item for item in parsed.dependencies if item.name == "beta")
            self.assertEqual(alpha.metadata["extras"], ["security"])
            self.assertEqual(alpha.metadata["environment_marker"], "python_version < '3.12'")
            self.assertTrue(beta.optional)
            self.assertEqual(beta.metadata["optional_dependency_group"], "perf")
            self.assertEqual(beta.metadata["environment_marker"], "sys_platform == 'linux'")
            self.assertTrue(any(edge.target == beta.id and edge.kind == "optional" for edge in parsed.edges))

    def test_poetry_optional_extras_are_preserved_in_lock_entry(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "pyproject.toml").write_text(
                '[tool.poetry]\nname="demo"\nversion="0.1.0"\n'
                '[tool.poetry.dependencies]\npython="^3.11"\n'
                'alpha={version="^1.0", extras=["fast"], optional=true}\n',
                encoding="utf-8",
            )
            (root / "poetry.lock").write_text(
                '[[package]]\nname="alpha"\nversion="1.2.0"\n'
                'groups=["main"]\n',
                encoding="utf-8",
            )
            parsed = PythonAdapter().parse(root)
            alpha = next(item for item in parsed.dependencies if item.name == "alpha")
            self.assertTrue(alpha.direct)
            self.assertTrue(alpha.optional)
            self.assertEqual(alpha.metadata["extras"], ["fast"])
            self.assertTrue(any(edge.target == alpha.id and edge.kind == "optional" for edge in parsed.edges))

    def test_poetry_edges_choose_matching_locked_version(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "pyproject.toml").write_text(
                '[tool.poetry]\nname="demo"\nversion="0.1.0"\n'
                '[tool.poetry.dependencies]\npython="^3.11"\nparent="^1.0"\n',
                encoding="utf-8",
            )
            (root / "poetry.lock").write_text(
                '[[package]]\nname="parent"\nversion="1.0.0"\n'
                '[package.dependencies]\nbeta=">=2.0,<3.0"\n'
                '[[package]]\nname="beta"\nversion="1.0.0"\n'
                '[[package]]\nname="beta"\nversion="2.1.0"\n',
                encoding="utf-8",
            )
            parsed = PythonAdapter().parse(root)
            parent = next(item for item in parsed.dependencies if item.name == "parent")
            beta_one = next(item for item in parsed.dependencies if item.name == "beta" and item.version == "1.0.0")
            beta_two = next(item for item in parsed.dependencies if item.name == "beta" and item.version == "2.1.0")
            self.assertFalse(any(edge.source == parent.id and edge.target == beta_one.id for edge in parsed.edges))
            self.assertTrue(any(edge.source == parent.id and edge.target == beta_two.id for edge in parsed.edges))

    def test_poetry_does_not_guess_ambiguous_wildcard_edge(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "pyproject.toml").write_text(
                '[tool.poetry]\nname="demo"\nversion="0.1.0"\n',
                encoding="utf-8",
            )
            (root / "poetry.lock").write_text(
                '[[package]]\nname="parent"\nversion="1.0.0"\n'
                '[package.dependencies]\nbeta="*"\n'
                '[[package]]\nname="beta"\nversion="1.0.0"\n'
                '[[package]]\nname="beta"\nversion="2.0.0"\n',
                encoding="utf-8",
            )
            parsed = PythonAdapter().parse(root)
            parent = next(item for item in parsed.dependencies if item.name == "parent")
            self.assertFalse(any(edge.source == parent.id for edge in parsed.edges))
            self.assertTrue(any("Ambiguous Poetry edge" in warning for warning in parsed.warnings))

    def test_cargo_ambiguous_transitive_source_is_not_guessed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "Cargo.lock").write_text(
                'version = 3\n'
                '[[package]]\nname="parent"\nversion="1.0.0"\ndependencies=["common 1.0.0"]\n'
                '[[package]]\nname="common"\nversion="1.0.0"\nsource="registry+https://index.crates.io/"\nchecksum="' + "a" * 64 + '"\n'
                '[[package]]\nname="common"\nversion="1.0.0"\nsource="git+https://example.invalid/common#' + "b" * 40 + '"\n',
                encoding="utf-8",
            )
            parsed = CargoAdapter().parse(root)
            parent = next(item for item in parsed.dependencies if item.name == "parent")
            self.assertFalse(any(edge.source == parent.id for edge in parsed.edges))
            self.assertTrue(any("Ambiguous Cargo.lock edge" in warning for warning in parsed.warnings))

    def test_npm_package_map_cap_is_reported(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "package.json").write_text('{"name":"demo"}', encoding="utf-8")
            (root / "package-lock.json").write_text(
                json.dumps({"lockfileVersion": 3, "packages": {
                    "": {"name": "demo"},
                    "node_modules/alpha": {"name": "alpha", "version": "1.0.0"},
                }}),
                encoding="utf-8",
            )
            with patch("dte.adapters.npm.MAX_LOCK_PACKAGES", 1):
                parsed = NpmAdapter().parse(root)
            self.assertTrue(any("package count exceeds" in warning for warning in parsed.warnings))

    def test_total_dependency_cap_is_configurable_and_warned(self):
        from unittest.mock import patch
        from dte.adapters.base import ParsedProject
        class Adapter:
            name = "test-cap"
            ecosystem = "npm"
            def detect(self, root): return True
            def parse(self, root):
                return ParsedProject(
                    "npm", "demo",
                    dependencies=[Dependency("npm", f"p{i}", "1.0.0") for i in range(4)],
                )
        with tempfile.TemporaryDirectory() as temp:
            with patch("dte.engine.MAX_TOTAL_DEPENDENCIES", 2):
                from dte.engine import scan_project
                result = scan_project(temp, adapters=[Adapter()])
            self.assertEqual(len(result.dependencies), 2)
            self.assertTrue(any("Resolved dependency count exceeds 2" in warning for warning in result.warnings))


FOCUSED_CASE_TOTAL = sum(
    name.startswith("test_") for name in FocusedRegressionTests.__dict__
)
assert FOCUSED_CASE_TOTAL == 22


if __name__ == "__main__":
    unittest.main()
