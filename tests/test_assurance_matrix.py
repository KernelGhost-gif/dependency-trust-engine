from __future__ import annotations

import base64
import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path

from dte.advisories import _cvss_score, _https_json, _valid_osv_record
from dte.cache import JsonCache
from dte.engine import _safe_artifact_path, _verify_hex_digest, _verify_sri
from dte.models import Dependency, Edge, Evidence, ScanResult, redact_text, redact_url
from dte.policy import DEFAULT_POLICY, check_policy, load_policy
from dte.report import to_cyclonedx, to_markdown, to_sarif
from dte.versioning import Version, osv_range_matches, version_satisfies


def _range_test(version, specifier, ecosystem, expected):
    def test(self):
        self.assertIs(
            version_satisfies(version, specifier, ecosystem),
            expected,
            msg=f"{version!r} against {specifier!r} ({ecosystem})",
        )
    return test


def _ordering_test(left, right, expected):
    def test(self):
        self.assertIs(Version(left) < Version(right), expected, msg=f"{left} < {right}")
    return test


def _osv_test(version, affected, expected):
    def test(self):
        self.assertIs(osv_range_matches(version, affected, "npm"), expected)
    return test


_RANGE_VECTORS = [
    ("1.2.3", "1.2.3", "npm", True),
    ("1.2.4", "1.2.3", "npm", False),
    ("1.9.9", "^1.2.3", "npm", True),
    ("2.0.0", "^1.2.3", "npm", False),
    ("0.2.9", "^0.2.3", "npm", True),
    ("0.3.0", "^0.2.3", "npm", False),
    ("0.0.3", "^0.0.3", "npm", True),
    ("0.0.4", "^0.0.3", "npm", False),
    ("1.2.9", "~1.2.3", "npm", True),
    ("1.3.0", "~1.2.3", "npm", False),
    ("1.2.99", "~1.2", "npm", True),
    ("1.3.0", "~1.2", "npm", False),
    ("1.9.0", "~1", "npm", True),
    ("2.0.0", "~1", "npm", False),
    ("1.5.0", "1", "npm", True),
    ("2.0.0", "1", "npm", False),
    ("1.2.7", "1.2", "npm", True),
    ("1.3.0", "1.2", "npm", False),
    ("1.2.9", "1.2.x", "npm", True),
    ("1.3.0", "1.2.x", "npm", False),
    ("1.9.9", "1.*", "npm", True),
    ("2.0.0", "1.*", "npm", False),
    ("1.9.9", "1.x.x", "npm", True),
    ("2.0.0", "1.x.x", "npm", False),
    ("9.8.7", "*", "npm", True),
    ("9.8.7", "x", "npm", True),
    ("9.8.7", "latest", "npm", False),
    ("1.8.0", ">=1.0.0 <2.0.0", "npm", True),
    ("2.0.0", ">=1.0.0 <2.0.0", "npm", False),
    ("2.5.1", ">=2.0,<3.0", "PyPI", True),
    ("3.0.0", ">=2.0,<3.0", "PyPI", False),
    ("1.2.3", "==1.2.3", "PyPI", True),
    ("1.2.3", "=1.2.3", "cargo", True),
    ("1.2.4", "=1.2.3", "cargo", False),
    ("1.2.4", "==1.2.3", "PyPI", False),
    ("1.2.3", "!=1.2.3", "PyPI", False),
    ("1.2.4", "!=1.2.3", "PyPI", True),
    ("1.2.0", "1.2.0 - 2.0.0", "npm", True),
    ("2.0.0", "1.2.0 - 2.0.0", "npm", True),
    ("2.0.1", "1.2.0 - 2.0.0", "npm", False),
    ("1.4.9", "~=1.4.5", "PyPI", True),
    ("1.5.0", "~=1.4.5", "PyPI", False),
    ("1.9.0", "~=1.4", "PyPI", True),
    ("2.0.0", "~=1.4", "PyPI", False),
    ("1.4.9", "~>1.4.5", "PyPI", True),
    ("1.5.0", "~>1.4.5", "PyPI", False),
    ("1.9.0", "~>1.4", "PyPI", True),
    ("2.0.0", "~>1.4", "PyPI", False),
    ("1.2.9", "==1.2.*", "PyPI", True),
    ("1.3.0", "==1.2.*", "PyPI", False),
    ("1.3.0", "!=1.2.*", "PyPI", True),
    ("1.2.9", "!=1.2.*", "PyPI", False),
    ("1.2.9", "^1.2 || ^2.0", "npm", True),
    ("2.3.0", "^1.2 || ^2.0", "npm", True),
    ("3.0.0", "^1.2 || ^2.0", "npm", False),
    ("1.9.0", "workspace:^1.2", "npm", True),
    ("1.9.0", "npm:^1.2", "npm", True),
    ("1.2.3-alpha.10", "^1.2.3-alpha.2", "npm", True),
    ("1.2.3-alpha.2", "^1.2.3-alpha.10", "npm", False),
    ("1.2.3", ">=1.2.3-beta.2 <2.0.0", "npm", True),
    ("1.2.3-beta.1", ">=1.2.3-beta.2 <2.0.0", "npm", False),
    ("1.2.3", "===1.2.3", "PyPI", True),
    ("v1.2.3", "===1.2.3", "PyPI", False),
    ("v1.2.3", "==1.2.3", "PyPI", True),
    ("1.2.3", "1.2.3", "cargo", True),
    ("1.2.4", "1.2.3", "cargo", False),
    ("1.2.9", "1.2.x", "PyPI", True),
    ("1.3.0", "1.2.x", "PyPI", False),
    ("1.2.9", ">=1.2.3, <1.3.0", "PyPI", True),
    ("1.3.0", ">=1.2.3, <1.3.0", "PyPI", False),
    ("1.2.9", ">=1.2.3 <1.3.0", "PyPI", True),
    ("1.3.0", ">=1.2.3 <1.3.0", "PyPI", False),
    ("1.2.3", "branch-main", "npm", False),
    ("1.2.3", "git+https://example.invalid/repo", "npm", False),
    ("1.2.3", "https://example.invalid/package.tgz", "PyPI", False),
    ("invalid", "^1.0.0", "npm", False),
    ("1.0.0", "not a range", "npm", False),
]


_ORDERING_VECTORS = [
    ("1.0.0-alpha", "1.0.0-alpha.1", True),
    ("1.0.0-alpha.1", "1.0.0-alpha.2", True),
    ("1.0.0-alpha.2", "1.0.0-alpha.10", True),
    ("1.0.0-alpha.10", "1.0.0-beta", True),
    ("1.0.0-beta", "1.0.0-rc.1", True),
    ("1.0.0-rc.1", "1.0.0", True),
    ("1.0.0", "1.0.0.post1", True),
    ("1.0.0.dev1", "1.0.0.dev2", True),
    ("1.0.0.dev2", "1.0.0-alpha", True),
    ("1.0.0.post1", "1.0.0.post2", True),
    ("1.0.0-alpha.9", "1.0.0-alpha.10", True),
    ("1.0.0-alpha.10", "1.0.0-alpha.9", False),
    ("1.0.0", "1.0.0+build.1", False),
    ("1.0.0+build.1", "1.0.0+build.2", False),
    ("1.0.0", "1.0.1", True),
    ("1.1.0", "1.0.9", False),
    ("2!0.1.0", "1!99.99.99", False),
    ("1.0.0rc1", "1.0.0", True),
    ("1.0.0a1", "1.0.0b1", True),
    ("1.0.0b1", "1.0.0rc1", True),
]


def _affected(events, range_type="SEMVER"):
    return {"ranges": [{"type": range_type, "events": events}]}


_OSV_VECTORS = [
    ("1.0.0", _affected([{"introduced": "0"}]), True),
    ("9.0.0", _affected([{"introduced": "0"}]), True),
    ("1.0.0", _affected([{"introduced": "1.0.0"}, {"fixed": "2.0.0"}]), True),
    ("1.9.9", _affected([{"introduced": "1.0.0"}, {"fixed": "2.0.0"}]), True),
    ("2.0.0", _affected([{"introduced": "1.0.0"}, {"fixed": "2.0.0"}]), False),
    ("0.9.9", _affected([{"introduced": "1.0.0"}, {"fixed": "2.0.0"}]), False),
    ("2.0.0", _affected([{"introduced": "1.0.0"}, {"last_affected": "2.0.0"}]), True),
    ("2.0.1", _affected([{"introduced": "1.0.0"}, {"last_affected": "2.0.0"}]), False),
    ("2.0.0", _affected([{"introduced": "1.0.0"}, {"limit": "2.0.0"}]), False),
    ("1.9.9", _affected([{"introduced": "1.0.0"}, {"limit": "2.0.0"}]), True),
    ("1.5.0", _affected([{"introduced": "1.0.0"}, {"fixed": "2.0.0"}, {"introduced": "3.0.0"}, {"fixed": "4.0.0"}]), True),
    ("2.5.0", _affected([{"introduced": "1.0.0"}, {"fixed": "2.0.0"}, {"introduced": "3.0.0"}, {"fixed": "4.0.0"}]), False),
    ("3.5.0", _affected([{"introduced": "1.0.0"}, {"fixed": "2.0.0"}, {"introduced": "3.0.0"}, {"fixed": "4.0.0"}]), True),
    ("4.0.0", _affected([{"introduced": "1.0.0"}, {"fixed": "2.0.0"}, {"introduced": "3.0.0"}, {"fixed": "4.0.0"}]), False),
    ("1.0.0", {"versions": ["1.0.0", "2.0.0"]}, True),
    ("1.1.0", {"versions": ["1.0.0", "2.0.0"]}, False),
    ("not-a-version", _affected([{"introduced": "0"}]), False),
    ("1.5.0", _affected([{"introduced": "0", "fixed": "2.0.0"}]), False),
    ("abcdef", _affected([{"introduced": "0"}, {"fixed": "ff"}], "GIT"), False),
    ("1.0.0", {}, False),
]


class VersionAndOSVMatrix(unittest.TestCase):
    pass


for _index, _vector in enumerate(_RANGE_VECTORS, 1):
    setattr(VersionAndOSVMatrix, f"test_range_vector_{_index:03d}", _range_test(*_vector))
for _index, _vector in enumerate(_ORDERING_VECTORS, 1):
    setattr(VersionAndOSVMatrix, f"test_order_vector_{_index:03d}", _ordering_test(*_vector))
for _index, _vector in enumerate(_OSV_VECTORS, 1):
    setattr(VersionAndOSVMatrix, f"test_osv_vector_{_index:03d}", _osv_test(*_vector))


class PolicyAssuranceTests(unittest.TestCase):
    def _write_policy(self, root, text):
        path = root / "policy.toml"
        path.write_text(text, encoding="utf-8")
        return path

    def test_default_policy_is_deep_copied(self):
        first = load_policy(None)
        first["block"].clear()
        first["thresholds"]["fail_on_vulnerability"].clear()
        self.assertEqual(load_policy(None), DEFAULT_POLICY)

    def test_policy_rejects_boolean_version(self):
        with tempfile.TemporaryDirectory() as temp:
            path = self._write_policy(Path(temp), "version = true\n")
            with self.assertRaisesRegex(ValueError, "version"):
                load_policy(path)

    def test_policy_rejects_float_max_score(self):
        with tempfile.TemporaryDirectory() as temp:
            path = self._write_policy(Path(temp), "[thresholds]\nmax_trust_risk_score = 70.0\n")
            with self.assertRaisesRegex(ValueError, "integer"):
                load_policy(path)

    def test_policy_rejects_boolean_max_score(self):
        with tempfile.TemporaryDirectory() as temp:
            path = self._write_policy(Path(temp), "[thresholds]\nmax_trust_risk_score = true\n")
            with self.assertRaisesRegex(ValueError, "integer"):
                load_policy(path)

    def test_policy_rejects_out_of_range_max_score(self):
        for score in (-1, 101):
            with self.subTest(score=score), tempfile.TemporaryDirectory() as temp:
                path = self._write_policy(Path(temp), f"[thresholds]\nmax_trust_risk_score = {score}\n")
                with self.assertRaisesRegex(ValueError, "between 0 and 100"):
                    load_policy(path)

    def test_policy_accepts_boundary_scores(self):
        for score in (0, 100):
            with self.subTest(score=score), tempfile.TemporaryDirectory() as temp:
                path = self._write_policy(Path(temp), f"[thresholds]\nmax_trust_risk_score = {score}\n")
                self.assertEqual(load_policy(path)["thresholds"]["max_trust_risk_score"], score)

    def test_policy_rejects_non_table_thresholds(self):
        for text in ("thresholds = []\n", 'thresholds = "bad"\n'):
            with self.subTest(text=text), tempfile.TemporaryDirectory() as temp:
                with self.assertRaisesRegex(ValueError, "TOML table"):
                    load_policy(self._write_policy(Path(temp), text))

    def test_policy_rejects_unknown_keys(self):
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaisesRegex(ValueError, "unknown policy key"):
                load_policy(self._write_policy(Path(temp), "surprise = true\n"))

    def test_policy_rejects_unknown_threshold_keys(self):
        with tempfile.TemporaryDirectory() as temp:
            path = self._write_policy(Path(temp), "[thresholds]\nfail_open = true\n")
            with self.assertRaisesRegex(ValueError, "unknown threshold"):
                load_policy(path)

    def test_policy_rejects_unknown_severity(self):
        with tempfile.TemporaryDirectory() as temp:
            path = self._write_policy(Path(temp), '[thresholds]\nfail_on_vulnerability = ["urgent"]\n')
            with self.assertRaisesRegex(ValueError, "severity"):
                load_policy(path)

    def test_policy_rejects_duplicate_severities_and_block_kinds(self):
        policies = [
            '[thresholds]\nfail_on_vulnerability = ["high", "high"]\n',
            'block = ["malicious_intel", "malicious_intel"]\n',
        ]
        for text in policies:
            with self.subTest(text=text), tempfile.TemporaryDirectory() as temp:
                with self.assertRaisesRegex(ValueError, "duplicate"):
                    load_policy(self._write_policy(Path(temp), text))

    def test_policy_rejects_empty_block_entries(self):
        with tempfile.TemporaryDirectory() as temp:
            path = self._write_policy(Path(temp), 'block = [""]\n')
            with self.assertRaisesRegex(ValueError, "non-empty"):
                load_policy(path)

    def test_policy_rejects_non_array_block(self):
        with tempfile.TemporaryDirectory() as temp:
            path = self._write_policy(Path(temp), 'block = "malicious_intel"\n')
            with self.assertRaisesRegex(ValueError, "array"):
                load_policy(path)

    def test_policy_rejects_oversized_file(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "policy.toml"
            path.write_bytes(b"#" * (1024 * 1024 + 1))
            with self.assertRaisesRegex(ValueError, "exceeds 1 MiB"):
                load_policy(path)

    def test_policy_rejects_invalid_toml(self):
        with tempfile.TemporaryDirectory() as temp:
            path = self._write_policy(Path(temp), "[thresholds\n")
            with self.assertRaisesRegex(ValueError, "invalid policy"):
                load_policy(path)

    def test_policy_blocks_high_vulnerability_and_trust_score(self):
        dep = Dependency("npm", "alpha", "1.0.0")
        scan = ScanResult(
            ".", "app", ["npm"], [dep], [],
            [Evidence(dep.id, "vulnerability", "Known CVE", "affected", severity="high")],
            [], "now", risk_scores={dep.id: {"trust_risk_score": 75, "trust_risk_band": "high"}},
        )
        result = check_policy(scan, load_policy(None))
        self.assertFalse(result["passed"])
        self.assertEqual(result["failure_count"], 2)

    def test_policy_deduplicates_duplicate_findings(self):
        dep = Dependency("npm", "alpha", "1.0.0")
        evidence = Evidence(dep.id, "malicious_intel", "Threat match", "same evidence")
        scan = ScanResult(".", "app", ["npm"], [dep], [], [evidence, evidence], [], "now")
        result = check_policy(scan, load_policy(None))
        self.assertEqual(result["failure_count"], 1)

    def test_policy_rejects_malformed_trust_score(self):
        dep = Dependency("npm", "alpha", "1.0.0")
        scan = ScanResult(".", "app", ["npm"], [dep], [], [], [], "now",
                          risk_scores={dep.id: {"trust_risk_score": True, "trust_risk_band": "high"}})
        result = check_policy(scan, load_policy(None))
        self.assertFalse(result["passed"])
        self.assertEqual(result["failures"][0]["kind"], "invalid_trust_risk_score")

    def test_policy_failures_are_deterministically_sorted(self):
        first = Dependency("npm", "zeta", "1.0.0")
        second = Dependency("npm", "alpha", "1.0.0")
        findings = [
            Evidence(first.id, "malicious_intel", "z", "evidence"),
            Evidence(second.id, "malicious_intel", "a", "evidence"),
        ]
        scan = ScanResult(".", "app", ["npm"], [first, second], [], findings, [], "now")
        result = check_policy(scan, load_policy(None))
        self.assertEqual(result["failures"][0]["dependency"], "npm:alpha@1.0.0")


class CacheAssuranceTests(unittest.TestCase):
    def test_cache_rejects_duplicate_json_keys(self):
        with tempfile.TemporaryDirectory() as temp:
            cache = JsonCache(temp)
            path = cache._path("osv", "sample")
            path.parent.mkdir(parents=True)
            path.write_text('{"a":1,"a":2}', encoding="utf-8")
            self.assertIsNone(cache.get("osv", "sample"))
            self.assertTrue(cache.warnings)

    def test_cache_rejects_nan_json(self):
        with tempfile.TemporaryDirectory() as temp:
            cache = JsonCache(temp)
            path = cache._path("osv", "sample")
            path.parent.mkdir(parents=True)
            path.write_text('{"a":NaN}', encoding="utf-8")
            self.assertIsNone(cache.get("osv", "sample"))

    def test_cache_rejects_negative_and_non_integer_ttl(self):
        for value in (-1, True, 1.5, "10"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                JsonCache(".", value)

    def test_cache_rejects_non_string_key(self):
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaisesRegex(ValueError, "key must be a string"):
                JsonCache(temp)._path("osv", 42)

    def test_cache_rejects_namespace_symlink(self):
        if not hasattr(os, "symlink"):
            self.skipTest("symlinks unavailable")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            outside = root / "outside"
            outside.mkdir()
            link = root / "cache" / "osv"
            link.parent.mkdir()
            link.symlink_to(outside, target_is_directory=True)
            cache = JsonCache(root / "cache")
            self.assertIsNone(cache.get("osv", "key"))
            self.assertTrue(cache.warnings)
            with self.assertRaisesRegex(ValueError, "symlink"):
                cache.set("osv", "key", {"value": 1})

    def test_cache_skips_non_json_values(self):
        with tempfile.TemporaryDirectory() as temp:
            cache = JsonCache(temp)
            cache.set("osv", "key", {"bad": float("nan")})
            self.assertIsNone(cache.get("osv", "key"))
            self.assertTrue(cache.warnings)

    def test_cache_ttl_expiration_and_stale_override(self):
        with tempfile.TemporaryDirectory() as temp:
            cache = JsonCache(temp, 1)
            cache.set("osv", "key", {"ok": True})
            path = cache._path("osv", "key")
            old = path.stat().st_mtime - 10
            os.utime(path, (old, old))
            self.assertIsNone(cache.get("osv", "key"))
            self.assertEqual(cache.get("osv", "key", allow_stale=True), {"ok": True})

    def test_cache_replaces_final_symlink_without_modifying_target(self):
        if not hasattr(os, "symlink"):
            self.skipTest("symlinks unavailable")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            cache = JsonCache(root / "cache")
            path = cache._path("osv", "key")
            path.parent.mkdir(parents=True)
            target = root / "target.json"
            target.write_text('{"keep":true}', encoding="utf-8")
            path.symlink_to(target)
            cache.set("osv", "key", {"safe": True})
            self.assertFalse(path.is_symlink())
            self.assertEqual(json.loads(target.read_text()), {"keep": True})


class ModelAndArtifactAssuranceTests(unittest.TestCase):
    def test_purl_encodes_scoped_npm_namespace_and_version(self):
        dep = Dependency("npm", "@scope/name", "1.0.0+build")
        self.assertEqual(dep.purl, "pkg:npm/%40scope/name@1.0.0%2Bbuild")

    def test_purl_encodes_reserved_characters_in_package_name(self):
        dep = Dependency("PyPI", "bad package/name", "1.0.0")
        self.assertIn("bad%20package/name", dep.purl)

    def test_url_redaction_removes_userinfo_and_secret_query_values(self):
        value = "https://user:password@example.org/file?token=secret&version=2"
        safe = redact_url(value)
        self.assertNotIn("user", safe)
        self.assertNotIn("password", safe)
        self.assertNotIn("secret", safe)
        self.assertIn("version=2", safe)

    def test_text_redaction_handles_signed_urls(self):
        safe = redact_text("download https://example.org/a?X-Amz-Signature=secret now")
        self.assertNotIn("secret", safe)
        self.assertIn("%3Credacted%3E", safe)

    def test_dependency_serialization_redacts_nested_metadata_urls(self):
        dep = Dependency(
            "npm", "alpha", "1.0.0",
            source="https://user:pass@example.org/a?api_key=secret",
            resolved="https://user:pass@example.org/a?api_key=secret",
            metadata={"download_url": "https://u:p@example.org/?token=abc"},
        )
        rendered = json.dumps(dep.to_dict())
        for secret in ("user", "pass", "secret", "abc"):
            self.assertNotIn(secret, rendered)
        self.assertIn("<redacted>", rendered)

    def test_artifact_path_rejects_name_traversal(self):
        with tempfile.TemporaryDirectory() as temp:
            dep = Dependency("npm", "../../outside", "1.0.0")
            self.assertIsNone(_safe_artifact_path(Path(temp), dep))

    def test_artifact_path_rejects_version_traversal(self):
        with tempfile.TemporaryDirectory() as temp:
            dep = Dependency("npm", "alpha", "../../../outside")
            self.assertIsNone(_safe_artifact_path(Path(temp), dep))

    def test_artifact_path_rejects_symlink_escape(self):
        if not hasattr(os, "symlink"):
            self.skipTest("symlinks unavailable")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "artifacts"
            root.mkdir()
            outside = Path(temp) / "outside.tgz"
            outside.write_bytes(b"outside")
            target = root / "npm" / "alpha"
            target.mkdir(parents=True)
            (target / "1.0.0.tgz").symlink_to(outside)
            dep = Dependency("npm", "alpha", "1.0.0")
            self.assertIsNone(_safe_artifact_path(root, dep))

    def test_sri_uses_strongest_available_digest(self):
        with tempfile.TemporaryDirectory() as temp:
            artifact = Path(temp) / "package.tgz"
            artifact.write_bytes(b"package")
            sha1 = base64.b64encode(hashlib.sha1(b"package").digest()).decode()
            wrong_sha512 = base64.b64encode(hashlib.sha512(b"wrong").digest()).decode()
            self.assertIs(_verify_sri(f"sha1-{sha1} sha512-{wrong_sha512}", artifact), False)

    def test_sri_matches_sha512(self):
        with tempfile.TemporaryDirectory() as temp:
            artifact = Path(temp) / "package.tgz"
            artifact.write_bytes(b"package")
            digest = base64.b64encode(hashlib.sha512(b"package").digest()).decode()
            self.assertIs(_verify_sri(f"sha512-{digest}", artifact), True)

    def test_hex_digest_rejects_wrong_length(self):
        with tempfile.TemporaryDirectory() as temp:
            artifact = Path(temp) / "package"
            artifact.write_bytes(b"package")
            self.assertIs(_verify_hex_digest("abcd", artifact, "sha256"), False)

    def test_sri_does_not_follow_symlink(self):
        if not hasattr(os, "symlink"):
            self.skipTest("symlinks unavailable")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            target = root / "target"
            target.write_bytes(b"package")
            link = root / "link"
            link.symlink_to(target)
            digest = base64.b64encode(hashlib.sha512(b"package").digest()).decode()
            self.assertIsNone(_verify_sri(f"sha512-{digest}", link))


class ReportAndIntelligenceAssuranceTests(unittest.TestCase):
    def _scan(self, deps):
        edges = []
        for dep in deps:
            if dep.direct:
                edges.append(Edge("root:app", dep.id))
        return ScanResult(".", "app", sorted({d.ecosystem for d in deps}), deps, edges, [], [], "2026-01-01T00:00:00Z")

    def test_cyclonedx_marks_dev_scope_excluded(self):
        dep = Dependency("npm", "dev-only", "1.0.0", direct=True, dev=True)
        bom = to_cyclonedx(self._scan([dep]))
        self.assertEqual(bom["components"][0]["scope"], "excluded")

    def test_cyclonedx_marks_optional_scope_optional(self):
        dep = Dependency("npm", "maybe", "1.0.0", direct=True, optional=True)
        bom = to_cyclonedx(self._scan([dep]))
        self.assertEqual(bom["components"][0]["scope"], "optional")

    def test_cyclonedx_marks_runtime_scope_required(self):
        dep = Dependency("npm", "runtime", "1.0.0", direct=True)
        bom = to_cyclonedx(self._scan([dep]))
        self.assertEqual(bom["components"][0]["scope"], "required")

    def test_cyclonedx_prefers_strongest_sri_hash(self):
        sha1 = base64.b64encode(hashlib.sha1(b"x").digest()).decode()
        sha512 = base64.b64encode(hashlib.sha512(b"x").digest()).decode()
        dep = Dependency("npm", "alpha", "1.0.0", integrity=f"sha1-{sha1} sha512-{sha512}")
        bom = to_cyclonedx(self._scan([dep]))
        self.assertEqual(bom["components"][0]["hashes"][0]["alg"], "SHA-512")

    def test_cyclonedx_redacts_source_credentials(self):
        dep = Dependency("npm", "alpha", "1.0.0", source="https://user:pass@example.org/package.tgz?token=secret")
        rendered = json.dumps(to_cyclonedx(self._scan([dep])))
        for secret in ("user", "pass", "secret"):
            self.assertNotIn(secret, rendered)

    def test_sarif_redacts_evidence_urls(self):
        dep = Dependency("npm", "alpha", "1.0.0")
        evidence = Evidence(dep.id, "source_change", "Source changed", "URL https://u:p@example.org/?token=secret",
                            source="https://u:p@example.org/?token=secret")
        scan = self._scan([dep])
        scan.evidence = [evidence]
        rendered = json.dumps(to_sarif(scan))
        for secret in ("u:p", "secret"):
            self.assertNotIn(secret, rendered)

    def test_markdown_table_escapes_untrusted_pipes(self):
        dep = Dependency("npm", "alpha|inject", "1.0.0\n|oops")
        report = to_markdown(self._scan([dep]))
        self.assertIn("alpha\\|inject", report)
        self.assertNotIn("1.0.0\n|oops", report)

    def test_cvss_rejects_nan_and_infinity(self):
        for raw in ("NaN", "Infinity", "-Infinity", "inf"):
            self.assertIsNone(_cvss_score({"severity": [{"score": raw}]}))

    def test_cvss_rejects_out_of_range_scores(self):
        for raw in ("-0.1", "10.1", "100"):
            self.assertIsNone(_cvss_score({"severity": [{"score": raw}]}))

    def test_osv_validation_rejects_non_finite_score(self):
        record = {
            "id": "OSV-TEST",
            "affected": [{
                "package": {"ecosystem": "npm", "name": "alpha"},
                "versions": ["1.0.0"],
            }],
            "severity": [{"score": float("nan")}],
        }
        self.assertFalse(_valid_osv_record(record))

    def test_osv_validation_accepts_valid_minimal_record(self):
        record = {
            "id": "OSV-TEST",
            "affected": [{
                "package": {"ecosystem": "npm", "name": "alpha"},
                "versions": ["1.0.0"],
            }],
        }
        self.assertTrue(_valid_osv_record(record))

    def test_http_intelligence_rejects_plain_http(self):
        with self.assertRaisesRegex(ValueError, "approved host"):
            _https_json("http://api.osv.dev/v1/query")

    def test_http_intelligence_rejects_unapproved_https_host(self):
        with self.assertRaisesRegex(ValueError, "approved host"):
            _https_json("https://example.invalid/v1/query")

    def test_http_intelligence_rejects_embedded_credentials(self):
        with self.assertRaisesRegex(ValueError, "embedded credentials"):
            _https_json("https://user:pass@api.osv.dev/v1/query")

    def test_http_intelligence_rejects_nonstandard_port(self):
        with self.assertRaisesRegex(ValueError, "approved host"):
            _https_json("https://api.osv.dev:8443/v1/query")

    def test_http_intelligence_rejects_unsupported_method(self):
        with self.assertRaisesRegex(ValueError, "HTTP method"):
            _https_json("https://api.osv.dev/v1/query", method="DELETE")


class ExtendedRegressionTests(unittest.TestCase):
    def test_malicious_intel_version_ranges_match_without_exact_versions(self):
        from dte.advisories import malicious_matches
        dep = Dependency("npm", "alpha", "1.5.0")
        records = [{
            "ecosystem": "npm", "name": "alpha", "evidence": "signed malicious feed",
            "ranges": [">=1.0.0,<2.0.0"],
        }]
        self.assertIn(dep.id, malicious_matches([dep], records))

    def test_malicious_intel_version_ranges_do_not_match_outside(self):
        from dte.advisories import malicious_matches
        dep = Dependency("npm", "alpha", "2.0.0")
        records = [{
            "ecosystem": "npm", "name": "alpha", "evidence": "signed malicious feed",
            "ranges": [">=1.0.0,<2.0.0"],
        }]
        self.assertNotIn(dep.id, malicious_matches([dep], records))

    def test_malicious_intel_normalizes_pypi_name(self):
        from dte.advisories import malicious_matches
        dep = Dependency("PyPI", "my-package", "1.0.0")
        records = [{"ecosystem": "pypi", "name": "my_package", "evidence": "feed match"}]
        self.assertIn(dep.id, malicious_matches([dep], records))

    def test_cvss_vector_rejects_duplicate_metrics(self):
        from dte.advisories import _cvss3_vector_score
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/C:L/I:H/A:H"
        self.assertIsNone(_cvss3_vector_score(vector))

    def test_cvss_vector_rejects_wrong_prefix_version(self):
        from dte.advisories import _cvss3_vector_score
        self.assertIsNone(_cvss3_vector_score("CVSS:3.10/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"))

    def test_cvss_database_specific_score_rejects_nan(self):
        self.assertIsNone(_cvss_score({"database_specific": {"cvss_score": float("nan")}}))

    def test_cvss_database_specific_score_rejects_boolean(self):
        self.assertIsNone(_cvss_score({"database_specific": {"cvss_score": True}}))

    def test_graph_renderer_escapes_hostile_package_names(self):
        from dte.cli import _graph_output
        dep = Dependency("npm", 'evil"] --> root["injected', "1.0.0", direct=True)
        scan = ScanResult(".", 'root"] --> injected[', ["npm"], [dep], [Edge("root:app", dep.id)], [], [], "now")
        for fmt in ("dot", "mermaid"):
            rendered = _graph_output(scan, fmt)
            self.assertNotIn('evil"] --> root["injected', rendered)
            self.assertIn("\\\\", rendered)

    def test_compare_projects_detects_integrity_changes(self):
        from dte.engine import compare_projects
        old_dep = Dependency("npm", "alpha", "1.0.0", source="https://registry.npmjs.org/alpha.tgz", integrity="sha512-old")
        new_dep = Dependency("npm", "alpha", "1.0.0", source="https://registry.npmjs.org/alpha.tgz", integrity="sha512-new")
        old = ScanResult(".", "app", ["npm"], [old_dep], [], [], [], "old")
        new = ScanResult(".", "app", ["npm"], [new_dep], [], [], [], "new")
        diff = compare_projects(old, new)
        self.assertEqual(diff["summary"]["integrity_changes"], 1)
        self.assertEqual(diff["integrity_changes"][0]["from_integrity"], "sha512-old")

    def test_compare_projects_detects_relationship_changes(self):
        from dte.engine import compare_projects
        old_dep = Dependency("npm", "alpha", "1.0.0", direct=True)
        new_dep = Dependency("npm", "alpha", "1.0.0", direct=False)
        old = ScanResult(".", "app", ["npm"], [old_dep], [], [], [], "old")
        new = ScanResult(".", "app", ["npm"], [new_dep], [], [], [], "new")
        diff = compare_projects(old, new)
        self.assertEqual(diff["summary"]["relationship_changes"], 1)

    def test_osv_loader_collapses_identical_duplicate_ids(self):
        from dte.advisories import load_osv_database
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "feed.json"
            record = {
                "id": "OSV-DUP",
                "affected": [{"package": {"ecosystem": "npm", "name": "alpha"}, "versions": ["1.0.0"]}],
            }
            path.write_text(json.dumps({"vulns": [record, record]}), encoding="utf-8")
            self.assertEqual(len(load_osv_database(path)), 1)

    def test_osv_loader_rejects_conflicting_duplicate_ids(self):
        from dte.advisories import load_osv_database
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "feed.json"
            base = {"id": "OSV-DUP", "affected": [{"package": {"ecosystem": "npm", "name": "alpha"}, "versions": ["1.0.0"]}]}
            other = {"id": "OSV-DUP", "affected": [{"package": {"ecosystem": "npm", "name": "alpha"}, "versions": ["2.0.0"]}]}
            path.write_text(json.dumps({"vulns": [base, other]}), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "conflicting duplicate"):
                load_osv_database(path)

    def test_cache_set_fsyncs_and_keeps_json_value_round_trip(self):
        with tempfile.TemporaryDirectory() as temp:
            cache = JsonCache(temp)
            value = {"unicode": "á", "nested": [1, True, None]}
            cache.set("osv", "round-trip", value)
            self.assertEqual(cache.get("osv", "round-trip"), value)

    def test_registry_metadata_rejects_non_official_registry_without_network(self):
        from dte.advisories import registry_metadata
        dep = Dependency("npm", "alpha", "1.0.0", source="https://packages.attacker.invalid/alpha.tgz",
                         registry="https://packages.attacker.invalid/")
        with tempfile.TemporaryDirectory() as temp:
            result, warning = registry_metadata(dep, JsonCache(temp), True)
            self.assertIsNone(result)
            self.assertIsNone(warning)

    def test_dependency_to_dict_redacts_aws_signature(self):
        dep = Dependency("npm", "alpha", "1.0.0",
                         source="https://example.org/a?X-Amz-Signature=abc&x-amz-date=now")
        serialized = json.dumps(dep.to_dict())
        self.assertNotIn("abc", serialized)
        self.assertIn("x-amz-date=now", serialized)

    def test_output_formats_are_valid_json(self):
        dep = Dependency("npm", "alpha", "1.0.0", direct=True)
        scan = ScanResult(".", "app", ["npm"], [dep], [Edge("root:app", dep.id)], [], [], "now")
        json.loads(json.dumps(scan.to_dict(), allow_nan=False))
        json.loads(json.dumps(to_cyclonedx(scan), allow_nan=False))
        json.loads(json.dumps(to_sarif(scan), allow_nan=False))



    def test_markdown_emission_preserves_real_line_breaks(self):
        from dte.cli import _emit
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "report.md"
            _emit("# Title\n\nParagraph\n", target)
            self.assertEqual(target.read_text(encoding="utf-8"), "# Title\n\nParagraph\n")


class FinalSecurityTests(unittest.TestCase):
    def test_terminal_renderer_escapes_control_sequences(self):
        from dte.cli import _terminal_text
        rendered = _terminal_text("name\x1b[31mRED\x1b[0m\nnext")
        self.assertNotIn("\x1b", rendered)
        self.assertIn("\\x1b", rendered)
        self.assertIn("\\x0a", rendered)

    def test_emit_redacts_credentials_from_json_and_text(self):
        from dte.cli import _emit
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / "report.json"
            _emit({"source": "https://user:pass@example.org/?token=secret"}, output)
            value = output.read_text(encoding="utf-8")
            self.assertNotIn("user", value)
            self.assertNotIn("pass", value)
            self.assertNotIn("secret", value)

    def test_cli_human_diff_uses_real_line_breaks(self):
        from dte.cli import main
        from unittest.mock import patch
        from dte.models import Dependency, ScanResult
        old = ScanResult(".", "old", ["npm"], [], [], [], [], "now")
        new = ScanResult(".", "new", ["npm"], [], [], [], [], "now")
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / "diff.txt"
            with patch("dte.cli.scan_project", side_effect=[old, new]):
                self.assertEqual(main(["diff", "old", "new", "-o", str(output)]), 0)
            text = output.read_text(encoding="utf-8")
            self.assertIn("Dependency diff\nAdded:", text)
            self.assertNotIn("\\\\nAdded:", text)

    def test_registry_snapshot_rejects_invalid_timestamp(self):
        from dte.advisories import _valid_registry_snapshot
        snapshot = {
            "url": "https://registry.npmjs.org/alpha",
            "maintainers": [],
            "release_times": [],
            "latest_version": "1.0.0",
            "fetched_at": "not-a-timestamp",
        }
        self.assertFalse(_valid_registry_snapshot(snapshot, snapshot["url"]))

    def test_registry_snapshot_rejects_overlarge_fields(self):
        from dte.advisories import _valid_registry_snapshot
        snapshot = {
            "url": "https://registry.npmjs.org/alpha",
            "maintainers": ["m"] * 501,
            "release_times": [],
            "latest_version": "1.0.0",
            "fetched_at": "2026-01-01T00:00:00+00:00",
        }
        self.assertFalse(_valid_registry_snapshot(snapshot, snapshot["url"]))

    def test_registry_endpoint_builder_rejects_custom_npm_registry(self):
        from dte.advisories import _official_registry_url
        dep = Dependency("npm", "alpha", "1.0.0", registry="https://mirror.example/")
        self.assertIsNone(_official_registry_url(dep))

    def test_registry_endpoint_builder_accepts_official_npm_registry(self):
        from dte.advisories import _official_registry_url
        dep = Dependency("npm", "alpha", "1.0.0", registry="https://registry.npmjs.org/")
        self.assertEqual(_official_registry_url(dep), "https://registry.npmjs.org/alpha")

    def test_registry_endpoint_builder_rejects_http_pypi(self):
        from dte.advisories import _official_registry_url
        dep = Dependency("PyPI", "alpha", "1.0.0", registry="http://pypi.org/")
        self.assertIsNone(_official_registry_url(dep))

    def test_compare_projects_redacts_source_credentials(self):
        from dte.engine import compare_projects
        old_dep = Dependency("npm", "alpha", "1.0.0", source="https://old:pass@example.org/a")
        new_dep = Dependency("npm", "alpha", "1.0.0", source="https://new:secret@example.org/a")
        old = ScanResult(".", "app", ["npm"], [old_dep], [], [], [], "old")
        new = ScanResult(".", "app", ["npm"], [new_dep], [], [], [], "new")
        rendered = json.dumps(compare_projects(old, new))
        self.assertNotIn("pass", rendered)
        self.assertNotIn("secret", rendered)
        self.assertNotIn("old:", rendered)
        self.assertNotIn("new:", rendered)

    def test_policy_file_symlink_read_is_explicit(self):
        if not hasattr(os, "symlink"):
            self.skipTest("symlinks unavailable")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            target = root / "real.toml"
            target.write_text("version = 1\n", encoding="utf-8")
            link = root / "policy.toml"
            link.symlink_to(target)
            self.assertEqual(load_policy(link)["version"], 1)

    def test_semver_build_metadata_does_not_change_precedence(self):
        self.assertFalse(Version("1.2.3+one") < Version("1.2.3+two"))
        self.assertFalse(Version("1.2.3+two") < Version("1.2.3+one"))

    def test_semver_numeric_prerelease_is_not_lexicographic(self):
        self.assertTrue(Version("1.0.0-alpha.2") < Version("1.0.0-alpha.10"))

    def test_pypi_underscore_and_dot_names_normalize_equally(self):
        from dte.advisories import malicious_matches
        dep = Dependency("PyPI", "my.package", "1.0.0")
        records = [{"ecosystem": "PyPI", "name": "my_package", "evidence": "known malicious fixture"}]
        self.assertIn(dep.id, malicious_matches([dep], records))

    def test_offline_osv_pypi_names_use_pep503_normalization(self):
        from dte.advisories import match_offline_advisories
        dep = Dependency("PyPI", "my-package", "1.2.3")
        record = {
            "id": "OSV-PYPI-NAME",
            "affected": [{
                "package": {"ecosystem": "PyPI", "name": "my_package"},
                "versions": ["1.2.3"],
            }],
        }
        matches = match_offline_advisories([dep], [record])
        self.assertIn(dep.id, matches)

    def test_malicious_exact_versions_and_ranges_are_union_selectors(self):
        from dte.advisories import malicious_matches
        dep = Dependency("npm", "alpha", "1.5.0")
        records = [{
            "ecosystem": "npm", "name": "alpha", "evidence": "union fixture",
            "versions": ["2.0.0"], "ranges": [">=1.0.0,<2.0.0"],
        }]
        self.assertIn(dep.id, malicious_matches([dep], records))


if __name__ == "__main__":
    unittest.main()
