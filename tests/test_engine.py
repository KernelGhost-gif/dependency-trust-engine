import base64
import hashlib
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from dte.engine import _compute_depths, scan_project, compare_projects
from dte.models import Dependency, Edge, ScanResult
from dte.policy import check_policy, load_policy

ROOT = Path(__file__).parents[1]
FIXTURES = ROOT / "fixtures"


class EngineTests(unittest.TestCase):
    def test_offline_advisory_and_transitive_graph(self):
        with patch("dte.advisories._https_json", side_effect=AssertionError("network access attempted")):
            result = scan_project(FIXTURES / "synthetic-risk", advisory_file=FIXTURES / "synthetic-risk/osv.json")
        self.assertEqual(len(result.dependencies), 1)
        self.assertTrue(any(e.kind == "vulnerability" and e.advisory_id == "GHSA-TEST-0000-0000" for e in result.evidence))
        self.assertFalse(result.online)

    def test_malformed_offline_osv_is_rejected_before_matching(self):
        with tempfile.TemporaryDirectory() as temp:
            feed = Path(temp) / "bad-osv.json"
            feed.write_text('{"vulns":[{"id":"GHSA-BAD","severity":["not-an-object"]}]}')
            with self.assertRaisesRegex(ValueError, "malformed OSV record"):
                scan_project(FIXTURES / "synthetic-risk", advisory_file=feed)

    def test_malicious_intelligence_is_evidence_not_claim(self):
        result = scan_project(FIXTURES / "synthetic-risk", malicious_intel_file=FIXTURES / "synthetic-risk/malicious-intel.json")
        finding = next(e for e in result.evidence if e.kind == "malicious_intel")
        self.assertIn("matches supplied", finding.title)
        self.assertIn("Synthetic fixture", finding.source)
        self.assertIn(result.risk_scores[finding.dependency_id]["trust_risk_band"], {"high", "critical"})

    def test_malformed_sri_and_lifecycle_script(self):
        result = scan_project(FIXTURES / "synthetic-risk")
        kinds = {e.kind for e in result.evidence}
        self.assertIn("invalid_integrity", kinds)
        self.assertIn("install_script", kinds)

    def test_false_positive_custom_registry_is_low_signal(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "package.json").write_text('{"name":"registry-fixture","dependencies":{"internal-lib":"1.0.0"}}')
            (root / "package-lock.json").write_text('''{"name":"registry-fixture","lockfileVersion":3,"packages":{"":{"dependencies":{"internal-lib":"1.0.0"}},"node_modules/internal-lib":{"version":"1.0.0","resolved":"https://packages.example.org/internal-lib.tgz","integrity":"sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}}}''')
            result = scan_project(root)
            self.assertTrue(any(e.kind == "non_default_registry" for e in result.evidence))
            score = next(iter(result.risk_scores.values()))["trust_risk_score"]
            self.assertLess(score, 20)
            self.assertFalse(any(e.kind == "malicious_intel" for e in result.evidence))

    def test_yarn_checksum_verification_detects_mismatch(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            project = root / "project"; project.mkdir()
            (project / "package.json").write_text('{"name":"yarn-checksum","dependencies":{"alpha":"1.0.0"}}')
            (project / "yarn.lock").write_text('''alpha@1.0.0:
  version "1.0.0"
  resolution "alpha@npm:1.0.0"
  checksum: 10c0/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
''')
            artifact_dir = root / "artifacts"
            artifact = artifact_dir / "npm" / "alpha" / "1.0.0.tgz"
            artifact.parent.mkdir(parents=True); artifact.write_bytes(b"not the locked package")
            result = scan_project(project, artifact_dir=artifact_dir)
            self.assertTrue(any(item.kind == "integrity_mismatch" for item in result.evidence))

    def test_artifact_integrity_verification_detects_mismatch(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); shutil.copytree(FIXTURES / "benign", root / "project")
            artifact_dir = root / "artifacts"
            path = artifact_dir / "npm" / "is-number" / "7.0.0.tgz"
            path.parent.mkdir(parents=True); path.write_bytes(b"different package bytes")
            # Replace the fixture's placeholder valid-length SHA512 with an actual digest for a different byte string.
            digest = base64.b64encode(hashlib.sha512(b"expected bytes").digest()).decode()
            lock = (root / "project" / "package-lock.json").read_text().replace("sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==", "sha512-" + digest)
            (root / "project" / "package-lock.json").write_text(lock)
            result = scan_project(root / "project", artifact_dir=artifact_dir)
            self.assertTrue(any(e.kind == "integrity_mismatch" for e in result.evidence))

    def test_policy_separates_vulnerability_and_trust(self):
        result = scan_project(FIXTURES / "synthetic-risk", advisory_file=FIXTURES / "synthetic-risk/osv.json")
        policy = load_policy(None)
        outcome = check_policy(result, policy)
        self.assertFalse(outcome["passed"])
        self.assertTrue(any(f["kind"] == "vulnerability" for f in outcome["failures"]))
        # The score object itself documents exclusion of vulnerability findings.
        score = next(iter(result.risk_scores.values()))
        self.assertNotIn("vulnerability", score["signals"])

    def test_yarn_lock_preferred_over_package_json_fallback(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "package.json").write_text('{"name":"yarn-priority","dependencies":{"alpha":"^1.0.0"}}')
            (root / "yarn.lock").write_text('''alpha@^1.0.0:
  version "1.2.0"
  resolved "https://registry.yarnpkg.com/alpha/-/alpha-1.2.0.tgz"
  integrity sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==
''')
            result = scan_project(root)
            self.assertEqual(result.adapters, ["yarn-lock"])
            self.assertEqual(len(result.dependencies), 1)
            self.assertEqual(result.dependencies[0].version, "1.2.0")

    def test_multi_ecosystem_scan_joins_roots(self):
        result = scan_project(FIXTURES / "benign")
        self.assertEqual(set(result.ecosystems), {"npm", "cargo", "PyPI"})
        direct = [d for d in result.dependencies if d.direct]
        self.assertTrue(direct)
        self.assertTrue(all(d.depth == 1 for d in direct))
        self.assertTrue(any(not d.direct and d.depth == 2 for d in result.dependencies))

    def test_large_graph_depth_benchmark_shape(self):
        count = 10000
        deps = [Dependency("npm", f"pkg-{i}", "1.0.0") for i in range(count)]
        edges = [Edge("root:bench", deps[0].id)] + [Edge(deps[i - 1].id, deps[i].id) for i in range(1, count)]
        _compute_depths("bench", deps, edges)
        self.assertEqual(deps[-1].depth, count)
        self.assertEqual(deps[0].depth, 1)

    def test_malformed_lockfile_is_reported_safely(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); (root / "package-lock.json").write_text("{not-json")
            with self.assertRaises(ValueError): scan_project(root)

    def test_diff_reports_source_changes_and_parallel_versions(self):
        old_dep = Dependency("npm", "pkg", "1.0.0", source="https://registry.npmjs.org/pkg.tgz")
        old_extra = Dependency("npm", "pkg", "2.0.0", source="https://registry.npmjs.org/pkg-v2.tgz")
        new_dep = Dependency("npm", "pkg", "1.0.0", source="https://mirror.example/pkg.tgz")
        new_extra = Dependency("npm", "pkg", "2.0.0", source="https://registry.npmjs.org/pkg-v2.tgz")
        old = ScanResult("old", "app", ["npm"], [old_dep, old_extra], [], [], [], "now")
        new = ScanResult("new", "app", ["npm"], [new_dep, new_extra], [], [], [], "now")
        diff = compare_projects(old, new)
        self.assertEqual(diff["summary"]["source_changes"], 1)
        self.assertEqual(diff["summary"]["added"], 0)
        self.assertEqual(diff["summary"]["removed"], 0)


if __name__ == "__main__": unittest.main()
