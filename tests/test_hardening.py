from __future__ import annotations

import base64
import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path

from dte.adapters.base import resolve_project_file, strict_json_loads
from dte.adapters.npm import NpmAdapter
from dte.adapters.python import PythonAdapter
from dte.advisories import load_osv_database
from dte.cache import JsonCache
from dte.cli import _emit, build_parser, main
from dte.engine import _validate_edges, scan_project
from dte.models import Dependency, Edge


class HardeningTests(unittest.TestCase):
    def test_project_symlink_cannot_escape_scan_root(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "project"
            root.mkdir()
            outside = Path(temp) / "outside-lock.json"
            outside.write_text('{"lockfileVersion":3,"packages":{}}', encoding="utf-8")
            (root / "package-lock.json").symlink_to(outside)
            with self.assertRaisesRegex(ValueError, "outside the project root"):
                NpmAdapter().parse(root)

    def test_requirements_includes_are_recursive_bounded_and_cycle_safe(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "nested").mkdir()
            (root / "requirements.txt").write_text(
                "-r nested/base.txt\nalpha==1.0.0\nalpha==1.0.0\n",
                encoding="utf-8",
            )
            (root / "nested" / "base.txt").write_text(
                "beta>=2.0\n-r ../requirements.txt\n-r deep.txt\n",
                encoding="utf-8",
            )
            (root / "nested" / "deep.txt").write_text("gamma==3.0.0\n", encoding="utf-8")
            parsed = PythonAdapter().parse(root)
            self.assertEqual({d.name for d in parsed.dependencies}, {"alpha", "beta", "gamma"})
            self.assertEqual(len(parsed.dependencies), 3)
            self.assertTrue(any("cycle detected" in warning for warning in parsed.warnings))
            self.assertTrue(any("Duplicate requirement alpha" in warning for warning in parsed.warnings))
            self.assertIn("nested/deep.txt", parsed.files)

    def test_requirements_include_outside_project_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "project"
            root.mkdir()
            outside = Path(temp) / "outside.txt"
            outside.write_text("secret-package==9.9.9\n", encoding="utf-8")
            (root / "requirements.txt").write_text(f"-r {outside}\n", encoding="utf-8")
            parsed = PythonAdapter().parse(root)
            self.assertEqual(parsed.dependencies, [])
            self.assertTrue(any("Rejected requirements input" in warning for warning in parsed.warnings))

    def test_requirements_file_count_limit_is_enforced(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            files = []
            for index in range(129):
                name = f"part-{index}.txt"
                (root / name).write_text(f"pkg-{index}==1.0.0\n", encoding="utf-8")
                files.append(f"-r {name}")
            (root / "requirements.txt").write_text("\n".join(files), encoding="utf-8")
            parsed = PythonAdapter().parse(root)
            self.assertTrue(any("file count exceeds 128" in warning for warning in parsed.warnings))
            self.assertLessEqual(len(parsed.files), 128)

    def test_strict_json_rejects_duplicate_keys_and_non_finite_numbers(self):
        with self.assertRaisesRegex(ValueError, "duplicate JSON object key"):
            strict_json_loads('{"name":"safe","name":"overridden"}')
        for value in ('{"value":NaN}', '{"value":Infinity}', '{"value":-Infinity}'):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "non-standard JSON"):
                strict_json_loads(value)

    def test_offline_advisory_feed_rejects_duplicate_json_keys(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "osv.json"
            path.write_text('{"vulns":[],"vulns":[]}', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "duplicate JSON object key"):
                load_osv_database(path)

    def test_http_spoofed_default_npm_registry_is_flagged(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "package.json").write_text(
                '{"name":"registry-check","dependencies":{"tiny":"1.0.0"}}',
                encoding="utf-8",
            )
            digest = base64.b64encode(hashlib.sha512(b"artifact").digest()).decode("ascii")
            lock = {
                "name": "registry-check",
                "lockfileVersion": 3,
                "packages": {
                    "": {"dependencies": {"tiny": "1.0.0"}},
                    "node_modules/tiny": {
                        "version": "1.0.0",
                        "resolved": "http://registry.npmjs.org/tiny/-/tiny-1.0.0.tgz",
                        "integrity": "sha512-" + digest,
                    },
                },
            }
            (root / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
            result = scan_project(root)
            self.assertTrue(any(e.kind == "non_default_registry" for e in result.evidence))

    def test_cache_refuses_symlink_reads_and_atomically_replaces_link(self):
        with tempfile.TemporaryDirectory() as temp:
            cache = JsonCache(Path(temp) / "cache")
            path = cache._path("osv", "package-key")
            path.parent.mkdir(parents=True)
            target = Path(temp) / "outside.json"
            target.write_text('{"outside":true}', encoding="utf-8")
            path.symlink_to(target)
            self.assertIsNone(cache.get("osv", "package-key"))
            self.assertTrue(cache.warnings)
            cache.set("osv", "package-key", {"safe": True})
            self.assertTrue(path.is_file())
            self.assertFalse(path.is_symlink())
            self.assertEqual(json.loads(path.read_text(encoding="utf-8")), {"safe": True})
            self.assertEqual(target.read_text(encoding="utf-8"), '{"outside":true}')
            if os.name == "posix":
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_cache_namespace_is_validated(self):
        cache = JsonCache(".")
        with self.assertRaisesRegex(ValueError, "cache namespace"):
            cache.get("../outside", "key")

    def test_graph_drops_dangling_self_and_duplicate_edges(self):
        dependency = Dependency("npm", "alpha", "1.0.0")
        edges = [
            Edge("root:app", dependency.id),
            Edge("root:app", dependency.id),
            Edge("unknown-parent", dependency.id),
            Edge(dependency.id, "missing-target"),
            Edge(dependency.id, dependency.id),
        ]
        warnings = []
        valid = _validate_edges("app", [dependency], edges, warnings)
        self.assertEqual(len(valid), 1)
        self.assertTrue(any("duplicate" in warning.lower() for warning in warnings))
        self.assertTrue(any("unknown source" in warning.lower() for warning in warnings))
        self.assertTrue(any("unknown target" in warning.lower() for warning in warnings))
        self.assertTrue(any("self-referential" in warning.lower() for warning in warnings))

    def test_cli_inspect_and_diff_expose_intelligence_controls(self):
        parser = build_parser()
        inspect = parser.parse_args([
            "inspect", "tiny", "--project", ".", "--online", "--registry-intel",
            "--artifact-dir", "artifacts", "--advisories", "osv.json",
            "--malicious-intel", "feed.json", "--format", "json", "-o", "inspect.json",
        ])
        self.assertTrue(inspect.registry_intel)
        self.assertEqual(inspect.artifact_dir, "artifacts")
        diff = parser.parse_args([
            "diff", "old", "new", "--online", "--registry-intel",
            "--artifact-dir", "artifacts", "--malicious-intel", "feed.json",
        ])
        self.assertTrue(diff.online)
        self.assertTrue(diff.registry_intel)
        self.assertEqual(diff.malicious_intel, "feed.json")

    def test_cli_inspect_and_human_scan_write_reports(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "project"
            root.mkdir()
            (root / "package.json").write_text(
                '{"name":"cli-fixture","dependencies":{"tiny":"1.0.0"}}',
                encoding="utf-8",
            )
            inspect_out = Path(temp) / "inspect.json"
            self.assertEqual(main([
                "inspect", "tiny", "--project", str(root), "-o", str(inspect_out),
            ]), 0)
            self.assertEqual(json.loads(inspect_out.read_text(encoding="utf-8"))["packages"][0]["name"], "tiny")
            scan_out = Path(temp) / "human.txt"
            self.assertEqual(main(["scan", str(root), "-o", str(scan_out)]), 0)
            self.assertIn("Dependency Trust Engine", scan_out.read_text(encoding="utf-8"))

    def test_emit_replaces_output_symlink_without_touching_target(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            target = root / "target.json"
            target.write_text('{"preserve":true}', encoding="utf-8")
            output = root / "report.json"
            output.symlink_to(target)
            _emit({"result": "ok"}, output)
            self.assertFalse(output.is_symlink())
            self.assertEqual(json.loads(output.read_text(encoding="utf-8")), {"result": "ok"})
            self.assertEqual(target.read_text(encoding="utf-8"), '{"preserve":true}')


if __name__ == "__main__":
    unittest.main()
