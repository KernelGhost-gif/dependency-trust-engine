import tempfile
import unittest
from pathlib import Path
from dte.adapters.cargo import CargoAdapter
from dte.adapters.npm import NpmAdapter
from dte.adapters.pnpm import PnpmAdapter
from dte.adapters.python import PythonAdapter
from dte.adapters.yarn import YarnAdapter

FIXTURES = Path(__file__).parents[1] / "fixtures"


class AdapterTests(unittest.TestCase):
    def test_npm_direct_transitive_and_integrity(self):
        parsed = NpmAdapter().parse(FIXTURES / "benign")
        self.assertEqual(len(parsed.dependencies), 2)
        direct = next(d for d in parsed.dependencies if d.name == "is-number")
        transitive = next(d for d in parsed.dependencies if d.name == "safe-sub")
        self.assertTrue(direct.direct)
        self.assertFalse(transitive.direct)
        self.assertTrue(any(e.source == direct.id and e.target == transitive.id for e in parsed.edges))
        self.assertTrue(direct.integrity)

    def test_cargo_lock_edges(self):
        parsed = CargoAdapter().parse(FIXTURES / "benign")
        self.assertEqual({d.name for d in parsed.dependencies}, {"serde", "serde_json"})
        self.assertTrue(next(d for d in parsed.dependencies if d.name == "serde_json").direct)
        self.assertTrue(any(e.source.startswith("serde_json") is False and e.target for e in parsed.edges))

    def test_poetry_graph(self):
        parsed = PythonAdapter().parse(FIXTURES / "benign")
        self.assertEqual({d.name for d in parsed.dependencies}, {"requests", "urllib3"})
        self.assertTrue(next(d for d in parsed.dependencies if d.name == "requests").direct)
        self.assertTrue(any(e.target == next(d for d in parsed.dependencies if d.name == "urllib3").id and e.source == next(d for d in parsed.dependencies if d.name == "requests").id for e in parsed.edges))

    def test_requirements_parse(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            (path / "requirements.txt").write_text("alpha==1.2.3\nbeta>=2,<3\n")
            parsed = PythonAdapter().parse(path)
            self.assertEqual(len(parsed.dependencies), 2)
            self.assertEqual(next(d for d in parsed.dependencies if d.name == "alpha").version, "1.2.3")
            self.assertEqual(next(d for d in parsed.dependencies if d.name == "beta").version, "unknown")

    def test_pnpm_basic_importer(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            (path / "package.json").write_text('{"name":"pnpm-fixture","dependencies":{"alpha":"^1.0.0"}}')
            (path / "pnpm-lock.yaml").write_text('''lockfileVersion: '6.0'\nimporters:\n  .:\n    dependencies:\n      alpha:\n        specifier: ^1.0.0\n        version: 1.2.0\npackages:\n  /alpha@1.2.0:\n    resolution:\n      integrity: sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\n    dependencies:\n      beta: 2.0.0\n  /beta@2.0.0:\n    resolution:\n      integrity: sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\n''')
            parsed = PnpmAdapter().parse(path)
            self.assertEqual({d.name for d in parsed.dependencies}, {"alpha", "beta"})
            self.assertTrue(next(d for d in parsed.dependencies if d.name == "alpha").direct)

    def test_yarn_v1(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            (path / "package.json").write_text('{"name":"yarn-fixture","dependencies":{"alpha":"^1.0.0"}}')
            (path / "yarn.lock").write_text('''alpha@^1.0.0:\n  version "1.2.0"\n  resolved "https://registry.yarnpkg.com/alpha/-/alpha-1.2.0.tgz#abc"\n  integrity sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\n  dependencies:\n    beta "^2.0.0"\n\nbeta@^2.0.0:\n  version "2.1.0"\n''')
            parsed = YarnAdapter().parse(path)
            self.assertEqual({d.name for d in parsed.dependencies}, {"alpha", "beta"})
            self.assertTrue(next(d for d in parsed.dependencies if d.name == "alpha").direct)

    def test_cargo_manifest_without_lock_is_direct_only(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "Cargo.toml").write_text('''[package]
name = "manifest-only"
version = "0.1.0"
[dependencies]
serde = "1.0"
custom = { package = "real-name", version = "^2", git = "https://example.org/repo.git", rev = "0123456789abcdef0123456789abcdef01234567" }
''')
            parsed = CargoAdapter().parse(root)
            self.assertEqual({d.name for d in parsed.dependencies}, {"serde", "real-name"})
            git_dep = next(d for d in parsed.dependencies if d.name == "real-name")
            self.assertTrue(git_dep.direct)
            self.assertEqual(git_dep.git_commit, "0123456789abcdef0123456789abcdef01234567")
            self.assertTrue(any("without Cargo.lock" in warning for warning in parsed.warnings))

    def test_npm_manifest_without_lock_is_unresolved_direct(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "package.json").write_text('{"name":"manifest-only","dependencies":{"alpha":"^1.0.0","beta":"git+https://example.org/beta.git#0123456789abcdef0123456789abcdef01234567"}}')
            parsed = NpmAdapter().parse(root)
            self.assertEqual({d.name for d in parsed.dependencies}, {"alpha", "beta"})
            self.assertTrue(all(d.direct for d in parsed.dependencies))
            self.assertTrue(any(d.git_commit for d in parsed.dependencies))

    def test_yarn_modern_metadata_and_resolution(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            (path / "package.json").write_text('{"name":"yarn-berry-fixture","dependencies":{"@scope/alpha":"^1.0.0"}}')
            yarn = """__metadata:
  version: 6
  cacheKey: 8
"@scope/alpha@npm:^1.0.0":
  version: 1.2.0
  resolution: "@scope/alpha@npm:1.2.0"
  checksum: 10c0/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
  dependencies:
    beta: npm:^2.0.0
"beta@npm:^2.0.0":
  version: 2.1.0
  resolution: beta@npm:2.1.0
  checksum: 10c0/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
"""
            (path / "yarn.lock").write_text(yarn)
            parsed = YarnAdapter().parse(path)
            self.assertEqual({d.name for d in parsed.dependencies}, {"@scope/alpha", "beta"})
            self.assertTrue(next(d for d in parsed.dependencies if d.name == "@scope/alpha").direct)

    def test_pnpm_v9_snapshots_edges(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            (path / "package.json").write_text('{"name":"pnpm-v9","dependencies":{"alpha":"^1.0.0"}}')
            pnpm = """lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      alpha:
        specifier: ^1.0.0
        version: 1.2.0
packages:
  alpha@1.2.0:
    resolution:
      integrity: sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==
  beta@2.0.0:
    resolution:
      integrity: sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==
snapshots:
  alpha@1.2.0:
    dependencies:
      beta: 2.0.0
  beta@2.0.0: {}
"""
            (path / "pnpm-lock.yaml").write_text(pnpm)
            parsed = PnpmAdapter().parse(path)
            alpha = next(d for d in parsed.dependencies if d.name == "alpha")
            beta = next(d for d in parsed.dependencies if d.name == "beta")
            self.assertTrue(alpha.direct)
            self.assertTrue(any(e.source == alpha.id and e.target == beta.id for e in parsed.edges))


if __name__ == "__main__": unittest.main()
