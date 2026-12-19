import unittest
from dte.versioning import version_satisfies, osv_range_matches
from dte.advisories import _cvss3_vector_score


class VersionRangeTests(unittest.TestCase):
    def test_npm_caret_and_tilde(self):
        self.assertTrue(version_satisfies("1.8.0", "^1.2.0", "npm"))
        self.assertFalse(version_satisfies("2.0.0", "^1.2.0", "npm"))
        self.assertTrue(version_satisfies("1.2.9", "~1.2.0", "npm"))
        self.assertFalse(version_satisfies("1.3.0", "~1.2.0", "npm"))

    def test_python_comparator_range(self):
        self.assertTrue(version_satisfies("2.5.1", ">=2.0,<3.0", "PyPI"))
        self.assertFalse(version_satisfies("3.0.0", ">=2.0,<3.0", "PyPI"))
        self.assertTrue(version_satisfies("1.2.3", "==1.2.3", "PyPI"))

    def test_osv_fixed_boundary(self):
        affected = {"ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "2.0.0"}]}]}
        self.assertTrue(osv_range_matches("1.5.0", affected, "npm"))
        self.assertFalse(osv_range_matches("2.0.0", affected, "npm"))

    def test_cvss_v31_vector_calculates_base_score(self):
        self.assertEqual(_cvss3_vector_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertIsNone(_cvss3_vector_score("CVSS:4.0/AV:N"))

    def test_unknown_range_does_not_guess(self):
        self.assertFalse(version_satisfies("1.0.0", "branch-main", "npm"))


if __name__ == "__main__": unittest.main()
