import unittest

import helpers  # noqa: F401  (sys.path)

from fleetvuln.cvss import cvss3_base
from fleetvuln.versions import compare, in_range

CASES = [
    ("dpkg", "1:9.2p1-2+deb12u3", "1:9.2p1-2+deb12u2", 1),
    ("dpkg", "1.0~rc1", "1.0", -1),
    ("dpkg", "2.36-9+deb12u4", "2.36-9+deb12u10", -1),
    ("dpkg", "1:1", "2", 1),
    ("dpkg", "3.0.13-0ubuntu3.18", "3.0.13-0ubuntu3.5", 1),
    ("dpkg", "7.0.0-44.44~24.04.1", "7.0.0-28.28~24.04.1", 1),
    ("rpm", "0:8.7p1-38.el9_4.1", "8.7p1-38.el9", 1),
    ("rpm", "1.0~rc1-1", "1.0-1", -1),
    ("rpm", "4.18.0-553.el8_10", "4.18.0-553.5.1.el8_10", -1),
    ("rpm", "2.17-326.el7_9.3", "2.17-326.el7_9", 1),
    ("rpm", "1.0^git1", "1.0", 1),
    ("rpm", "1:3.0.7-27.el9", "1:3.0.7-28.el9_4", -1),
    ("apk", "2.7.9-r0", "2.6.23-r1", 1),
    ("apk", "1.2.3_rc1-r0", "1.2.3-r0", -1),
    ("apk", "1.2.3_p1-r0", "1.2.3-r0", 1),
    ("apk", "3.0.15-r1", "3.0.15-r0", 1),
    ("generic", "1.1.1w", "1.1.1", 1),
    ("generic", "1.1.1w", "1.1.1k", 1),
    ("generic", "1.1.0l", "1.1.1", -1),
    ("generic", "9.2p1", "9.8", -1),
    ("generic", "9.8p1", "9.8", 1),
    ("generic", "3.0.0-rc1", "3.0.0", -1),
    ("generic", "1.0", "1.0.0", 0),
    ("generic", "v2.4.58", "2.4.9", 1),
    ("generic", "1.0.2k", "1.0.2zg", -1),
]


class TestVersions(unittest.TestCase):
    def test_compare(self):
        for scheme, a, b, want in CASES:
            with self.subTest(scheme=scheme, a=a, b=b):
                self.assertEqual(compare(scheme, a, b)[0], want)
                self.assertEqual(compare(scheme, b, a)[0], -want)

    def test_ranges(self):
        self.assertEqual(in_range("generic", "3.0.7", "3.0.0", "3.0.8"), (True, True))
        self.assertEqual(in_range("generic", "3.0.8", "3.0.0", "3.0.8")[0], False)
        self.assertEqual(in_range("generic", "9.8", "8.5", None, "9.8")[0], True)
        self.assertEqual(in_range("generic", "4.4", "4.4", None, None, introduced_exclusive=True)[0], False)
        self.assertEqual(in_range("dpkg", "1:9.2p1-2+deb12u2", "0", "1:9.2p1-2+deb12u3")[0], True)

    def test_cvss3(self):
        self.assertEqual(cvss3_base("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertEqual(cvss3_base("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"), 8.1)
        self.assertEqual(cvss3_base("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H"), 9.6)
        self.assertEqual(cvss3_base("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:N"), 0.0)


if __name__ == "__main__":
    unittest.main()
