"""Tests for tools/suite_totals.py: the per-suite counts and the TOTAL line of ./nexaops test."""
from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

APP = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(APP / "tools"))

import suite_totals  # noqa: E402

PYTEST_GREEN = "....\n99 passed in 14.23s\n"
PYTEST_SKIPS = ("..s\n=========================== short test summary info ============================\n"
                "SKIPPED [1] tests/test_lab_windows.py:14: requires a Windows container\n"
                "99 passed, 1 skipped in 14.2s\n")
PYTEST_FAIL = "F.\nFAILED tests/test_x.py::test_y - AssertionError\n1 failed, 1 passed, 1 error in 0.5s\n"
PYTEST_E2E = "==================== 53 passed in 39.98s ====================\n"
UNITTEST_GREEN = "test_a (t.T.test_a) ... ok\n\n----------------------------------------------------------------------\nRan 11 tests in 0.333s\n\nOK\n"
UNITTEST_SKIP = ("test_lan (t.T.test_lan) ... skipped 'no LAN address'\n\n"
                 "----------------------------------------------------------------------\nRan 3 tests in 0.1s\n\nOK (skipped=1)\n")
UNITTEST_FAIL = "----------------------------------------------------------------------\nRan 4 tests in 0.1s\n\nFAILED (failures=1, errors=1)\n"


class SummaryTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="nexaops-summary-"))

    def result(self, text: str, code: int = 0):
        log = self.dir / "suite.log"
        log.write_text(text)
        return suite_totals.summarise("suite", log, code)

    def test_pytest_counts(self):
        r = self.result(PYTEST_GREEN)
        self.assertEqual((r.passed, r.failed, r.skipped), (99, 0, 0))
        r = self.result(PYTEST_E2E)
        self.assertEqual((r.passed, r.failed, r.skipped), (53, 0, 0))

    def test_pytest_skips_are_counted_and_named(self):
        r = self.result(PYTEST_SKIPS, 0)
        self.assertEqual((r.passed, r.skipped), (99, 1))
        self.assertEqual(r.skips, ["tests/test_lab_windows.py:14: requires a Windows container"])

    def test_pytest_failures_and_errors_count_as_failed(self):
        r = self.result(PYTEST_FAIL, 1)
        self.assertEqual((r.passed, r.failed), (1, 2))

    def test_unittest_counts(self):
        self.assertEqual(self._counts(UNITTEST_GREEN), (11, 0, 0))
        r = self.result(UNITTEST_SKIP)
        self.assertEqual((r.passed, r.failed, r.skipped), (2, 0, 1))
        self.assertTrue(r.skips and "no LAN address" in r.skips[0])
        self.assertEqual(self._counts(UNITTEST_FAIL, 1), (2, 2, 0))

    def test_crashed_suite_is_never_green(self):
        r = self.result("Traceback (most recent call last):\nImportError: boom\n", 1)
        self.assertEqual(r.failed, 1)
        self.assertIn("no test result", r.note)
        r = self.result(PYTEST_GREEN, 3)
        self.assertEqual(r.failed, 1)

    def test_total_line_and_exit_status(self):
        index = self.dir / "index"
        green, skipping = self.dir / "a.log", self.dir / "b.log"
        green.write_text(PYTEST_GREEN)
        skipping.write_text(PYTEST_SKIPS)
        index.write_text(f"A|{green}|0\n")
        out = subprocess.run([sys.executable, str(APP / "tools" / "suite_totals.py"), str(index)],
                             capture_output=True, text=True)
        self.assertEqual(out.returncode, 0)
        self.assertIn("TOTAL: 99 passed, 0 failed, 0 skipped", out.stdout)
        index.write_text(f"A|{green}|0\nB|{skipping}|0\n")
        out = subprocess.run([sys.executable, str(APP / "tools" / "suite_totals.py"), str(index)],
                             capture_output=True, text=True)
        self.assertEqual(out.returncode, 1, "a skipped test must not count as fully green")
        self.assertIn("TOTAL: 198 passed, 0 failed, 1 skipped", out.stdout)
        self.assertIn("requires a Windows container", out.stdout)

    def test_platform_deselected_test_is_named_not_counted(self):
        platform_log = ("..\n"
                        "PLATFORM-DESELECTED services/agent/tests/test_lab_windows.py::test_ampersand_runs_whoami"
                        " | needs a Windows container | to run it: on Windows Server 2022 with Docker in Windows-containers mode\n"
                        "99 passed, 1 deselected in 14.2s\n")
        r = self.result(platform_log)
        self.assertEqual((r.passed, r.failed, r.skipped), (99, 0, 0))
        self.assertEqual(r.platform[0][0], "services/agent/tests/test_lab_windows.py::test_ampersand_runs_whoami")
        index, log = self.dir / "index", self.dir / "p.log"
        log.write_text(platform_log)
        index.write_text(f"Agent tests|{log}|0\n")
        out = subprocess.run([sys.executable, str(APP / "tools" / "suite_totals.py"), str(index)],
                             capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout)
        self.assertIn("Not run on this platform: services/agent/tests/test_lab_windows.py::test_ampersand_runs_whoami",
                      out.stdout)
        self.assertIn("needs a Windows container", out.stdout)
        self.assertIn("To run it: on Windows Server 2022", out.stdout)
        self.assertNotIn("to run it: to run it", out.stdout.lower())
        self.assertTrue(out.stdout.rstrip().endswith("TOTAL: 99 passed, 0 failed, 0 skipped"), out.stdout)
        # A deselection without a platform line is not explained, so it still counts as skipped.
        r = self.result("..\n99 passed, 1 deselected in 14.2s\n")
        self.assertEqual(r.skipped, 1)
        log.write_text("..\n99 passed, 1 deselected in 14.2s\n")
        out = subprocess.run([sys.executable, str(APP / "tools" / "suite_totals.py"), str(index)],
                             capture_output=True, text=True)
        self.assertEqual(out.returncode, 1)

    def _counts(self, text, code=0):
        r = self.result(text, code)
        return r.passed, r.failed, r.skipped


if __name__ == "__main__":
    unittest.main()
