#!/usr/bin/env python3
"""Per-suite and total test counts for ./nexaops test.

    python3 tools/suite_totals.py <index-file>

The index file has one line per suite: `<name>|<log file>|<exit code>`. Each log is the full output of a
pytest run (`-q`, with `-rs` so skip reasons are listed) or of `python3 -m unittest -v`. A suite whose log has
no result line, or whose exit code is non-zero without any failed test, counts as one failure, so a crashed
suite can never look green. Skipped tests are listed by name with their reason.

Platform tests are the exception: a test marked for another platform (for example `windows`) is deselected at
collection time and its suite prints a `PLATFORM-DESELECTED <test> | <reason> | <how to run it>` line. Those
tests are not counted at all (they cannot run on this host) and are listed on their own "Not run on this
platform" lines. Any other deselection counts as skipped.

Exit status: 0 only when nothing failed and nothing was skipped.
"""
from __future__ import annotations

import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

PYTEST_RESULT = re.compile(r"\b(\d+) (passed|failed|skipped|errors?|xfailed|xpassed|deselected)\b")
PYTEST_TAIL = re.compile(r"\bin \d+(?:\.\d+)?s\b")
PYTEST_SKIP = re.compile(r"^SKIPPED \[\d+\] (.+)$")
PLATFORM_LINE = re.compile(r"^PLATFORM-DESELECTED (\S+) \| (.+?) \| (?:to run it: )?(.+)$")
UNITTEST_RAN = re.compile(r"^Ran (\d+) tests? in ")
UNITTEST_END = re.compile(r"^(OK|FAILED)(?: \((.*)\))?\s*$")
UNITTEST_SKIP = re.compile(r"^(\S+) \(([^)]+)\)(?: \.\.\.)? skipped (.*)$")


@dataclass
class Result:
    name: str
    passed: int = 0
    failed: int = 0
    skipped: int = 0
    found: bool = False
    skips: list[str] = field(default_factory=list)
    platform: list[tuple[str, str, str]] = field(default_factory=list)
    note: str = ""


def parse_pytest(text: str, result: Result) -> None:
    deselected = 0
    for line in text.splitlines():
        platform = PLATFORM_LINE.match(line.strip())
        if platform:
            result.platform.append(platform.groups())
            continue
        stripped = line.strip().strip("=").strip()
        if PYTEST_TAIL.search(stripped) and PYTEST_RESULT.search(stripped):
            counts = {kind: int(n) for n, kind in PYTEST_RESULT.findall(stripped)}
            result.passed = counts.get("passed", 0)
            result.failed = counts.get("failed", 0) + counts.get("error", 0) + counts.get("errors", 0) \
                + counts.get("xpassed", 0)
            result.skipped = counts.get("skipped", 0) + counts.get("xfailed", 0)
            deselected = counts.get("deselected", 0)
            result.found = True
        match = PYTEST_SKIP.match(line.strip())
        if match:
            result.skips.append(match.group(1))
    # Deselected for another platform: named, not counted. Any other deselection counts as skipped.
    unexplained = deselected - len(result.platform)
    if unexplained > 0:
        result.skipped += unexplained
        result.skips.append(f"{unexplained} test(s) deselected without a platform reason")
    elif unexplained < 0:
        result.failed += 1
        result.note = "platform-deselected tests reported but not deselected"


def parse_unittest(text: str, result: Result) -> None:
    ran = None
    for line in text.splitlines():
        match = UNITTEST_RAN.match(line.strip())
        if match:
            ran = int(match.group(1))
        match = UNITTEST_SKIP.match(line.strip())
        if match:
            result.skips.append(f"{match.group(2)}.{match.group(1)}: {match.group(3)}")
        match = UNITTEST_END.match(line.strip())
        if match and ran is not None:
            details = dict(part.strip().split("=", 1) for part in (match.group(2) or "").split(",") if "=" in part)
            failed = int(details.get("failures", 0)) + int(details.get("errors", 0)) \
                + int(details.get("unexpected successes", 0))
            skipped = int(details.get("skipped", 0)) + int(details.get("expected failures", 0))
            result.passed, result.failed, result.skipped = ran - failed - skipped, failed, skipped
            result.found = True


def summarise(name: str, log: Path, exit_code: int) -> Result:
    result = Result(name)
    text = log.read_text(errors="replace") if log.is_file() else ""
    if UNITTEST_RAN.search(text) or re.search(r"^Ran \d+ tests? in ", text, re.M):
        parse_unittest(text, result)
    else:
        parse_pytest(text, result)
    if not result.found:
        result.failed += 1
        result.note = f"no test result found (exit code {exit_code})"
    elif exit_code != 0 and result.failed == 0:
        result.failed += 1
        result.note = f"suite exited with code {exit_code}"
    return result


def main(index: Path) -> int:
    results = []
    for line in index.read_text().splitlines():
        if line.strip():
            name, log, code = line.rsplit("|", 2)
            results.append(summarise(name, Path(log), int(code)))
    width = max(len(r.name) for r in results) if results else 10
    print("\n== Summary")
    for r in results:
        note = f"   ({r.note})" if r.note else ""
        print(f"  {r.name:<{width}}  {r.passed} passed, {r.failed} failed, {r.skipped} skipped{note}")
    skipped = [(r.name, s) for r in results for s in r.skips]
    if skipped:
        print("\n  Skipped tests (not run on this machine):")
        for name, reason in skipped:
            print(f"    [{name}] {reason}")
    platform = [(r.name, *item) for r in results for item in r.platform]
    if platform:
        print()
        for suite, test, reason, how in platform:
            print(f"Not run on this platform: {test} [{suite}]: {reason}. To run it: {how}")
    total_p = sum(r.passed for r in results)
    total_f = sum(r.failed for r in results)
    total_s = sum(r.skipped for r in results)
    print(f"\nTOTAL: {total_p} passed, {total_f} failed, {total_s} skipped")
    return 0 if total_f == 0 and total_s == 0 else 1


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    sys.exit(main(Path(sys.argv[1])))
