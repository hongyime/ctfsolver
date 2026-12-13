"""Assert collected/test/skip accounting from a JUnit XML report (Spec 10).

Usage:
    uv run python scripts/check_test_accounting.py test-results.xml [--min-tests 700] [--max-skipped 25]
"""

from __future__ import annotations

import argparse
import sys
import xml.etree.ElementTree as ET


def parse_report(path: str) -> dict:
    tree = ET.parse(path)
    tests = failures = errors = skipped = 0
    skipped_cases: list[str] = []
    for suite in tree.getroot().iter("testsuite"):
        tests += int(suite.get("tests", 0))
        failures += int(suite.get("failures", 0))
        errors += int(suite.get("errors", 0))
        skipped += int(suite.get("skipped", 0))
    for case in tree.getroot().iter("testcase"):
        skipped_el = case.find("skipped")
        if skipped_el is not None:
            message = (skipped_el.get("message") or "").splitlines()[0] if skipped_el.get("message") else ""
            skipped_cases.append(f"{case.get('classname')}::{case.get('name')} ({message})")
    return {
        "tests": tests,
        "failures": failures,
        "errors": errors,
        "skipped": skipped,
        "skipped_cases": skipped_cases,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check JUnit test accounting floors.")
    parser.add_argument("junit_xml")
    parser.add_argument("--min-tests", type=int, default=700)
    parser.add_argument("--max-skipped", type=int, default=25)
    args = parser.parse_args(argv)

    report = parse_report(args.junit_xml)
    print(
        f"tests={report['tests']} failures={report['failures']} "
        f"errors={report['errors']} skipped={report['skipped']}"
    )
    for case in report["skipped_cases"]:
        print(f"SKIP {case}")

    failed = False
    if report["tests"] < args.min_tests:
        print(f"FAIL: collected {report['tests']} < floor {args.min_tests}")
        failed = True
    if report["failures"] or report["errors"]:
        print("FAIL: failures/errors present in report")
        failed = True
    if report["skipped"] > args.max_skipped:
        print(f"FAIL: skipped {report['skipped']} > ceiling {args.max_skipped}")
        failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
