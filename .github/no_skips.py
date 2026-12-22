"""Fails when a test run skipped a test (#71).

A missing package, such as PyGObject, dbus-daemon or impacket, only shows as "skipped" in pytest's
summary. In CI every package is there, so a skip means something is missing.

Usage: python3 .github/no_skips.py report.xml (pytest's --junitxml file).
"""

import sys
import xml.etree.ElementTree as ElementTree


def main(path: str) -> int:
    skipped = []
    total = 0
    for case in ElementTree.parse(path).getroot().iter("testcase"):
        total += 1
        skip = case.find("skipped")
        if skip is not None:
            skipped.append(f"{case.get('classname')}.{case.get('name')}: {skip.get('message', '')}")
    if total == 0:
        print("no tests ran")
        return 1
    for line in skipped:
        print(f"skipped: {line}")
    print(f"{total} tests, {len(skipped)} skipped")
    return 1 if skipped else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
