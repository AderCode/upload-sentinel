"""Fail on any ZAP alert of medium risk or above that zap-rules.tsv does not ignore.

python3 tests/e2e/zap_check.py REPORT.json tests/e2e/zap-rules.tsv
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

MEDIUM = 2  # ZAP riskcode: 0 informational, 1 low, 2 medium, 3 high


def ignored_rules(path: Path) -> set[str]:
    """Rule ids marked IGNORE; every one must give its reason in the third column."""
    ids = set()
    for line in path.read_text().splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        rule, action, *reason = line.split("\t")
        if action == "IGNORE":
            if not reason or not reason[0].strip("() "):
                raise SystemExit(f"{rule}: give the reason for ignoring it")
            ids.add(rule)
    return ids


def main(report: str, rules: str) -> int:
    ignored = ignored_rules(Path(rules))
    data = json.loads(Path(report).read_text())
    if not data.get("site"):
        print("::error::the ZAP report names no site: the scan did not reach the service")
        return 1
    alerts = [a for site in data.get("site", []) for a in site.get("alerts", [])]
    failing = 0
    for alert in alerts:
        risk = int(alert["riskcode"])
        skip = alert["pluginid"] in ignored
        state = "ignored" if skip else ("FAIL" if risk >= MEDIUM else "ok")
        print(f"{state:<8} {alert['pluginid']:>6} risk {risk} {alert['name']} ({alert['count']})")
        if risk >= MEDIUM and not skip:
            failing += 1
            print(f"::error::ZAP {alert['pluginid']} {alert['name']}")
    print(f"{len(alerts)} alert type(s), {failing} at medium risk or above")
    return 1 if failing else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
