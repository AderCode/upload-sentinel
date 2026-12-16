"""Upload the fixtures to a running service with curl and compare its answers with cases.json.

    python3 tests/e2e/check_service.py --run default --url http://127.0.0.1:8080
    E2E_API_KEY=... python3 tests/e2e/check_service.py --run keyed --url http://127.0.0.1:8081

Standard library and curl only, so it runs on a bare CI runner. Exits 1 on any mismatch.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import fixtures

HERE = Path(__file__).resolve().parent


def curl_args(case: dict, workdir: Path, url: str, key: str) -> list[str]:
    args = ["curl", "-sS", "--max-time", "60", "-o", str(workdir / "out.json")]
    args += ["-w", "%{http_code}", "-H", "Expect:"]
    auth = case.get("auth", "none")
    if auth == "key":
        args += ["-H", f"X-API-Key: {key}"]
    elif auth == "bearer":
        args += ["-H", f"Authorization: Bearer {key}"]
    elif auth == "wrong":
        args += ["-H", f"X-API-Key: wrong-{key}"]
    if "form" in case:
        args += ["--form-string", f"file={case['form']}"]
    elif case["fixture"].endswith(".body"):
        args += ["-H", f"Content-Type: multipart/form-data; boundary={fixtures.BOUNDARY}"]
        args += ["--data-binary", f"@{workdir / case['fixture']}"]
    else:
        name, ctype = case["name"], case["type"]
        if any(c in name for c in ';",\\') or any(c in ctype for c in ";,"):
            raise ValueError(f"{case['id']}: name or type needs curl quoting this script lacks")
        args += ["-F", f'file=@{workdir / case["fixture"]};filename="{name}";type={ctype}']
    return [*args, f"{url}/v1/validate"]


def check(case: dict, workdir: Path, url: str, key: str) -> list[str]:
    started = time.monotonic()
    done = subprocess.run(curl_args(case, workdir, url, key), capture_output=True, text=True)
    elapsed = time.monotonic() - started
    status = int(done.stdout or 0)
    print(f"{case['id']:<26} {status} {elapsed * 1000:7.0f} ms")
    if status == 0:
        return [f"curl failed (exit {done.returncode}): {done.stderr.strip()}"]
    problems = []
    if status != case["status"]:
        problems.append(f"status {status}, expected {case['status']}")
    elif status == 200:
        body = json.loads((workdir / "out.json").read_text())
        failing = sorted({f["check"] for f in body["findings"] if not f["passed"]})
        if body["passed"] is not case["passed"]:
            problems.append(f"passed is {body['passed']}, expected {case['passed']}")
        if failing != sorted(case["failing"]):
            problems.append(f"failing checks {failing}, expected {sorted(case['failing'])}")
        if "name" in case and body["filename"] != case["name"]:
            problems.append(f"filename {body['filename']!r}, expected {case['name']!r}")
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True, help="which cases of cases.json to send")
    parser.add_argument("--url", required=True)
    opts = parser.parse_args()
    key = os.environ.get("E2E_API_KEY", "")
    table = json.loads((HERE / "cases.json").read_text())["cases"]
    cases = [c for c in table if c["run"] == opts.run]
    if not cases:
        print(f"no cases for run {opts.run!r}")
        return 1
    if any(c.get("auth", "none") != "none" for c in cases) and not key:
        print("set E2E_API_KEY for this run")
        return 1
    failures = 0
    with tempfile.TemporaryDirectory() as tmp:
        workdir = Path(tmp)
        fixtures.main(tmp)
        for case in cases:
            for problem in check(case, workdir, opts.url, key):
                failures += 1
                print(f"::error::{case['id']}: {problem}")
    print(f"{len(cases)} cases, {failures} problem(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
