"""Summarise how the conformance vectors changed against a base branch, for a pull request.

    python scripts/review_vectors.py            # against origin/main (or main)
    python scripts/review_vectors.py --base X   # against another ref

The vector JSON is written by scripts/gen_vectors.py from what the code does now, so its diff
approves whatever the code does. Reviewers read this summary instead of thousands of JSON
lines: verdict flips, findings that disappeared, findings that appeared, and cases added or
removed. A case that moves toward passing, or loses a failing finding, needs a reason in the
pull request description: it is how a bypass would show up.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
VECTORS = "spec/vectors"

Key = tuple[str, bool, str]  # (check, passed, severity)
RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _key(finding: dict[str, Any]) -> Key:
    return (finding["check"], finding["passed"], finding["severity"])


def compare(old: dict[str, dict[str, Any]], new: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Compare two {case id: case} maps. Pure, so it can be tested without git."""
    toward_pass, toward_fail = [], []
    lost: list[tuple[str, Key]] = []
    raised: list[tuple[str, Key, str]] = []
    gained: Counter[Key] = Counter()
    for cid, case in new.items():
        before = old.get(cid)
        if before is None:
            continue
        was, now = before["expect"]["passed"], case["expect"]["passed"]
        if was != now:
            (toward_pass if now else toward_fail).append(cid)
        old_f = Counter(map(_key, before["expect"]["findings"]))
        new_f = Counter(map(_key, case["expect"]["findings"]))
        gone, came = old_f - new_f, new_f - old_f
        # The same check still failing at a higher severity is stricter, not lost.
        for k in list(gone.elements()):
            check, passed, sev = k
            up = next(
                (
                    n
                    for n in came.elements()
                    if n[0] == check and not n[1] and not passed and RANK[n[2]] > RANK[sev]
                ),
                None,
            )
            if up is not None:
                gone[k] -= 1
                came[up] -= 1
                raised.append((cid, k, up[2]))
        lost.extend((cid, k) for k in (+gone).elements())
        gained.update(+came)
    return {
        "toward_pass": sorted(toward_pass),
        "toward_fail": sorted(toward_fail),
        "lost_failing": sorted((c, k) for c, k in lost if not k[1]),
        "lost_other": sorted((c, k) for c, k in lost if k[1]),
        "raised": sorted(raised),
        "gained": gained,
        "added": sorted(set(new) - set(old)),
        "removed": sorted(set(old) - set(new)),
    }


def render(r: dict[str, Any]) -> str:
    def fmt(k: Key) -> str:
        return f"`{k[0]}` {'passed' if k[1] else 'failed'} ({k[2]})"

    out = ["### Vector review (scripts/review_vectors.py)", ""]
    needs = r["toward_pass"] or r["lost_failing"] or r["removed"]
    out.append(
        "**Needs a reason in the description:**" if needs else "**Nothing moved toward passing.**"
    )
    for cid in r["toward_pass"]:
        out.append(f"- verdict fail → **pass**: `{cid}`")
    for cid, k in r["lost_failing"]:
        out.append(f"- failing finding gone: `{cid}` {fmt(k)}")
    for cid in r["removed"]:
        out.append(f"- case removed: `{cid}`")
    out += ["", "**Other changes:**"]
    for cid in r["toward_fail"]:
        out.append(f"- verdict pass → fail: `{cid}`")
    for cid, k, new_sev in r["raised"]:
        out.append(f"- severity raised: `{cid}` `{k[0]}` {k[2]} → {new_sev}")
    for cid, k in r["lost_other"]:
        out.append(f"- passing finding gone: `{cid}` {fmt(k)}")
    for k, n in sorted(r["gained"].items()):
        out.append(f"- finding added in {n} case(s): {fmt(k)}")
    if r["added"]:
        out.append(f"- {len(r['added'])} new case(s): " + ", ".join(f"`{c}`" for c in r["added"]))
    if out[-1] == "**Other changes:**":
        out.append("- none")
    return "\n".join(out)


def _git(*args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=ROOT, capture_output=True, text=True, check=False
    ).stdout


def _cases_at(ref: str | None) -> dict[str, dict[str, Any]]:
    cases: dict[str, dict[str, Any]] = {}
    if ref is None:
        paths = sorted((ROOT / VECTORS).glob("*.json"))
        texts = [p.read_text(encoding="utf-8") for p in paths]
    else:
        names = _git("ls-tree", "--name-only", f"{ref}:{VECTORS}").split()
        texts = [_git("show", f"{ref}:{VECTORS}/{n}") for n in names if n.endswith(".json")]
    for text in texts:
        for case in json.loads(text)["cases"]:
            cases[case["id"]] = case
    return cases


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", help="ref to compare with (default: origin/main, else main)")
    args = parser.parse_args()
    base = args.base or (
        "origin/main" if _git("rev-parse", "--verify", "--quiet", "origin/main") else "main"
    )
    base = _git("merge-base", base, "HEAD").strip() or base
    print(render(compare(_cases_at(base), _cases_at(None))))
    return 0


if __name__ == "__main__":
    sys.exit(main())
