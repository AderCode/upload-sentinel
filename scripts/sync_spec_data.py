#!/usr/bin/env python3
"""Copy spec/data/*.json into the Python package (spec/data is the source of truth).

    python scripts/sync_spec_data.py          # copy
    python scripts/sync_spec_data.py --check  # exit 1 if the copies are out of date
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "spec" / "data"
DST = ROOT / "src" / "upload_sentinel" / "_data"


def main() -> int:
    check = "--check" in sys.argv
    stale = []
    DST.mkdir(parents=True, exist_ok=True)
    for f in sorted(SRC.glob("*.json")):
        target = DST / f.name
        if not target.exists() or target.read_bytes() != f.read_bytes():
            stale.append(f.name)
            if not check:
                shutil.copyfile(f, target)
    extra = [p.name for p in DST.glob("*.json") if not (SRC / p.name).exists()]
    if check:
        if stale or extra:
            print(f"out of date: {stale + extra}; run scripts/sync_spec_data.py", file=sys.stderr)
            return 1
        return 0
    for p in extra:
        (DST / p).unlink()
    print(f"synced {len(stale)} file(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
