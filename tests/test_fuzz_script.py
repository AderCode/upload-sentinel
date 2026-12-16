"""scripts/fuzz.py runs cleanly, rebuilds any input from its seed, and never prints inputs."""

from __future__ import annotations

import importlib.util
import time
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import pytest

_PATH = Path(__file__).resolve().parent.parent / "scripts" / "fuzz.py"
_spec = importlib.util.spec_from_file_location("fuzz_script", _PATH)
assert _spec is not None and _spec.loader is not None
fuzz = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(fuzz)

MARKER = "MARKER-7f3a"


class _Raises:
    def validate_bytes(self, data: bytes, name: str, ctype: str | None = None) -> None:
        raise ValueError(f"{MARKER} {data!r} {name}")


class _Sleeps:
    def validate_bytes(self, data: bytes, name: str, ctype: str | None = None) -> None:
        time.sleep(0.3)


def test_short_run_is_clean(capsys: pytest.CaptureFixture[str]) -> None:
    assert fuzz.main(["--seed", "1", "--minutes", "0.03", "--mem-every", "7"]) == 0
    assert "0 problems" in capsys.readouterr().out


def test_inputs_depend_only_on_seed_and_iteration() -> None:
    assert fuzz.generate(4, 250) == fuzz.generate(4, 250)
    assert fuzz.generate(4, 250) != fuzz.generate(5, 250)
    assert fuzz.build_seeds() == fuzz.SEEDS  # builders are reproducible (no timestamps)


def test_replay_writes_the_same_bytes(tmp_path: Path) -> None:
    out = tmp_path / "input.bin"
    assert fuzz.main(["--seed", "9", "--replay", "123", "--out", str(out)]) == 0
    assert out.read_bytes() == fuzz.generate(9, 123)[1]


def test_report_names_the_problem_but_never_the_input(capsys: pytest.CaptureFixture[str]) -> None:
    rc = fuzz.main(["--seed", "2", "--iterations", "3"], lambda: {"boom": _Raises()})
    out = capsys.readouterr()
    assert rc == 1
    assert "iteration=0 config=boom kind=exception ValueError" in out.out
    assert "fuzz.py --seed 2 --replay 0" in out.out
    name, data, _ = fuzz.generate(2, 0)
    for text in (out.out, out.err):
        assert MARKER not in text and name not in text and repr(data)[2:20] not in text


def test_slow_input_is_reported(capsys: pytest.CaptureFixture[str]) -> None:
    argv = ["--seed", "3", "--iterations", "1", "--timeout", "0.1"]
    assert fuzz.main(argv, lambda: {"sleepy": _Sleeps()}) == 1
    assert "config=sleepy kind=slow" in capsys.readouterr().out
