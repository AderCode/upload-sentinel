"""Proportional timing checks that hold on a busy machine.

Noise from other work on the machine only ever adds time, so the fastest of a few runs is the
truest measure. The small input is run a few times and its fastest run sets the bound; the
large input is then run until one run comes in under the bound, for a few tries at most. Code
whose cost grows faster than its input never gets under it, however often it runs.
"""

from __future__ import annotations

import gc
import time
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Callable

SMALL_TRIES = 3
LARGE_TRIES = 5
FLOOR = 0.1  # seconds: Windows counts CPU time in 15.6 ms steps


def cpu(run: Callable[..., object], *args: Any) -> float:
    """CPU time of one call ``run(*args)``, starting with no garbage left from earlier work."""
    gc.collect()
    start = time.process_time()
    run(*args)
    return time.process_time() - start


def assert_proportional(
    run: Callable[..., object], small: Any, large: Any, *args: Any, factor: float = 3.0
) -> None:
    """``run(large, *args)`` costs less than ``factor`` times ``run(small, *args)``, where
    ``large`` is twice the size of ``small``."""
    best_small = min(cpu(run, small, *args) for _ in range(SMALL_TRIES))
    bound = factor * max(best_small, FLOOR)
    times = []
    for _ in range(LARGE_TRIES):
        times.append(cpu(run, large, *args))
        if times[-1] < bound:
            return
    raise AssertionError(
        f"the large input took {min(times):.3f} s at best in {LARGE_TRIES} runs, not under "
        f"{bound:.3f} s ({factor:g} times the small input's best of {best_small:.3f} s)"
    )
