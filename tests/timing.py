"""Timing checks that hold on a busy machine.

Noise from other work on the machine only ever adds time, so the fastest of a few runs is the
truest measure.

``assert_proportional`` compares two sizes of one input. It runs the small one twice, then
the large and the small in turn, so a slow spell on the machine falls on both sizes rather
than on one, and compares each size's fastest run so far after every large run. Code whose
cost grows faster than its input never gets under the bound, however often it runs.

``assert_quick`` is for a cost that should not depend on the input, such as a file that is
refused before it is read: the fastest of a few runs must be under a fixed limit, which should
be at least five times what the check takes on a developer machine.
"""

from __future__ import annotations

import gc
import time
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Callable

SMALL_FIRST = 2  # runs of the small input before the first comparison
LARGE_TRIES = 8
QUICK_TRIES = 5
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
    smalls = [cpu(run, small, *args) for _ in range(SMALL_FIRST)]
    larges: list[float] = []
    for _ in range(LARGE_TRIES):
        larges.append(cpu(run, large, *args))
        if min(larges) < factor * max(min(smalls), FLOOR):
            return
        smalls.append(cpu(run, small, *args))
    best = min(smalls)
    raise AssertionError(
        f"the large input took {min(larges):.3f} s at best in {LARGE_TRIES} runs, not under "
        f"{factor * max(best, FLOOR):.3f} s ({factor:g} times the small input's best of "
        f"{best:.3f} s in {len(smalls)} runs)"
    )


def assert_quick(run: Callable[..., object], *args: Any, limit: float, wall: bool = False) -> None:
    """The fastest of up to ``QUICK_TRIES`` calls ``run(*args)`` takes less than ``limit``
    seconds: CPU time, or elapsed time with ``wall`` (for work done in another process)."""
    clock = time.perf_counter if wall else time.process_time
    times = []
    for _ in range(QUICK_TRIES):
        gc.collect()
        start = clock()
        run(*args)
        times.append(clock() - start)
        if times[-1] < limit:
            return
    raise AssertionError(f"took {min(times):.3f} s at best in {QUICK_TRIES} runs, not {limit:g}")
