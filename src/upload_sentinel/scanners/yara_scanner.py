"""YARA engine: scan bytes with rules the integrator supplies. Needs ``yara-python``.

Install it with ``pip install 'upload-sentinel[yara]'``. The rules are **trusted configuration**
(a rule file can burn CPU or match everything), so keep them somewhere an upload can never be
written. They are compiled once, when the scanner is created, so a broken rule file stops the
application at start-up instead of silently scanning with nothing.

A file is clean only when the rules ran over the whole file and matched nothing. A timeout or an
engine error raises :class:`ScanError`, which the malware validator turns into a failed finding.
"""

from __future__ import annotations

import math
from pathlib import Path
from typing import Any

from upload_sentinel.scanners.errors import ScanError

RULE_SUFFIXES = (".yar", ".yara")


class YaraScanner:
    """Scan with compiled YARA rules.

    Give either ``rules_path`` (one rule file, or a directory whose ``.yar``/``.yara`` files are
    all compiled, not recursively, each in its own namespace) or ``source`` (rule text). There
    must be at least one rule, and ``include`` directives are refused. ``timeout`` is the budget in
    seconds for one scan (rounded up to whole seconds, as YARA counts them).
    """

    def __init__(
        self,
        rules_path: str | Path | None = None,
        *,
        source: str | None = None,
        timeout: float = 10.0,
    ) -> None:
        try:
            import yara
        except ImportError as exc:  # pragma: no cover - depends on the environment
            raise ImportError(
                "YaraScanner needs yara-python: pip install 'upload-sentinel[yara]'"
            ) from exc
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
            raise ValueError("timeout must be a number of seconds")
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("timeout must be a positive, finite number of seconds")
        if rules_path is not None and not str(rules_path).strip():
            raise ValueError("rules_path is empty")
        if (rules_path is None) == (source is None):
            raise ValueError("give exactly one of rules_path or source")
        self._timeout = min(2**31 - 1, max(1, math.ceil(timeout)))
        self._yara = yara
        self._rules: Any = self._compile(rules_path, source)
        # match() never reports private rules, so a set of only private rules says clean forever
        if not any(not r.is_private for r in self._rules):
            raise ValueError("the rules contain no public rule, so every file would look clean")

    def _compile(self, rules_path: str | Path | None, source: str | None) -> Any:
        yara = self._yara
        try:
            if source is not None:
                return yara.compile(source=source, includes=False)
            path = Path(rules_path)  # type: ignore[arg-type]  # one of the two is always set
            if path.is_dir():
                files = sorted(
                    p for p in path.iterdir() if p.is_file() and p.suffix.lower() in RULE_SUFFIXES
                )
            elif path.is_file():
                files = [path]
            else:
                raise ValueError(f"rules path does not exist: {path}")
            if not files:
                raise ValueError(f"no .yar or .yara rule files in {path}")
            return yara.compile(
                filepaths={f"f{i}": str(f) for i, f in enumerate(files)}, includes=False
            )
        except (yara.Error, OSError) as exc:
            raise ValueError(f"could not compile the YARA rules: {exc}") from exc

    def scan(self, data: bytes) -> list[str]:
        try:
            matches = self._rules.match(data=data, timeout=self._timeout)
            return [str(m.rule) for m in matches]
        except Exception as exc:
            raise ScanError(f"YARA scan failed: {type(exc).__name__}") from exc
