"""Scanners registered by installed packages (entry points) and named by a policy file.

Rules enforced: a policy can name only a registered plugin, never an import path; a plugin can
never stand in for a built-in engine; every configuration problem stops start-up; and a plugin
that fails while scanning fails the upload, like any other scanner.
"""

from __future__ import annotations

from importlib.metadata import EntryPoint

import pytest

from upload_sentinel import UploadSentinel
from upload_sentinel.policy import Policy
from upload_sentinel.scanners import plugins

HERE = __name__


class NamedScanner:
    """Matches the bytes ``bad`` and records how it was built."""

    def __init__(self, **kwargs):
        self.kwargs = kwargs

    def scan(self, data: bytes) -> list[str]:
        return ["Test.Bad"] if b"bad" in data else []


def broken_factory(**kwargs):
    raise RuntimeError("cannot reach the scanning service")


def no_scan_method(**kwargs):
    return object()


class Exploding:
    def scan(self, data: bytes) -> list[str]:
        raise ConnectionError("engine went away")


def install(monkeypatch, **targets):
    """Pretend the given entry points are installed: name=attr or name=[attr, attr]."""
    eps = []
    for name, attrs in targets.items():
        for attr in attrs if isinstance(attrs, list) else [attrs]:
            eps.append(EntryPoint(name, f"{HERE}:{attr}", plugins.GROUP))
    monkeypatch.setattr(plugins, "_entry_points", lambda: eps)


def sentinel(malware):
    return UploadSentinel.from_policy(Policy._from_dict({"rules": {"malware": malware}}))


def test_a_plugin_engine_scans_through_a_policy_file(monkeypatch, tmp_path):
    install(monkeypatch, acme="NamedScanner")
    f = tmp_path / "p.yaml"
    f.write_text("rules:\n  malware:\n    engine: acme\n")
    s = UploadSentinel.from_policy(f)
    bad = s.validate_bytes(b"%PDF-1.4 bad", "a.pdf")
    assert not bad.passed and any(x.check == "malware_detected" for x in bad.findings)
    assert s.validate_bytes(b"%PDF-1.4 fine", "a.pdf").passed


def test_options_and_timeout_reach_the_factory(monkeypatch):
    install(monkeypatch, acme="NamedScanner")
    s = sentinel({"engine": "acme", "timeout": 4, "options": {"url": "http://av:8080", "n": 2}})
    assert s._validators[-1].scanner.kwargs == {"url": "http://av:8080", "n": 2, "timeout": 4}


def test_a_scan_time_failure_still_fails_the_upload(monkeypatch):
    install(monkeypatch, acme="Exploding")
    result = sentinel({"engine": "acme"}).validate_bytes(b"%PDF-1.4", "a.pdf")
    assert not result.passed
    assert [x.check for x in result.findings if not x.passed] == ["malware_scan_failed"]


class TestRefusedAtStartUp:
    def test_an_unknown_engine_lists_the_installed_plugins(self, monkeypatch):
        install(monkeypatch, acme="NamedScanner", other="NamedScanner")
        with pytest.raises(ValueError, match="acme, other"):
            Policy._from_dict({"rules": {"malware": {"engine": "acmee"}}})

    @pytest.mark.parametrize(
        "engine", [f"{HERE}:NamedScanner", "os:system", "Acme", "acme ", "a" * 65, ""]
    )
    def test_an_import_path_or_odd_name_is_never_an_engine(self, monkeypatch, engine):
        install(monkeypatch, **{"Acme": "NamedScanner", "acme ": "NamedScanner"})
        with pytest.raises(ValueError):
            Policy._from_dict({"rules": {"malware": {"engine": engine}}})

    @pytest.mark.parametrize("builtin", ["clamd", "yara", "icap", "http", "command"])
    def test_a_plugin_cannot_shadow_a_built_in_engine(self, monkeypatch, builtin):
        install(monkeypatch, **{builtin: "NamedScanner"})
        with pytest.raises(ValueError, match="built-in"):
            sentinel({"engine": "clamd"})

    def test_a_shadowing_plugin_also_blocks_other_plugins(self, monkeypatch):
        install(monkeypatch, clamd="NamedScanner", acme="NamedScanner")
        with pytest.raises(ValueError, match="built-in"):
            sentinel({"engine": "acme"})

    def test_two_plugins_with_the_same_name(self, monkeypatch):
        install(monkeypatch, acme=["NamedScanner", "Exploding"])
        with pytest.raises(ValueError, match="more than once"):
            sentinel({"engine": "acme"})

    def test_a_factory_that_raises(self, monkeypatch):
        install(monkeypatch, acme="broken_factory")
        with pytest.raises(ValueError, match="cannot reach"):
            sentinel({"engine": "acme"})

    def test_an_object_without_a_scan_method(self, monkeypatch):
        install(monkeypatch, acme="no_scan_method")
        with pytest.raises(ValueError, match="scan"):
            sentinel({"engine": "acme"})

    def test_a_plugin_uninstalled_after_parsing(self, monkeypatch):
        install(monkeypatch, acme="NamedScanner")
        policy = Policy._from_dict({"rules": {"malware": {"engine": "acme"}}})
        install(monkeypatch)
        with pytest.raises(ValueError, match="acme"):
            UploadSentinel.from_policy(policy)


@pytest.mark.parametrize(
    "bad",
    [
        {"engine": "acme", "address": "h:1"},
        {"engine": "acme", "rules_path": "/r"},
        {"engine": "clamd", "options": {"a": 1}},
        {"engine": "yara", "rules_path": "/r", "options": {}},
        {"engine": "acme", "options": None},
        {"engine": "acme", "options": ["a"]},
        {"engine": "acme", "options": {"a": None}},
        {"engine": "acme", "options": {"a": [1]}},
        {"engine": "acme", "options": {"a": {"b": 1}}},
        {"engine": "acme", "options": {"when": __import__("datetime").date(2026, 1, 1)}},
        {"engine": "acme", "options": {"a": float("nan")}},
        {"engine": "acme", "options": {1: "x"}},
        {"engine": "acme", "options": {"a-b": "x"}},
        {"engine": "acme", "options": {"timeout": 5}},
        {"engine": "acme", "timeout": 0},
    ],
    ids=repr,
)
def test_malformed_plugin_sections_are_rejected_when_parsed(monkeypatch, bad):
    install(monkeypatch, acme="NamedScanner")
    with pytest.raises(ValueError):
        Policy._from_dict({"rules": {"malware": bad}})


def test_round_trips_through_yaml(monkeypatch):
    install(monkeypatch, acme="NamedScanner")
    mal = {"engine": "acme", "timeout": 3, "options": {"url": "x", "strict": True, "r": 0.5}}
    again = Policy.from_yaml(Policy._from_dict({"rules": {"malware": mal}}).to_yaml())
    assert again.to_dict()["rules"]["malware"] == mal


def test_audit_reports_the_antivirus_control_as_configured(monkeypatch, tmp_path):
    from click.testing import CliRunner

    from upload_sentinel.cli import main

    install(monkeypatch, acme="NamedScanner")
    f = tmp_path / "p.yaml"
    f.write_text("rules:\n  malware:\n    engine: acme\n")
    out = CliRunner().invoke(main, ["audit", "--policy", str(f)]).output
    line = next(x for x in out.splitlines() if "Antivirus" in x)
    assert "Configured" in line and "Not configured" not in line
