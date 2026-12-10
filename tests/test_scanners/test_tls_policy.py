"""``rules.malware.tls`` in a policy file: the TLS settings shared by the icap and http engines.

The rules: ``tls`` belongs only to engines that can use it, and only with a TLS url (``icaps://``
or ``https://``), because a trust setting that a plain connection ignores is a mistake that would
look like protection. Unknown keys are refused, and a relative ``ca_file`` is resolved against the
policy file.
"""

from __future__ import annotations

import pytest

from tests.test_scanners.test_icap import FakeIcap, threat
from upload_sentinel import UploadSentinel
from upload_sentinel.policy import Policy

HTTP = {"verdict_field": "status", "clean_values": ["clean"], "detected_values": ["infected"]}


def parse(malware):
    return Policy._from_dict({"rules": {"malware": malware}})


class TestParsing:
    @pytest.mark.parametrize(
        "malware",
        [
            {"engine": "icap", "url": "icaps://av/avscan", "tls": {"ca_file": "/ca.pem"}},
            {"engine": "http", "url": "https://av/scan", "http": HTTP, "tls": {"ca_file": "/c"}},
        ],
    )
    def test_round_trip(self, malware):
        p = parse(malware)
        assert p.malware_tls == {"ca_file": malware["tls"]["ca_file"]}
        assert Policy._from_dict(p.to_dict()).malware_tls == p.malware_tls

    def test_client_certificate_settings_round_trip(self):
        tls = {"cert_file": "/c.pem", "key_file": "/k.pem", "key_password_env": "AV_KEY_PASS"}
        p = parse({"engine": "icap", "url": "icaps://av/avscan", "tls": tls})
        assert p.malware_tls == tls
        assert Policy._from_dict(p.to_dict()).malware_tls == tls

    def test_icaps_without_tls_settings_uses_the_system_cas(self):
        assert parse({"engine": "icap", "url": "icaps://av/avscan"}).malware_tls is None

    @pytest.mark.parametrize(
        "bad",
        [
            # a plain url would ignore the setting
            {"engine": "icap", "url": "icap://av/avscan", "tls": {"ca_file": "/ca.pem"}},
            {"engine": "http", "url": "http://localhost/s", "http": HTTP, "tls": {"ca_file": "/c"}},
            # engines with no TLS
            {"engine": "clamd", "tls": {"ca_file": "/ca.pem"}},
            {"engine": "yara", "rules_path": "/r", "tls": {"ca_file": "/ca.pem"}},
            {"engine": "command", "command": {"argv": ["s"]}, "tls": {"ca_file": "/ca.pem"}},
            {"engine": "acme", "tls": {"ca_file": "/ca.pem"}},
            # malformed
            {"engine": "icap", "url": "icaps://av/avscan", "tls": "/ca.pem"},
            {"engine": "icap", "url": "icaps://av/avscan", "tls": {"ca_file": ""}},
            {"engine": "icap", "url": "icaps://av/avscan", "tls": {"ca_file": 1}},
            {"engine": "icap", "url": "icaps://av/avscan", "tls": {"verify": False}},
            # client certificate settings
            {"engine": "icap", "url": "icaps://av/s", "tls": {"key_file": "/k.pem"}},
            {"engine": "icap", "url": "icaps://av/s", "tls": {"key_password_env": "P"}},
            {
                "engine": "icap",
                "url": "icaps://av/s",
                "tls": {"cert_file": "/c", "key_password": "x"},
            },
            {
                "engine": "icap",
                "url": "icaps://av/s",
                "tls": {"cert_file": "/c", "key_password_env": "1X"},
            },
            {"engine": "icap", "url": "icap://av/s", "tls": {"cert_file": "/c.pem"}},
            # ca_file moved out of the http mapping
            {"engine": "http", "url": "https://av/scan", "http": {**HTTP, "ca_file": "/c"}},
        ],
        ids=lambda d: repr(d)[:80],
    )
    def test_invalid_sections_are_rejected(self, bad):
        with pytest.raises(ValueError):
            parse(bad)

    def test_relative_files_are_resolved_against_the_policy_file(self, tmp_path):
        absolute_key = tmp_path.parent / "elsewhere" / "me-key.pem"  # absolute on any OS
        f = tmp_path / "p.yaml"
        f.write_text(
            "rules:\n  malware:\n    engine: icap\n    url: icaps://av/avscan\n"
            "    tls:\n      ca_file: certs/ca.pem\n      cert_file: certs/me.pem\n"
            f"      key_file: '{absolute_key}'\n"
        )
        tls = Policy.load(f).malware_tls
        assert tls["ca_file"] == str(tmp_path / "certs" / "ca.pem")
        assert tls["cert_file"] == str(tmp_path / "certs" / "me.pem")
        assert tls["key_file"] == str(absolute_key)


class TestScanning:
    def test_policy_scans_through_icaps_with_a_private_ca(self, tls):
        s = FakeIcap(threat(b"X-Virus-ID: EICAR"), context=tls[0])
        try:
            policy = parse({"engine": "icap", "url": s.url, "tls": {"ca_file": tls[1]}})
            result = UploadSentinel.from_policy(policy).validate_bytes(b"%PDF-1.4 x", "a.pdf")
        finally:
            s.close()
        assert not result.passed
        assert any(f.check == "malware_detected" for f in result.findings)

    def test_an_untrusted_server_fails_every_upload(self, tls):
        s = FakeIcap(threat(b"X-Virus-ID: EICAR"), context=tls[0])
        try:
            policy = parse({"engine": "icap", "url": s.url, "timeout": 2})
            result = UploadSentinel.from_policy(policy).validate_bytes(b"%PDF-1.4 x", "a.pdf")
        finally:
            s.close()
        assert not result.passed
        assert any(f.check == "malware_scan_failed" for f in result.findings)

    def test_a_client_certificate_from_the_policy_reaches_the_server(self, mtls, monkeypatch):
        monkeypatch.setenv("AV_KEY_PASS", mtls["password"])
        tls = {
            "ca_file": mtls["ca"], "cert_file": mtls["cert"], "key_file": mtls["locked_key"],
            "key_password_env": "AV_KEY_PASS",
        }  # fmt: skip
        s = FakeIcap(threat(b"X-Virus-ID: EICAR"), context=mtls["server"])
        try:
            policy = parse({"engine": "icap", "url": s.url, "tls": tls})
            result = UploadSentinel.from_policy(policy).validate_bytes(b"%PDF-1.4 x", "a.pdf")
        finally:
            s.close()
        assert any(f.check == "malware_detected" for f in result.findings)

    @pytest.mark.parametrize("value", [None, ""])
    def test_an_unset_key_password_variable_stops_start_up(self, mtls, monkeypatch, value):
        if value is None:
            monkeypatch.delenv("AV_KEY_PASS", raising=False)
        else:
            monkeypatch.setenv("AV_KEY_PASS", value)
        tls = {
            "cert_file": mtls["cert"],
            "key_file": mtls["locked_key"],
            "key_password_env": "AV_KEY_PASS",
        }
        policy = parse({"engine": "icap", "url": "icaps://av/avscan", "tls": tls})
        with pytest.raises(ValueError, match="AV_KEY_PASS"):
            UploadSentinel.from_policy(policy)

    def test_a_missing_ca_file_stops_start_up(self):
        policy = parse({"engine": "icap", "url": "icaps://av/avscan", "tls": {"ca_file": "/no"}})
        with pytest.raises(ValueError):
            UploadSentinel.from_policy(policy)
