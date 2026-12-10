"""``engine: http`` in a policy file: strict parsing, the API key from the environment, end to end.

Rules enforced: the ``http`` mapping is strict (unknown keys, wrong types and missing required
keys stop start-up); the API key is read from the environment variable the policy names, never
from the policy, and a missing variable stops start-up instead of scanning unauthenticated.
"""

from __future__ import annotations

import pytest

from tests.test_scanners.test_http import FakeApi
from upload_sentinel import UploadSentinel
from upload_sentinel.policy import Policy

MAPPING = {"verdict_field": "status", "clean_values": ["clean"], "detected_values": ["infected"]}
URL = "https://scanner.example.com/v1/scan"


def parse(**http):
    mal = {"engine": "http", "url": URL, "http": {**MAPPING, **http}}
    return Policy._from_dict({"rules": {"malware": mal}})


@pytest.fixture
def api():
    servers = []

    def make(reply):
        servers.append(FakeApi(reply))
        return servers[-1]

    yield make
    for s in servers:
        s.close()


class TestParsing:
    def test_round_trip_keeps_the_variable_name_not_the_key(self, monkeypatch):
        monkeypatch.setenv("SCANNER_KEY", "s3cret")
        p = parse(api_key_env="SCANNER_KEY", body="multipart", file_field="inputFile")
        again = Policy._from_dict(p.to_dict())
        assert again.malware_http == p.malware_http
        assert "s3cret" not in repr(p.to_dict())

    @pytest.mark.parametrize(
        "bad",
        [
            {"engine": "http", "url": URL},  # no http mapping
            {"engine": "http", "http": MAPPING},  # no url
            {"engine": "http", "url": "http://scanner.example.com/scan", "http": MAPPING},
            {"engine": "http", "url": URL, "http": {**MAPPING, "verdict": "status"}},
            {
                "engine": "http",
                "url": URL,
                "http": {"clean_values": ["c"], "detected_values": ["i"]},
            },
            {"engine": "http", "url": URL, "http": {**MAPPING, "clean_values": []}},
            {"engine": "http", "url": URL, "http": {**MAPPING, "clean_values": "clean"}},
            {"engine": "http", "url": URL, "http": {**MAPPING, "clean_values": [None]}},
            {"engine": "http", "url": URL, "http": {**MAPPING, "detected_values": ["clean"]}},
            {"engine": "http", "url": URL, "http": {**MAPPING, "body": "form"}},
            {"engine": "http", "url": URL, "http": {**MAPPING, "api_key_env": "has space"}},
            {"engine": "http", "url": URL, "http": {**MAPPING, "api_key_header": "X-Key"}},
            {"engine": "http", "url": URL, "http": {**MAPPING, "api_key": "inline"}},
            {"engine": "http", "url": URL, "http": None},
            {"engine": "http", "url": URL, "http": MAPPING, "address": "h:1"},
            {"engine": "http", "url": URL, "http": MAPPING, "options": {"a": 1}},
            {"engine": "icap", "url": "icap://av/avscan", "http": MAPPING},
            {"engine": "icap", "url": URL},  # an https url is not an ICAP url
        ],
        ids=lambda d: repr(d)[:70],
    )
    def test_invalid_sections_are_rejected(self, bad):
        with pytest.raises(ValueError):
            Policy._from_dict({"rules": {"malware": bad}})

    def test_a_relative_ca_file_is_resolved_against_the_policy_file(self, tmp_path):
        f = tmp_path / "p.yaml"
        f.write_text(
            f"rules:\n  malware:\n    engine: http\n    url: '{URL}'\n    http:\n"
            "      verdict_field: status\n      clean_values: [clean]\n"
            "      detected_values: [infected]\n    tls:\n      ca_file: certs/ca.pem\n"
        )
        assert Policy.load(f).malware_tls["ca_file"] == str(tmp_path / "certs" / "ca.pem")


class TestStartUp:
    def test_a_missing_key_variable_stops_start_up(self, monkeypatch):
        monkeypatch.delenv("SCANNER_KEY", raising=False)
        with pytest.raises(ValueError, match="SCANNER_KEY"):
            UploadSentinel.from_policy(parse(api_key_env="SCANNER_KEY"))

    def test_an_empty_key_variable_stops_start_up(self, monkeypatch):
        monkeypatch.setenv("SCANNER_KEY", "")
        with pytest.raises(ValueError, match="SCANNER_KEY"):
            UploadSentinel.from_policy(parse(api_key_env="SCANNER_KEY"))


class TestEndToEnd:
    def build(self, url, **http):
        mal = {"engine": "http", "url": url, "timeout": 3, "http": {**MAPPING, **http}}
        return UploadSentinel.from_policy(Policy._from_dict({"rules": {"malware": mal}}))

    def test_a_detection_fails_and_the_key_is_sent(self, api, monkeypatch):
        monkeypatch.setenv("SCANNER_KEY", "s3cret")
        s = api((200, {"status": "infected", "threats": ["EICAR"]}))
        sentinel = self.build(s.url, api_key_env="SCANNER_KEY", signatures_field="threats")
        result = sentinel.validate_bytes(b"%PDF-1.4 x", "a.pdf")
        assert not result.passed
        assert any(f.check == "malware_detected" for f in result.findings)
        assert s.requests[0][2]["Authorization"] == "Bearer s3cret"

    def test_clean_passes(self, api):
        s = api((200, {"status": "clean"}))
        assert self.build(s.url).validate_bytes(b"%PDF-1.4 x", "a.pdf").passed

    def test_an_unreachable_api_fails_every_upload(self):
        result = self.build("http://127.0.0.1:1/scan").validate_bytes(b"%PDF-1.4 x", "a.pdf")
        assert not result.passed
        assert any(f.check == "malware_scan_failed" for f in result.findings)
