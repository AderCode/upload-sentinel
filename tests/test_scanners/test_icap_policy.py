"""``engine: icap`` in a policy file: strict parsing, round-trip, and scanning end to end."""

from __future__ import annotations

import pytest

from tests.test_scanners.test_icap import FakeIcap, threat
from upload_sentinel import UploadSentinel
from upload_sentinel.policy import Policy


@pytest.fixture
def fake():
    servers = []

    def make(reply):
        servers.append(FakeIcap(reply))
        return servers[-1]

    yield make
    for s in servers:
        s.close()


class TestPolicy:
    def parse(self, malware):
        return Policy._from_dict({"rules": {"malware": malware}})

    def test_round_trip(self):
        p = self.parse({"engine": "icap", "url": "icap://av.internal/avscan", "timeout": 5})
        assert Policy._from_dict(p.to_dict()).malware_url == "icap://av.internal/avscan"

    @pytest.mark.parametrize(
        "bad",
        [
            {"engine": "icap"},
            {"engine": "icap", "url": "icaps://av/avscan"},
            {"engine": "icap", "url": "icap://av/avscan", "address": "h:1"},
            {"engine": "icap", "url": "icap://av/avscan", "rules_path": "/r"},
            {"engine": "icap", "url": "icap://av/avscan", "options": {"a": 1}},
            {"engine": "clamd", "url": "icap://av/avscan"},
            {"engine": "yara", "rules_path": "/r", "url": "icap://av/avscan"},
        ],
    )
    def test_invalid_sections_are_rejected(self, bad):
        with pytest.raises(ValueError):
            self.parse(bad)

    def test_policy_scans_through_icap(self, fake):
        s = fake(threat(b"X-Virus-ID: EICAR"))
        policy = self.parse({"engine": "icap", "url": s.url})
        result = UploadSentinel.from_policy(policy).validate_bytes(b"%PDF-1.4 x", "a.pdf")
        assert not result.passed
        assert any(f.check == "malware_detected" for f in result.findings)

    def test_unreachable_server_fails_every_upload(self):
        policy = self.parse({"engine": "icap", "url": "icap://127.0.0.1:1/av", "timeout": 2})
        result = UploadSentinel.from_policy(policy).validate_bytes(b"%PDF-1.4 x", "a.pdf")
        assert not result.passed
        assert any(f.check == "malware_scan_failed" for f in result.findings)
