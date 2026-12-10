"""Scanning engines for the optional malware check (see ``validators/malware.py``).

``Scanner`` is the protocol every engine meets. ClamAV, YARA, ICAP, HTTP and command-line
engines ship here; any other engine (a vendor SDK, an internal service) plugs in the same way
by implementing ``scan``.
"""

from upload_sentinel.scanners.clamd import ClamdScanner
from upload_sentinel.scanners.command import CommandScanner
from upload_sentinel.scanners.errors import ScanError
from upload_sentinel.scanners.http_scanner import HttpScanner
from upload_sentinel.scanners.icap import IcapScanner
from upload_sentinel.scanners.yara_scanner import YaraScanner
from upload_sentinel.validators.malware import Scanner

__all__ = [
    "ClamdScanner",
    "CommandScanner",
    "HttpScanner",
    "IcapScanner",
    "ScanError",
    "Scanner",
    "YaraScanner",
]
