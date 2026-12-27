# Upload Sentinel

[![PyPI version](https://img.shields.io/pypi/v/upload-sentinel)](https://pypi.org/project/upload-sentinel/)
[![Python versions](https://img.shields.io/pypi/pyversions/upload-sentinel)](https://pypi.org/project/upload-sentinel/)
[![Downloads per month](https://img.shields.io/pypi/dm/upload-sentinel)](https://pypistats.org/packages/upload-sentinel)
[![Total downloads](https://img.shields.io/pepy/dt/upload-sentinel)](https://pepy.tech/projects/upload-sentinel)
[![CI](https://github.com/AderCode/upload-sentinel/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/AderCode/upload-sentinel/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/pypi/l/upload-sentinel)](https://github.com/AderCode/upload-sentinel/blob/main/LICENSE)
[![Checked with mypy](https://www.mypy-lang.org/static/mypy_badge.svg)](https://mypy-lang.org/)

**Validate file uploads against the [OWASP File Upload Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html).**

Upload Sentinel is a Python library, CLI tool and HTTP service that checks uploaded files against the OWASP File Upload Cheat Sheet, automating the checks a library can make on a file and its name. Use it as a library in Flask/FastAPI/Django, as a standalone CLI, in CI/CD pipelines, or from any language through the HTTP service.

```
$ upload-sentinel scan -v -e .pdf,.png,.jpg resume.pdf

======================================================================
  Upload Sentinel — OWASP File Upload Cheat Sheet Compliance
  resume.pdf  •  245,891 bytes  •  PASS  •  0 failed
======================================================================
  ✓ [INFO    ] null_byte_injection: No null-byte injection detected
  ✓ [INFO    ] double_extension: No double extension detected
  ✓ [INFO    ] extension_allowlist: Extension '.pdf' is allowed
  ✓ [INFO    ] file_size: File size OK: 240.1 KB (max: 10.0 MB)
  ✓ [INFO    ] path_traversal: No path traversal patterns detected
  ...
  ✓ [INFO    ] magic_bytes: File signature matches expected type: PDF document
```

Without `-v`, passed checks are hidden and only problems are listed.

## Contents

- [Why This Exists](#why-this-exists)
- [OWASP Control Coverage](#owasp-control-coverage)
- [Installation](#installation)
  - [Try it in a minute](#try-it-in-a-minute)
- [Quick Start](#quick-start)
  - [CLI](#cli)
  - [Python Library](#python-library)
  - [From a Policy File](#from-a-policy-file)
  - [Validate Bytes (In-Memory)](#validate-bytes-in-memory)
  - [Rewrite Images](#rewrite-images)
  - [Generate Safe Filenames](#generate-safe-filenames)
- [HTTP Service (any language)](#http-service-any-language)
  - [Java example](#java-example)
- [Policy File](#policy-file)
- [Malware Scanning (optional)](#malware-scanning-optional)
  - [Bring your own scanner](#bring-your-own-scanner)
  - [Registering a scanner for policy files](#registering-a-scanner-for-policy-files)
- [Framework Integration](#framework-integration)
  - [Flask (Quick Example)](#flask-quick-example)
- [JSON Output](#json-output)
- [What Gets Caught](#what-gets-caught)
- [Limitations](#limitations)
- [Specification and conformance](#specification-and-conformance)
- [Development](#development)
- [License](#license)
- [Acknowledgments](#acknowledgments)

## Why This Exists

Most file upload code checks one or two things, maybe the extension, maybe the size, and calls it done. The OWASP File Upload Cheat Sheet documents **9 protections** that should work together as defense-in-depth, and its introduction also recommends an antivirus or sandbox. Upload Sentinel automates the checks that can be made on an uploaded file and its name, and labels every finding with the cheat sheet control it belongs to. Storage, permissions and serving stay with your application.

## OWASP Control Coverage

| OWASP Control | Upload Sentinel Check | Status |
|---|---|---|
| Extension Validation | Allowlist/blocklist (a built-in blocklist of dangerous extensions applies when you set no allowlist), double extension detection, null-byte injection | ✅ Automated |
| Content-Type Validation | Header allowlist, extension cross-reference | ✅ Automated |
| File Signature Validation | Magic bytes verification for every extension in [`spec/data/signatures.json`](spec/data/signatures.json); optionally, fail types that have no signature (`require_signature`) | ✅ Automated |
| Filename Safety | Path traversal, dangerous chars, length, reserved names, safe name generation | ✅ Automated |
| File Content Validation | SVG active-content patterns, image polyglot patterns, an image pixel limit read from the header (50 MP by default), ZIP checks under any name and in nested ZIPs (bombs with entries decompressed to confirm their sizes, Zip Slip, symlinks, unsafe or dangerous entry names, entries that are not their declared type), other archive formats rejected, text types (`.txt`, `.csv`, `.json`, ...) that hold binary data or another type of file; optionally, active content in documents (`block_active_content`) and CSV formulas (`block_csv_formulas`) | ✅ Automated, with [limits](#limitations) |
| Upload and Download Limits | Upload size limit, 10 MB by default (`max_file_size`, human-readable such as `"50MB"`), and empty files fail; download limits are your application's | ✅ Automated (uploads) |
| Antivirus / Sandbox (recommended in the cheat sheet's introduction) | ClamAV daemon, your YARA rules, any ICAP antivirus server, a scanning API over HTTPS, a command-line scanner, or your own scanner, through the policy or the Python API | ⚙️ Optional, [opt-in](#malware-scanning-optional) |
| File Storage Location | Guidance only (architectural decision) | 📋 Documented |
| User Permissions | Guidance only (application-level) | 📋 Documented |
| Filesystem Permissions | Guidance only (OS-level) | 📋 Documented |

## Installation

Upload Sentinel is on [PyPI](https://pypi.org/project/upload-sentinel/) and needs Python 3.11 or newer.

```bash
pip install upload-sentinel
upload-sentinel --version    # check the CLI is on your PATH
```

Optional extras (the quotes keep shells like zsh from reading the brackets):

```bash
pip install 'upload-sentinel[rich]'    # Rich terminal output with colors/tables
pip install 'upload-sentinel[image]'   # Image rewriting support (Pillow)
pip install 'upload-sentinel[pdf]'     # Needed by block_active_content (pikepdf reads PDFs)
pip install 'upload-sentinel[yara]'    # YARA rules for the optional malware check
pip install 'upload-sentinel[serve]'   # The HTTP service (FastAPI + uvicorn)
```

### Try it in a minute

A file whose bytes don't match its extension, the classic disguised upload:

```bash
printf '<?php system($_GET["c"]); ?>' > avatar.png
upload-sentinel scan -e .png,.jpg avatar.png    # FAIL: not a real PNG, and it contains PHP
```

The same check from Python, with nothing written to disk:

```python
from upload_sentinel import UploadSentinel

sentinel = UploadSentinel(allowed_extensions=[".png", ".jpg"])
result = sentinel.validate_bytes(b'<?php system($_GET["c"]); ?>', "avatar.png")
print(result.passed)  # False
for finding in result.failed_checks:
    print(finding.check, "-", finding.message)
```

## Quick Start

### CLI

Scan a file (here `document.pdf`) with an extension allowlist:

```bash
upload-sentinel scan -e .pdf,.png,.jpg document.pdf
```

Generate a starter policy, `upload-sentinel.yaml` (leave out `-e` and `-s` to be asked; an existing file is kept unless you add `--force`):

```bash
upload-sentinel init -e .pdf,.png,.jpg -s 10MB
```

Scan with that policy:

```bash
upload-sentinel scan -p upload-sentinel.yaml document.pdf
```

Audit which OWASP controls your policy covers:

```bash
upload-sentinel audit -p upload-sentinel.yaml
```

**Policies with a Content-Type allowlist** (`content_types.allowed`, as in [`examples/policy.yaml`](examples/policy.yaml)) fail every file scanned without `--content-type` (`content_type_allowlist`, high). One `--content-type` value applies to every file in the command, so scan files of different types separately:

```bash
upload-sentinel scan -p upload-sentinel.yaml --content-type application/pdf document.pdf
```

### Python Library

```python
from upload_sentinel import UploadSentinel

# Configure programmatically
sentinel = UploadSentinel(
    allowed_extensions=[".pdf", ".docx", ".png", ".jpg"],
    max_file_size="10MB",
    check_magic_bytes=True,
    check_filename=True,
    check_content=True,
)

# Validate a file
result = sentinel.validate("uploaded_file.pdf")

if result.passed:
    print("Passed")  # no critical or high finding failed; not proof the file is safe
else:
    for finding in result.failed_checks:
        print(f"[{finding.severity.value}] {finding.message}")
```

### From a Policy File

```python
from upload_sentinel import UploadSentinel

sentinel = UploadSentinel.from_policy("upload-sentinel.yaml")  # `upload-sentinel init` writes one
# content_type is needed when the policy has content_types.allowed; without one it is ignored
result = sentinel.validate("uploaded_file.pdf", content_type="application/pdf")
print(result.passed)
```

### Validate Bytes (In-Memory)

For web frameworks where you have the file content in memory:

```python
from upload_sentinel import UploadSentinel

sentinel = UploadSentinel(allowed_extensions=[".pdf"])

file_content = b"%PDF-1.7\n%%EOF\n"  # the bytes your framework received
result = sentinel.validate_bytes(
    data=file_content,
    filename="report.pdf",            # the name the client sent; never trusted
    content_type="application/pdf",   # optional; checked only with allowed_content_types
)
print(result.passed)
```

### Rewrite Images

With `rewrite_images: true` the validator checks that an image re-encodes cleanly and writes nothing to disk. To get the clean bytes (metadata and trailing data stripped) and store those instead of the original:

```python
from upload_sentinel.sanitizers.image import rewrite_image  # needs upload-sentinel[image]

with open("photo.jpg", "rb") as f:
    uploaded_bytes = f.read()

clean_bytes = rewrite_image(uploaded_bytes)  # store these instead of the original
```

The output is rebuilt from the pixels alone, in the same format. It keeps the palette and transparency and is turned upright as the EXIF orientation says. It drops every piece of metadata, the ICC colour profile included, so colours stored in another profile may shift. Only the first frame or page is kept, so an animated GIF, PNG or WebP, or a multi-page TIFF, comes out as one still image. TIFFs are written deflate-compressed.

### Generate Safe Filenames

```python
from upload_sentinel.sanitizers import content_disposition, generate_filename, sanitize_filename

# OWASP-recommended: replace with a generated name
safe_name = generate_filename("user_upload.pdf")
# → "a1b2c3d4e5f6789012345678abcdef01.pdf"

# Alternative: sanitize the original name
clean_name = sanitize_filename("../../etc/passwd.pdf")
# → "passwd.pdf" (directory components are stripped)
# Only the original's final extension is kept as an extension: "payload.php.jpg" → "payload_php.jpg"

# When serving the file back: a safe Content-Disposition header value (RFC 6266)
header = content_disposition("résumé.pdf")  # e.g. response.headers["Content-Disposition"] = header
# → 'attachment; filename="r_sum_.pdf"; filename*=UTF-8\'\'r%C3%A9sum%C3%A9.pdf'
```

## HTTP Service (any language)

Not using Python? Run Upload Sentinel as a small service and call it over HTTP from Java, Go, Node, or anything else.

```bash
pip install 'upload-sentinel[serve]'
upload-sentinel serve -p upload-sentinel.yaml --port 8080
```

Or with Docker (mount your own policy over the default):

```bash
docker build -t upload-sentinel .
docker run -p 8080:8080 -e UPLOAD_SENTINEL_API_KEY=changeme \
  -v "$PWD/upload-sentinel.yaml:/etc/upload-sentinel/policy.yaml:ro" upload-sentinel
```

```bash
curl -H 'X-API-Key: changeme' -F file=@resume.pdf http://localhost:8080/v1/validate
```

| Endpoint | Description |
|---|---|
| `POST /v1/validate` | multipart form, field `file`. Returns the same JSON as `scan --json` (one object). **Always 200 when the request was valid; check `passed`.** |
| `GET /healthz` | Liveness check, never needs a key. |

**Status codes**

- **`401`:** bad or missing API key.
- **`413`:** the file is larger than the policy's `file_size.max` (default 10MB).
- **`422`:** no `file` part, more than one, a part that names its filename more than once or in the `filename*` form, or a filename that is not UTF-8.
- **An empty filename is not a `422`:** it gets `200` with a failing `filename_empty` finding.
- **The filename checked** is the one the client sent, before the multipart parser shortens a Windows path.

**Send each part's Content-Type** when the policy has `content_types.allowed` (the Docker image's default policy, [`examples/policy.yaml`](examples/policy.yaml), does). A part without one fails `content_type_allowlist` (high).

- **curl** guesses the type from the extension for only a few types, such as `.pdf`, `.png` and `.jpg`; name any other: `-F 'file=@report.docx;type=application/vnd.openxmlformats-officedocument.wordprocessingml.document'`.
- **python-requests** sends no type unless you give it in a `(name, bytes, type)` tuple: `requests.post(url, headers={"X-API-Key": key}, files={"file": ("resume.pdf", data, "application/pdf")})`.
- **The Java example below** sets it from `contentType`.

**Safe defaults**

- **A policy is required** (`-p` or `UPLOAD_SENTINEL_POLICY`). The server won't run with implicit rules.
- **An API key locks it down.** Set `UPLOAD_SENTINEL_API_KEY` to require `X-API-Key: <key>` or `Authorization: Bearer <key>` on `/v1/validate`.
- **Without a key it only listens on `127.0.0.1`.** `serve` refuses any other `--host` (the Docker image uses `0.0.0.0`) unless a key is set, or you pass `--allow-unauthenticated` because something in front of it already controls access.
- **Uploads aren't stored.** The validators work on bytes in memory; the one exception is the command scanner's opt-in `input: file` mode (below). The multipart parser may spool a large upload to a temporary file while it is received.
- **The Docker image runs as a non-root user** and works with a read-only root filesystem plus a `/tmp` tmpfs (see `docker-compose.yml`).

**Scaling**

- **Many uploads at once:** checks run one at a time per process, so add worker processes with `--workers N` (or `UPLOAD_SENTINEL_WORKERS=N`, which also works with the Docker image). About one per CPU core is a good start.
- **How long one upload takes:** in our measurements at the default limits, at most about two seconds of CPU for files built to be slow, and milliseconds for ordinary ones. A malware scanner adds its own time.
- **Repeated uploads (optional cache):** `--cache-size N` (or `UPLOAD_SENTINEL_CACHE_SIZE`; `cache_size=N` in Python) reuses the findings for an upload seen before, matched by its bytes, name and content type.
  - The malware scan still runs every time, since signatures change.
  - It holds at most N results and 32 MB per process, and skips results over 64 KB. Each worker keeps its own.
  - **Off by default:** a cached answer comes back faster, so someone who can time requests could tell whether a file was uploaded recently.

**Use it alongside your own rules,** not instead of them: serve uploads from outside the web root, generate your own filenames, and keep the service off the public internet.

### Java example

```java
HttpClient client = HttpClient.newHttpClient();
String boundary = UUID.randomUUID().toString();
byte[] head = ("--" + boundary + "\r\nContent-Disposition: form-data; name=\"file\"; filename=\""
        + originalName + "\"\r\nContent-Type: " + contentType + "\r\n\r\n").getBytes(UTF_8);
byte[] tail = ("\r\n--" + boundary + "--\r\n").getBytes(UTF_8);
HttpRequest req = HttpRequest.newBuilder(URI.create("http://upload-sentinel:8080/v1/validate"))
    .header("Content-Type", "multipart/form-data; boundary=" + boundary)
    .header("X-API-Key", apiKey)
    .POST(HttpRequest.BodyPublishers.ofByteArrays(List.of(head, fileBytes, tail)))
    .build();
JsonNode result = mapper.readTree(client.send(req, BodyHandlers.ofString()).body());
if (!result.get("passed").asBoolean()) { /* reject the upload */ }
```

## Policy File

Upload Sentinel uses a YAML policy file to configure which OWASP controls to enforce:

```yaml
version: "1"
rules:
  extensions:
    mode: allowlist
    allowed: [".pdf", ".docx", ".png", ".jpg", ".jpeg"]
    check_double_extensions: true
    check_null_bytes: true

  content_types:
    allowed:
      - application/pdf
      - image/png
      - image/jpeg

  file_size:
    max: "10MB"

  filename:
    check: true         # run the filename checks (nothing is renamed; see "Generate Safe Filenames")
    max_length: 200

  magic_bytes:
    enabled: true
    require_signature: false  # true: fail types with no known signature, such as .txt

  content:
    check: true
    rewrite_images: false
    block_active_content: false  # true: fail documents with macros, scripts or embedded files
    block_csv_formulas: false    # true: fail .csv/.tsv cells a spreadsheet would run as formulas
    max_unpacked_size: "100MB"   # archives, nested ones included
    max_compression_ratio: 100
    max_archive_entries: 10000
    max_archive_depth: 3         # levels of ZIPs opened; the upload is level 1
```

- **Write numbers as plain decimals**, such as `10` or `2.5`, and sizes as bytes or a quoted string such as `"10MB"`. YAML 1.1 would read `010` as 8, `0x10` as 16 and `1:00:00` as 3600, so a number written in octal, hex, binary or base 60, or with underscores (`1_000`), anywhere in a policy, is an error. Quote it if you meant text.
- **The Content-Type is checked only against `content_types.allowed`.** Without that list, the type the client sent (`--content-type`, `content_type=`) is not checked at all. With it, a file sent without one fails, so the CLI needs `--content-type` and HTTP clients must send each part's type (see [HTTP Service](#http-service-any-language)).

## Malware Scanning (optional)

Off by default. Turn it on with a `malware` section, using a ClamAV daemon, your own YARA rules, an ICAP server, a scanning API or a command-line scanner:

```yaml
rules:
  malware:
    engine: clamd              # other engines below
    address: "127.0.0.1:3310"  # clamd: host:port or a Unix socket path
    timeout: 10                # seconds per scan
```

```yaml
rules:
  malware:
    engine: yara               # pip install 'upload-sentinel[yara]'
    rules_path: ./rules        # a rule file, or a directory of .yar/.yara files
```

```yaml
rules:
  malware:
    engine: icap               # any antivirus or DLP product that speaks ICAP
    url: "icaps://av.internal/avscan"   # icaps:// is TLS (port 11344); icap:// is plain (1344)
    tls:
      ca_file: certs/internal-ca.pem   # optional: trust a private CA too
      cert_file: certs/sentinel.pem    # optional: a client certificate, for mutual TLS
      key_file: certs/sentinel-key.pem
      key_password_env: SENTINEL_KEY_PASS   # only for an encrypted key; never in the policy
```

```yaml
rules:
  malware:
    engine: http               # a vendor's REST scanning API
    url: "https://scanner.example.com/v1/scan"
    http:
      verdict_field: result.status        # dotted path into the JSON reply
      clean_values: [clean]
      detected_values: [infected, malicious]
      signatures_field: result.threats    # optional
      api_key_env: SCANNER_API_KEY        # the key is read from this variable, never the policy
```

```yaml
rules:
  malware:
    engine: command            # a command-line scanner, no shell
    command:
      argv: [clamdscan, --no-summary, "-"]
      signature_pattern: ": (.+) FOUND$"   # optional, names what was found
      # input: file            # for scanners that only take a path: put {file} in argv
      # pass_env: [CLAMD_CONF] # the program sees only PATH, HOME, locale and temp variables
```

`engine: command` runs a program, so a policy is not enough on its own: also set `UPLOAD_SENTINEL_ALLOW_COMMAND=1` in the environment of the CLI or service, or start-up stops. That way, someone who can only edit a policy file cannot make the service run programs.

From Python, pass a scanner from `upload_sentinel.scanners`: `UploadSentinel(scanner=ClamdScanner("127.0.0.1:3310"))`, or `YaraScanner("rules/")`, `IcapScanner(...)`, `HttpScanner(...)`, `CommandScanner(...)`.

**ICAP** (`IcapScanner`): any antivirus or DLP product that speaks ICAP (RFC 3507). The service path is vendor-specific.

- **Passes only** on `ICAP/1.0 204` with no threat header and no folded header line.
- **A detection** is a threat header: `X-Infection-Found`, `X-Virus-ID` or `X-Violations-Found`.
- **Anything else fails the upload,** including a `200` that names no threat.
- **TLS:** `icaps://` (port 11344 by default) checks the certificate and host name; `ca_file=` adds a private CA. Plain `icap://` is unencrypted, so keep that server on a private network, like clamd.

**HTTP API** (`HttpScanner`): POSTs the file to a scanning API and reads the verdict from its JSON reply.

```python
import os

from upload_sentinel.scanners import HttpScanner

scanner = HttpScanner(
    "https://scanner.example.com/v1/scan",
    verdict_field="result.status",        # dotted path into the JSON reply
    clean_values=["clean"],
    detected_values=["infected"],
    signatures_field="result.threats",    # optional
    api_key=os.environ.get("SCANNER_API_KEY"),
)
```

- **Passes only** on HTTP 200 with JSON whose verdict matches a clean value, with the same type.
- **Fails the upload:** an unknown verdict, any other status, a redirect (never followed), a reply over 1 MiB, or a clean verdict that names a signature.
- **HTTPS is required,** with the certificate checked (`ca_file` adds a private CA; in a policy it goes in the `tls` mapping, as for ICAP). Plain `http://` is allowed only to `localhost`, for a sidecar.
- `body="multipart"` sends a form field (`file_field`) instead of raw bytes. The real filename is never sent.

**Mutual TLS:** for servers that demand a client certificate, `IcapScanner` and `HttpScanner` take `cert_file=`, `key_file=` and `key_password=`.

**Command line** (`CommandScanner`): runs a scanner program and reads the verdict from its exit code, for example `CommandScanner(["clamdscan", "--no-summary", "-"], signature_pattern=r": (.+) FOUND$")`.

- **No shell:** `argv` is a list, and the program is found on `PATH` once, at start-up.
- **Exit codes:** 0 is clean and 1 is a detection by default (`clean_exit_codes`, `detected_exit_codes`).
- **Fails the upload:** any other code, a signal, a timeout, a program that won't start, or a clean exit whose output matches `signature_pattern` (or, with one set, runs past the 1 MiB that is searched).
- **Input:** the bytes go to stdin. For scanners that only take a path, `input="file"` is the **one exception to "nothing is written to disk"**: a private temporary file (mode 0600, random name, never the upload's filename) replaces `{file}` in `argv` and is deleted after every scan, whatever the outcome.

### Bring your own scanner

Any engine works from Python, not just the built-in ones: a vendor SDK, an internal scanning service, a hash blocklist. Write a class with one method, `scan(data: bytes) -> list[str]`, and pass it as `scanner`. It follows the `Scanner` protocol in `upload_sentinel.scanners`:

- Return the names of what matched. An empty list means nothing matched, and it is the **only** answer that passes.
- Raise on any problem (unreachable, timed out, unexpected reply). The upload then fails with `malware_scan_failed`.
- Anything else, such as `None`, `"CLEAN"`, a tuple or a vendor's own verdict object, also fails the upload. Translate the vendor's answer into a list yourself.
- Enforce your own timeout, and send the bytes as they are: never write the upload to disk.
- It runs after the other checks, on the calling thread. The built-in scanners instead start first, on their own thread, so their wait overlaps the other checks; the findings come out in the same order either way.

<!-- example: custom-scanner -->
```python
import hashlib

from upload_sentinel import UploadSentinel


class HashBlocklistScanner:
    """Block files whose SHA-256 is on a known-bad list."""

    def __init__(self, bad_sha256: list[str]) -> None:
        self.bad = {h.lower() for h in bad_sha256}

    def scan(self, data: bytes) -> list[str]:
        digest = hashlib.sha256(data).hexdigest()
        return [f"blocklist:{digest}"] if digest in self.bad else []


KNOWN_BAD = b"%PDF-1.7 pretend this is a known-bad file"
sentinel = UploadSentinel(
    allowed_extensions=[".pdf"],
    scanner=HashBlocklistScanner([hashlib.sha256(KNOWN_BAD).hexdigest()]),
)
result = sentinel.validate_bytes(KNOWN_BAD, "report.pdf")
print(result.passed)  # False: malware_detected
```

Custom scanners run inside your application with its full permissions, so treat them like any other dependency. To use one from a policy file, the CLI or the HTTP service, register it as below.

### Registering a scanner for policy files

An installed package can make its own scanner available to policy files, and so to the CLI, the HTTP service and the Docker image. Register a factory (a class like the one above, or a function that returns such an object) under the `upload_sentinel.scanners` entry-point group:

```toml
# pyproject.toml of your package
[project.entry-points."upload_sentinel.scanners"]
acme = "acme_av.scanner:AcmeScanner"
```

```yaml
rules:
  malware:
    engine: acme               # the entry-point name, never an import path
    timeout: 10                # passed to the factory as timeout=
    options:                   # passed as keyword arguments: strings, numbers, booleans
      url: "http://acme-av:8080"
```

`scan` raises when it cannot give a verdict, and the upload then fails closed. An unknown name, two packages registering the same name, a factory that raises or an object without `scan` all stop start-up. A plugin can never take the name `clamd`, `yara`, `icap`, `http` or `command`: if an installed package tries, start-up stops. Installing a plugin means trusting its code, as with any dependency.

What to know:

- **It fails closed.** A detection is `malware_detected` (critical). An unreachable or slow engine, an unusable reply, or a file too large to scan is `malware_scan_failed` or `malware_not_scanned` (high), so the upload fails. Only an empty answer from the engine passes, and that means "nothing matched", not "safe".
- **Mistakes in the section stop start-up**, not scanning: a typo, a missing engine, a YARA rule set with no public rule or a syntax error. A ClamAV daemon, ICAP server or scanning API that is down is only noticed per upload; a missing API key or key password variable, a client certificate that will not load, a missing command-line program or a missing `UPLOAD_SENTINEL_ALLOW_COMMAND=1` stops start-up.
- **Run clamd where only your services can reach it.** The daemon accepts files from anyone who can connect.
- **Keep `file_size.max` at or below clamd's `StreamMaxLength`.** Its default has changed between ClamAV versions (10M, 25M, then 100M), so check your `clamd.conf`. The example uses 20MB.
- **YARA rules are trusted configuration.** Keep them where uploads can never be written.
- **Try it:** [`examples/clamav/`](examples/clamav/) is a docker-compose file that runs the service next to a ClamAV container. Its first start downloads signatures and takes a few minutes. ClamAV only detects the EICAR test string when it is the whole file.

Content checks (archives, SVG, image polyglots, HTML) are on by default in the library, policy files and CLI. Disable them with `check_content=False`, `content: {check: false}`, or `--no-content`.

## Framework Integration

Upload Sentinel works with any Python web framework. See the `examples/` directory for complete integration examples:

- **Flask**: [`examples/flask_example.py`](examples/flask_example.py)
- **FastAPI**: [`examples/fastapi_example.py`](examples/fastapi_example.py)

### Flask (Quick Example)

```python
from pathlib import Path

from flask import Flask, request

from upload_sentinel import UploadSentinel
from upload_sentinel.sanitizers.filename import generate_filename

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024  # cap the request before it is read
sentinel = UploadSentinel.from_policy("upload-sentinel.yaml")

@app.route("/upload", methods=["POST"])
def upload():
    file = request.files["file"]
    data = file.read()
    result = sentinel.validate_bytes(
        data=data,
        filename=file.filename,
        content_type=file.content_type,
    )
    if not result.passed:
        return {"error": "Validation failed", "findings": [
            {"check": f.check, "message": f.message}
            for f in result.failed_checks
        ]}, 422

    safe_name = generate_filename(file.filename)
    Path("uploads", safe_name).write_bytes(data)  # exactly the bytes that were validated
    return {"filename": safe_name}, 201
```

## JSON Output

For CI/CD integration:

```bash
upload-sentinel scan -p policy.yaml upload.pdf --json
```

```json
[
  {
    "filename": "upload.pdf",
    "file_size": 245891,
    "passed": true,
    "findings": [
      {
        "check": "null_byte_injection",
        "severity": "info",
        "message": "No null-byte injection detected",
        "passed": true,
        "owasp_reference": "Extension Validation",
        "details": null
      }
    ]
  }
]
```

Every check appears in `findings`, passed or not (only the first is shown here).

## What Gets Caught

Examples of what fails (with the default severities):

| Attack | Check | Severity |
|---|---|---|
| `shell.php` where only images are allowed | Extension allowlist | CRITICAL |
| `payload.php.jpg` (double extension) | Double extension detection | CRITICAL |
| `shell.php%00.jpg` (null byte injection) | Null byte detection | CRITICAL |
| `shell%2ephp`, or `shell.php` with a no-break space after it (names that become `shell.php` once an application decodes or cleans them) | Extension checks on every form of the name | HIGH |
| PHP code in a `.png` file | Magic bytes mismatch | HIGH |
| SVG with `<script>` tags | SVG script detection | CRITICAL |
| Zip bomb (high compression ratio) | Archive bomb detection | CRITICAL |
| `../../etc/passwd` (path traversal) | Filename path traversal | CRITICAL |
| Archive with path traversal entries | Zip Slip detection | CRITICAL |
| `.exe` in a ZIP archive | Dangerous archive contents | HIGH |
| A ZIP renamed `notes.txt` holding `../../evil.php` | Zip Slip detection (archives are found by their bytes) | CRITICAL |
| A `.png` inside a ZIP that holds PHP | Archive entry type mismatch | HIGH |
| An executable renamed `notes.txt` | Text content check | HIGH |
| `invoice[U+202E]fdp.exe` (right-to-left override) | Dangerous filename characters | HIGH |
| 500MB file on a 10MB limit | File size enforcement | HIGH |
| `CON.txt` (Windows reserved name) | Reserved name check | HIGH |
| `WEB~1.CON` (the form of a Windows short name) | Reserved name check | HIGH |

## Limitations

Upload Sentinel is one layer of defence, not a complete one. A pass means no critical or high check failed, not that the file is safe. Know what it does not do:

**It is not a malware scanner by default.**
- Signatures, content scans and MIME maps are best-effort checks for the attacks the OWASP cheat sheet describes.
- Antivirus is opt-in: set `rules.malware` (see [Malware Scanning](#malware-scanning-optional)). A clean result means the engine matched nothing, and an unreachable engine fails the upload.

**SVG and image scans are pattern matching, not parsing.**
- The SVG scan fails event handlers, script and embedding elements (`<script>`, `<foreignObject>`, `<iframe>`...) under any namespace prefix, `javascript:`/`vbscript:` URIs even when spelled with character references, external `href`s, XSLT style sheets, entity declarations, and encodings it cannot read.
- **It errs towards failing,** so harmless SVGs can fail: text such as ` onset=` in a `<text>` element, or, in an SVG that animates an `href` between `#` fragments, another animation's `by=` value (any `to`, `from`, `by` or `values` that is not a fragment).
- **The image scan looks for a few markers,** not for every way to write code: `<script`, `javascript:`, `<html`, `<?php`, a server-side include, and a short PHP tag (`<?=` or `<?` and white space) followed by 16 printable bytes. Code written to avoid those markers passes, so never let a server execute or include an uploaded image.
- **It is not a parser.** Reject user-supplied SVG, sanitise it with a real sanitiser, or serve it as a download or from a sandboxed origin.
- It does not look at CSS (`@import`, `url(...)`) or at XHTML elements inside the SVG (`<meta http-equiv>`, `<img src>`); a browser rendering the SVG as a page can still fetch or navigate through them.

**The built-in blocklist is a backstop, not a policy.**
- **A name is judged under each form it may be stored as:** the name sent, its percent-decoded forms, and each of those with Unicode compatibility characters turned into ASCII and everything but ASCII letters, digits, `.`, `_` and `-` removed. So a harmless name can fail: `notes.py (1).txt` reads as `notes.py1.txt` and passes, but `backup.sh~.txt` reads as `backup.sh.txt` and fails `double_extension`. With no allowlist, an extension with characters outside ASCII fails too, since the list cannot judge it.
- With no allowlist, [`spec/data/dangerous_extensions.json`](spec/data/dangerous_extensions.json) blocks server-side scripts, files that Windows, macOS, Linux or Android can launch or install (disk images and app packages included), macro-enabled Office files, HTML-like types and query or connection files a spreadsheet opens. `.htaccess`, `.htpasswd`, `.user.ini` and `php.ini` are blocked by name.
- The same list applies to entries inside ZIP-based files, so a `.docx` that embeds a macro-enabled workbook fails `archive_dangerous_contents`.
- **XML-family files are neither blocked nor scanned for script:** `.xml`, `.xsl`, `.xslt`, `.rdf`, `.rss`, `.atom`, `.mml` and `.kml` are not on the list, because Office and OpenDocument packages are made of them. The SVG scan runs only on `.svg` names, so an SVG uploaded as `.xml` is not scanned either. A browser that opens one served from your origin as XML can run script in it. Use an allowlist, and serve uploads as downloads or from another origin.

**Signature checks only cover known types.**
- Magic bytes are verified for the extensions listed in [`spec/data/signatures.json`](spec/data/signatures.json).
- Any other extension (such as `.txt`, `.csv`, `.json` or `.html`) gets a LOW "cannot verify" finding from this check. Allow only extensions you can verify, or set `require_signature` to fail them.
- **Text types are checked by content instead** (`text_content`, on with the content checks). A `.txt`, `.md`, `.csv`, `.json`, `.yaml`, `.log` or other extension in `text_content` of [`spec/data/rules.json`](spec/data/rules.json) fails if it starts like another type (an executable, an image...), has a PDF header in its first 1 KB, or holds NUL bytes.
- Text in UTF-8, or in a single-byte encoding such as Windows-1252 from a spreadsheet export, passes. UTF-16 and UTF-32 need a byte order mark; without one their NUL bytes fail the file.
- It tells text from binary data; it does not judge what the text says (a script saved as `.txt` is still text).

**Content scans mostly follow the file's extension.**
- Images, SVG, HTML and CSV are inspected according to what the filename says, so use an allowlist rather than a blocklist alone.
- **ZIPs are found by their bytes, under any name:** data that starts with a ZIP local file header, or has a ZIP end record in its last 65,557 bytes (where ZIP readers look), gets the archive checks. That covers a ZIP renamed `.txt`, one appended to an image, and ZIP-based formats such as `.epub` and `.apk`.
- **Other archive formats are found at set positions:** a signature at the start of the file (ISO 9660 images at byte 32,769), or a tar header at any 512-byte boundary in the first 8 KB. [`spec/SPEC.md`](spec/SPEC.md) §4.6 and `uninspected_archive_signatures` in [`spec/data/rules.json`](spec/data/rules.json) give each one.

**Archive checks read ZIPs, three levels deep.**
- Every entry is decompressed (with a cap) to confirm the size and CRC it declares. Entry names follow the same rules as uploaded names.
- ZIPs inside, found by their bytes, are opened the same way down to three levels, sharing one size, ratio and entry-count budget. Deeper ZIPs, or another archive format inside, fail `archive_nesting`.
- A file inside must match its extension's signature when it has one (`archive_type_mismatch`), so a `.png` entry holding PHP fails. `.xml` and `.svg` entries are exempt, since their signature (an XML declaration) is optional. Entries with a text extension (`.txt`, `.csv`, `.json`, ...) must hold text, as uploads must. Other entries without a signature are not type-checked.
- **Some valid ZIPs fail `archive_integrity`:** encrypted entries, compression other than stored or deflate, and stored entries followed by a data descriptor, as streaming writers make them (Go's `zip.Store`, Python's `zipfile` writing to a stream). Deflated entries with a data descriptor pass.
- **Other formats are not parsed;** they fail `content_not_inspected`, also when renamed. Recognised by their bytes: gzip, 7-Zip, RAR, xz, raw LZMA, Zstandard, bzip2, tar (any format), Cabinet, ARJ, lzip, Unix compress, ar and Debian packages, cpio, LZ4, LHA and ISO images. Use a document sanitiser or antivirus for what is inside.
- **A few uncompressed TIFFs fail `content_not_inspected`:** a small share, mostly synthetic or very dark images from some writers, can be taken for a raw LZMA stream, which is not parsed.

**`validate_bytes` cannot cap what you already read.**
- Uploads over `max_file_size` (10 MB by default) fail, and `validate(path)` and the HTTP service never read past that limit.
- `validate_bytes` is given the whole buffer, so cap the request size yourself before reading an upload into memory.

**Active content in documents is opt-in** (`block_active_content`) and needs pikepdf (`pip install 'upload-sentinel[pdf]'`). Turning it on without pikepdf stops start-up rather than skipping the check.
- By default a PDF with JavaScript or an embedded file, or an Office file with macros, passes. Real forms, portfolios and spreadsheets use these, which is why it is off.
- When on, it fails:
  - **PDF:** any object using one of the names in `active_content.pdf_names` ([`spec/data/rules.json`](spec/data/rules.json)): JavaScript (`/JavaScript`, `/JS`), launch actions (`/Launch`), embedded files (`/EmbeddedFile`, `/EmbeddedFiles`, `/EF`, `/FileAttachment`), `/GoToE`, `/RichMedia`, XFA forms (`/XFA`), additional actions (`/AA`), and form submit and import actions (`/SubmitForm`, `/ImportData`). Every object is read with pikepdf, object streams included. An encrypted or damaged PDF, one using LZW, or one too large to read within the archive limits, fails too.
  - **Not flagged in a PDF:** links and navigation (`/URI`, `/GoTo`, `/GoToR`) and `/OpenAction` itself; an open action that runs JavaScript fails through `/JS`.
  - **Office:** VBA macro projects and their signatures (found by part name, relationship or content type), Excel 4.0 macro and dialog sheets, attached toolbars, ActiveX controls (found by folder, relationship, content type or the control's own `ocx` element), embedded OLE objects, embedded macro-enabled documents, templates or objects loaded from elsewhere (external template, OLE object, subdocument and frame relationships), DDE and DDEAUTO fields in Word, and DDE links in Excel. Its XML parts are read with an XML parser; one that is not well-formed or declares a DTD fails, and so does a part stored in interleaved pieces.
  - **OpenDocument:** `Basic` and `Scripts` folders at the top of the package, and scripts or macro bindings in any XML part of a package or in a flat (single XML file) OpenDocument file: event bindings, libraries and modules. The empty script elements LibreOffice writes in every document pass. A part that is not well-formed XML fails.
  - **RTF:** embedded objects (any `\obj...` control word), and nothing else. A file or Office part is RTF if it is named `.rtf` or starts as Word accepts RTF (`{\rt`, after any white space or byte order marks).
  - **Legacy binary Office** (`.doc`, `.xls`, `.ppt`, or any file that starts with the OLE compound file signature): always, since it cannot check them.
  - **Inside:** a document embedded in an Office file, or held in a ZIP, down to the archive depth limit.
- **Outside this check:** flat OPC files (an Office document saved as one `.xml` file), RTF fields and templates, and ribbon customisations (`customUI` parts), which pass. It looks only for the items listed above, so a document sanitiser is still the stronger control.
- **Very long PDFs can fail.** A PDF with more than 100,000 objects or 1,000,000 values to parse fails rather than being read, and long documents can reach that: a clean PDF of about 650 pages exported by LibreOffice did.
- With it on, upload-sentinel lowers qpdf's process-wide decoding memory limits (`pikepdf.settings`, Flate among them) to 100 MB per stream, unless they are already lower. This also applies to other code in the same process that uses pikepdf.

**CSV formula injection is opt-in** (`block_csv_formulas`).
- By default a `.csv` or `.tsv` whose cell starts with `=`, `+`, `-` or `@` passes. A spreadsheet opening it would run that cell as a formula, which can leak data or run commands through DDE.
- When on, plain numbers like `-1200` pass, but phone numbers like `+1 555 0100` and handles like `@name` at the start of a cell fail, which is why it is off.
- If you export uploaded data to CSV, also escape cells on the way out, as OWASP recommends.

**Storage and serving are yours to get right.** Upload Sentinel documents these but cannot enforce them.
- Store uploads outside the web root, generate your own storage names, and keep filesystem permissions tight.
- **Serve uploads with `X-Content-Type-Options: nosniff`, an explicit `Content-Type` and `Content-Disposition: attachment`,** ideally from a separate origin. A browser may sniff a file served without a Content-Type and render it as HTML. [`content_disposition`](#generate-safe-filenames) builds a safe header value.

**Image size comes from the header, not by decoding.**
- Images over `content.max_image_pixels` (50 megapixels by default) fail, and so does a header that cannot be read, before anything decodes the image.
- **What is read:** PNG, the `IHDR` chunk (a second one before the image data is unreadable); GIF, the screen and every frame, so a frame past the screen's edge counts; JPEG, its one frame header (a second one, before or after the first scan, is unreadable); BMP, its header; WebP, the canvas, and every bitstream and animation frame must fit in it; TIFF, the largest page, SubIFDs included, with a tile larger than its page counting as the page's size.
- This does not prove the rest of the file is a valid image.

**Image rewriting is optional** and needs Pillow (`pip install 'upload-sentinel[image]'`). Turning it on without Pillow stops start-up rather than skipping the check.
- **Rewriting keeps the picture, so it keeps pixel and palette bytes.** `rewrite_image` scans its output with the image patterns and raises `ValueError` if one is still there, rather than return it.
- `rewrite_image` keeps only the first frame or page, turns the image upright as its EXIF orientation says, and drops all metadata, ICC colour profiles included, so colours may shift (see [Rewrite Images](#rewrite-images)).

For how these limits line up with OWASP ASVS file-handling requirements, see [docs/asvs-mapping.md](docs/asvs-mapping.md).

Found a bypass? Please report it privately, see [SECURITY.md](SECURITY.md).

## Specification and conformance

Behaviour is defined language-neutrally in [`spec/SPEC.md`](spec/SPEC.md), with shared data in `spec/data/`, a policy [JSON Schema](spec/policy.schema.json) and a corpus of conformance vectors in `spec/vectors/`. The Python package is the reference implementation; any other implementation must pass the same vectors.

## Development

```bash
git clone https://github.com/AderCode/upload-sentinel.git
cd upload-sentinel
pip install -e ".[dev]"
pytest
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the full workflow, how the spec and conformance vectors fit in, how to report security issues, and our guidelines on pull request size and AI-assisted contributions. The repository is set up for [Claude Code](https://claude.com/claude-code) (`.claude/`: project instructions, workflow hooks and skills).

## License

MIT

## Acknowledgments

Built on the [OWASP File Upload Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html) by the OWASP Foundation.
