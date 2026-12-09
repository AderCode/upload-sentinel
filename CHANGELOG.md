# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows
[Semantic Versioning](https://semver.org); while it is pre-1.0, a minor version may include
breaking changes, which are called out here.

## [Unreleased]

### Security

- Loading a file from disk no longer trusts a size measured before reading: if the file grew while being read, it is now treated as truncated (content checks fail closed) instead of being inspected as if complete.
- A ZIP with data before its first entry or after its end record (for example a second archive hidden in the end record's comment, or one archive appended to another) now fails as `archive_integrity`. This closes the case where a reader that takes the last end record and one that walks the entries in order see two different archives at the edges of the file. Entries must also tile the file with no gaps, and each local header must agree with the central directory (name, method, flags, sizes), so an entry the directory does not list can no longer hide between entries. Entries that use a data descriptor are also inflated (in small pieces, stopping at their declared size, and only when the archive's declared sizes are within its limits) and must end exactly where the directory says, with a matching CRC and descriptor, so data cannot hide inside one; stored, bzip2, LZMA and encrypted entries with a descriptor are rejected. The end record must also confirm the directory offset and entry count that were parsed. I checked archives from Python, Info-ZIP and bsdtar, including streaming and ZIP64 output, and they pass. Padding between entries is rejected.

### Added

- A ZIP entry that is a symbolic link is now a HIGH `archive_symlink` finding (ASVS 5.2.5). It reads the Unix mode in the central directory, so a link entry that an extractor would recreate is now rejected. Links defined any other way (extra fields) and non-ZIP formats are not detected.
- `examples/clamav/`: a docker-compose example running the HTTP service next to a ClamAV daemon, and a README section on malware scanning.
- Policy files can turn on malware scanning: `rules.malware` with `engine: clamd` (optional `address`, `timeout`) or `engine: yara` (`rules_path`, `timeout`). It is off unless the section is present, the policy schema and strict parser reject typos, a missing engine and keys for the other engine, and an unusable YARA rule set stops start-up. The CLI (`--policy`) and the HTTP service use it, and `audit` reports an "Antivirus / Sandbox" control.
- `upload_sentinel.scanners.YaraScanner`: a YARA engine for the malware check (`pip install 'upload-sentinel[yara]'`). Rules come from a file, a directory of `.yar`/`.yara` files or a string, are compiled once at start-up, and a broken, empty or `include`-using rule set is an error instead of a scanner that says clean. A timeout or engine error is a scan failure.
- `upload_sentinel.scanners.ClamdScanner`: a ClamAV engine for the malware check. It speaks clamd's INSTREAM protocol over TCP or a Unix socket using only the standard library (no extra dependency), enforces one total time budget per scan, and treats anything but an exact `OK` or `FOUND` reply as a scan failure.
- Optional malware check: `UploadSentinel(scan_malware=scanner)` passes the file's bytes to a `Scanner` (an engine such as ClamAV or YARA, supplied by the integrator) and fails closed on a detection, an error, an unusable reply or a file too large to scan. Off by default; no engine ships yet.

## [0.1.0] - 2026-12-09

First release (alpha).

### Added

- Library, command line (`scan`, `init`, `audit`, `serve`) and HTTP service (`POST /v1/validate`,
  API key, request-size limit) that validate uploads against the OWASP File Upload Cheat Sheet:
  extension allowlist/blocklist, double extensions, null bytes, Content-Type, size limits,
  filename sanitisation, magic bytes, and content checks (ZIP bombs, Zip Slip, SVG scripts, image
  polyglots, HTML).
- Docker image (non-root, health check) and a development container.
- A language-neutral specification (`spec/SPEC.md`), shared data tables, a policy JSON Schema
  and 200+ conformance vectors, with a Python runner.
- Property-based tests (Hypothesis) for the validators' core invariants.
- `CONTRIBUTING.md`, `SECURITY.md`, a pull request template, and Claude Code project settings
  (instructions, workflow hooks and skills).

### Security

- A ZIP entry name containing a NUL byte is rejected (`archive_integrity`); Python's zip reader
  truncates such names, which could hide an entry's real extension or path.
- Trailing dots and spaces in a filename are ignored when finding its extension (Windows ignores
  them), so `shell.php.` can no longer evade an extension check or skip the content checks.
- Content checks fail closed: an unparseable archive, a UTF-16/32 SVG, and a file too large to
  inspect are all rejected rather than passed.
- Filenames: a trailing newline no longer passes the character check; control characters and
  empty names fail; reserved names are matched on the part before the first dot (`CON.tar.gz`).
- Policy files are parsed strictly: unknown keys, wrong types, empty allowlists and mode/list
  mismatches are errors instead of silently disabling a control.
- `validate_bytes` no longer writes to disk, which removes a path-handling attack surface.

### Changed

- Requires Python 3.10 or newer.
- Content checks are on by default.
- Validators take an `UploadInput` (filename, bytes, content type) instead of a path.

[Unreleased]: https://github.com/AderCode/upload-sentinel/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/AderCode/upload-sentinel/releases/tag/v0.1.0
