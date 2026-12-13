# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows
[Semantic Versioning](https://semver.org); while it is pre-1.0, a minor version may include
breaking changes, which are called out here.

## [Unreleased]

### Upgrading from 0.2

0.3.0 has breaking changes. In short:

1. **Python 3.11 or newer.** Python 3.10 has reached end of life and is no longer supported; pip will not install 0.3.0 on it.
2. **Python API.** Pass `UploadSentinel(...)` options by keyword. Rename `sanitize_filename=` to `check_filename=` and `scan_malware=` to `scanner=`, and `Policy.sanitize_filename` to `Policy.check_filename`. `ValidationResult.score` is gone (use `passed` and `failed_checks`), and so is `FilenameValidator.generate_safe_name()` (use `upload_sentinel.sanitizers.generate_filename()`).
3. **Policy files.** Rename `rules.filename.sanitize` to `rules.filename.check`. `rules.extensions.mode` without the list it names is now an error. So is a list key with no value (`allowed:` alone), and an extension entry that is not one extension (`*.pdf`, `tar.gz`).
4. **Limits that are now on by default.** Files over 10 MB, empty files and images over 50 megapixels fail. Raise `max_file_size` or `max_image_pixels` if you accept more; `max_file_size=None` is now an error.
5. **The extension check always runs.** With no allowlist, the built-in list of dangerous extensions is enforced. To accept one of them (such as `.svg`), name it in an allowlist.
6. **Stricter checks.** Files that passed before may now fail: Windows device names and over-long names, invisible or direction-changing characters in names, archives found by their bytes under any name, nested ZIPs, archive entry names and types, links declared in any ZIP field, inconsistent ZIP64 end records, and archive formats nothing here parses (now also raw LZMA and ARJ, and renamed ones).
7. **The HTTP service and Docker image.** `upload-sentinel serve` refuses a non-loopback address without an API key: set `UPLOAD_SENTINEL_API_KEY`, or pass `--allow-unauthenticated` when something in front of it controls access. The image now runs on Python 3.13.
8. **`rewrite_images` without Pillow** stops start-up instead of passing images with a LOW finding. **`block_active_content` needs pikepdf** (`pip install 'upload-sentinel[pdf]'`, included in the Docker image) and stops start-up without it.

New opt-in checks (`require_signature`, `block_active_content`, `block_csv_formulas`) and settings (the archive limits) change nothing unless you turn them on.

### Changed

- **Breaking: a list that is given must name something.** In a policy, `extensions.allowed`, `extensions.blocked` or `content_types.allowed` with a `null` value is an error, as `[]` already was; leave the key out for no list. Each extension entry must be one extension such as `.pdf` or `pdf`: an entry that could never match (`*.pdf`, `tar.gz`, `.pdf ` with a space) is an error. `UploadSentinel(...)` refuses an empty list or a bare string for `allowed_extensions`, `blocked_extensions` and `allowed_content_types` (only `None` means no list), checks extension entries the same way and adds a missing leading dot, as policies do. `upload-sentinel scan -e` and `init -e` refuse an empty or invalid entry.
- Size settings have a ceiling: `file_size.max` and `content.max_unpacked_size` (and `max_file_size=`, `max_unpacked_size=` in Python) must be at least 1 byte and at most 2^53 bytes (`limits.max_size_setting`); a larger value is refused when it is set instead of loading and then making scans raise. `validate(path)` no longer asks the operating system for the whole limit up front, so a large limit works with a small file, and `format_size` uses integer arithmetic, so it formats any size.
- `rewrite_image` keeps a palette image's alpha table, turns the image upright as its EXIF orientation says, holds one copy of the pixels instead of three, and writes TIFFs deflate-compressed. It keeps only the first frame or page and drops the ICC profile, as the README now says.
- `upload-sentinel scan` refuses `-e`, `-s` or `--no-content` together with `-p` instead of ignoring them, refuses anything that is not a regular file (a FIFO or device is no longer read, so it cannot hang a scan), prints file names and errors with control characters escaped, and with `--json` lists a file it could not scan as `{"filename", "passed": false, "error"}`. `upload-sentinel init` refuses a size it cannot parse.
- A built-in malware scanner (ClamAV, ICAP, HTTP, command, YARA) now runs while the other checks run, so its wait overlaps theirs instead of adding to it. Findings and their order are unchanged. Custom scanners still run last, on the calling thread.
- **Breaking:** Python 3.10 is no longer supported (it reached end of life); 0.3.0 needs Python 3.11 or newer.
- The Docker image runs on Python 3.15 (was 3.12).
- `ClamdScanner` closes its socket when a scan's time runs out while it is still connecting. Before, each such scan left a socket open until garbage collection. The new ICAP scanner shares the fix.
- `upload_sentinel.__version__` is read from the installed package's metadata, so it always matches the version `pip` reports.
- **Breaking: clearer Python options.** `UploadSentinel(...)` takes its options by keyword only, so a positional call can no longer bind to the wrong option when one is added. `sanitize_filename=` is now `check_filename=` (it turns the filename *check* on or off, and shared its name with the `sanitize_filename()` function), and `scan_malware=` is now `scanner=` (it takes a scanner, not a yes or no). `Policy.sanitize_filename` is now `Policy.check_filename`, and in policy files `rules.filename.sanitize` is now `rules.filename.check`, like `rules.content.check` (the old key is an error that names the new one). `ClamdScanner` and `IcapScanner` take `timeout` by keyword only, like the other scanners.
- **Breaking: `score` is gone** from `ValidationResult` and from the JSON of the CLI and HTTP service. It counted passing INFO findings too, so a file that failed could still show a high score such as `13/14`. Use `passed`, and `failed_checks` for the failures; the CLI now shows the number of failed checks. **Breaking:** `FilenameValidator.generate_safe_name()` is removed; use `upload_sentinel.sanitizers.generate_filename()`, which it only called.
- An upload over `max_file_size` is judged as cut off at the limit: it fails `file_size`, and its content is neither inspected (`content_not_inspected`) nor sent to a malware scanner (`malware_not_scanned`), so a large upload costs no more than one at the limit. An `UploadInput` whose `size` is smaller than its data is judged by the data's length.
- **Breaking: the size check is always on, 10 MB by default (ASVS 5.2.1).** Before, `UploadSentinel()` and a policy with no `file_size` section had no size limit. Now a file over `max_file_size` (10 MB unless set; `limits.default_max_file_size`) fails `file_size` (high), and an empty file fails `file_size_empty` (high). `validate(path)` reads at most the limit (it used to read up to 100 MB with no limit set), and the HTTP service caps request bodies at the same value. Raise the limit to accept larger files; `max_file_size=None` is now an error rather than "no limit". `Policy.to_dict()` always writes `file_size.max`.
- **Breaking: reserved device names and over-long filenames fail.** `reserved_name` and `filename_length` are now high instead of medium, so `CON.txt`, `nul.pdf` or a name over `max_length` UTF-8 bytes (255 by default) fails the upload instead of only being reported. Windows cannot store such a file, and most filesystems cannot store a name that long. The reserved list also gains `COM¹`, `COM²`, `COM³`, `LPT¹`, `LPT²` and `LPT³`, which Windows treats as port names. Raise `max_filename_length`, or turn off `sanitize_filename`, to accept them.
- JPEG and PNG headers are read as decoders read them: before the frame header a JPEG may hold only markers that carry a length, and a second PNG `IHDR` before the image data makes the header unreadable.
- TIFF headers: a repeated width or length tag, overlapping IFDs, or more entries than the file can hold make the header unreadable, and a tile larger than the image counts as its size (also in `rewrite_image`, before decoding).
- The image embedded-code patterns no longer include `<%`: two bytes occur by chance in compressed image data, so ordinary photos failed `image_embedded_content`. A server-side include command (`<!--#exec`) is added.
- **Breaking: image pixel limit (ASVS 5.2.6), on by default.** Width and height are read from the image header (PNG, GIF, JPEG, BMP, WebP, TIFF) without decoding; an image over `content.max_image_pixels` (50,000,000 by default; Python `max_image_pixels=`), or whose header cannot be read, fails the new `image_dimensions` finding (high). Raise the limit to accept larger images. With `rewrite_images` on, nothing over the limit is decoded, and `rewrite_image()` takes a `max_pixels` limit.
- Filename findings now give `owasp_reference: "Filename Safety"`, the cheat sheet's current section name, instead of "Filename Sanitization" (the CLI `audit` list too). The reference is human text, not part of the spec's contract.
- **Breaking: the extension check is always on.** With no allowlist, the built-in list of dangerous extensions (`.php`, `.exe`, `.svg`, `.html`, ...) is now enforced as a blocklist; before, `UploadSentinel()`, `upload-sentinel scan` without `-e`, and a policy with no `extensions` list checked no extension at all. To accept a type on that list, such as `.svg`, name it in an allowlist. A policy that sets `rules.extensions.mode` without the list for it is now an error; leave `mode` out to use the built-in list alone.
- The built-in dangerous list now also covers `.phar`, `.php2`/`.php6`/`.php8`, `.phtm`, `.inc`, ColdFusion (`.cfm`, `.cfml`, `.cfc`), `.jspf`, Razor (`.cshtml`, `.vbhtml`), `.cer`, `.cdx`, `.config`, `.shtm`, `.stm`, `.js`/`.jse`/`.mjs`, `.vb`, `.reg`, `.scf`, `.lnk`, `.cpl`, `.msc`, `.dll`, `.ps1xml` and `.xht`, and the server configuration files `.htaccess`, `.htpasswd` and `.user.ini` by name, which fail even when their extension is allowed. The blocklist and the double-extension check cut an extension at `;` or `:` (as IIS and NTFS streams do); the allowlist never does. Archive entries follow the same rules, including the double-extension check (`img/shell.php.jpg` inside a ZIP now fails `archive_dangerous_contents`).

### Security

- A ZIP entry name stored without the UTF-8 flag is also checked as UTF-8 when it holds UTF-8, even if another byte in it is not (that byte reads as U+FFFD), so one stray byte no longer hides an invisible or direction-changing character.
- With `block_active_content`, OpenDocument packages are recognised and checked whatever way their entry names are spelled (`./`, `//`, `\`), and a flat OpenDocument file (`.fodt` and friends, or XML in the OpenDocument namespace under any name) fails if it holds scripts or macro bindings.
- `sanitize_filename` repeats its clean-up until the name settles, so its result never contains `%00` and passes the library's own filename and `null_byte_injection` checks.
- A raw-LZMA-shaped header is always tried by decoding, whatever its dictionary size (only an empty or cut-off stream is judged by its header alone), so Kotlin builtins files in a `.jar` are no longer refused; and a stream whose range coder starts with zeros is recognised when it decodes to more than one repeated byte within its first 1 MiB.
- The image size check reads every size a decoder may use: a JPEG frame header after the first scan (up to the end of the image) makes the header unreadable, as does a WebP bitstream or animation frame larger than the canvas, and TIFF SubIFDs count as pages.
- A tar archive is recognised under any name by its header checksum alone, with numbers read as tar readers read them, at any 512-byte boundary in its first 8 KB: lenient headers (an empty or base-256 mode, junk after a NUL) and a tar after a block of text are caught.
- The HTTP service refuses a request without the API key before reading any of its body (only `/healthz` stays open), answers `/healthz` on the event loop so busy validation threads cannot stall it, answers 422 unless the request holds exactly one `file` part, and validates the filename as the client sent it rather than the shortened one the multipart parser reports for a Windows path.
- With `block_active_content`, a file that reads as more than one kind of document (PDF, legacy Office, RTF, ZIP), such as an Office package named `.rtf` or one that is also a PDF a reader can open, fails; a ZIP of stored PDFs is judged as a ZIP (and each PDF in it) instead of as one unreadable PDF.
- A content check that breaks on some input fails the file with `content_not_inspected` (high) instead of raising out of `validate` (the service answered 500). A file shaped like an old binary cpio header whose name has no terminating NUL raised `ValueError`.
- `HttpScanner`'s `timeout` bounds the whole exchange, however slowly the server sends its reply (a dripped header or body, or "100 Continue" replies without end); before, it bounded each read.
- With `block_active_content`, a PDF is first read once by a single-pass tokenizer that takes time linear in its size whatever its shape; it counts values the way QPDF reads them (comments, strings and stream data told apart as QPDF does), reads `/Size` and `/Index` however they are written, and requires every object the cross-reference data lists to start where the scan saw an object header.
- File names and archive entry names with any Unicode format character (category Cf, as of Unicode 15.1), the line or paragraph separator, or a tag character fail `dangerous_characters`; before, only the common zero-width and direction characters did.
- The built-in list of dangerous extensions also covers `.svc`, `.soap`, `.rem`, `.axd`, `.xamlx`, `.master`, `.mht`, `.mhtml`, `.url`, `.chm`, `.hlp`, `.sct`, `.jnlp`, `.application`, `.appref-ms`, `.msp`, `.mst`, `.gadget`, `.ws`, `.ade` and `.adp`, and `CONIN$`, `CONOUT$`, `COM0` and `LPT0` count as reserved names.
- With `block_active_content`, an Office package also fails if it holds a VBA project under any part name (found by its relationship or content type) or an Excel 4.0 macro sheet (by relationship, content type or a `macrosheets` folder).
- The raw LZMA trial decode uses a dictionary of at most 8 MiB, whatever the header declares, instead of counting any header with a larger one as LZMA, so most uncompressed TIFFs whose header happens to look like one are no longer refused as uninspectable archives.
- JPEG headers are read up to the start of scan and must hold exactly one frame header; the markers JPG (C8), DHP (DE) and JPG0–JPG13 (F0–FD), on which decoders disagree, make the header unreadable.
- With a Content-Type allowlist (`content_types.allowed`), a request that sends no Content-Type fails `content_type_allowlist` (high) instead of passing with a LOW note. From the CLI, pass `--content-type`.
- A name that is only a dot and a word, such as `.php` or `.html`, is treated as having that extension by the blocklist, archive entry checks, magic bytes and content checks (it used to count as having none). The allowlist still never accepts such a name.
- ZIP entries flagged as encrypted, patched or strongly encrypted fail `archive_integrity` before anything reads them, whatever the archive's sizes, and the local header must agree with the directory on those flags. With `block_active_content`, a document that cannot be read fails instead of raising an error.
- Archive entry names are judged both as stored and as named by an Info-ZIP Unicode Path extra field, since extractors differ on which one they write. Findings show both names.
- **Breaking: more archive formats are recognised under any name:** ar (and Debian packages), cpio, LZ4, LHA and old V7-format tar, by their bytes and by the extensions `.ar`, `.a`, `.deb`, `.cpio`, `.lz4`, `.lzh`, `.lha`, `.tbz` and `.tlz`. A raw LZMA stream with a dictionary size xz does not use now counts too when an LZMA decoder reads it.
- **Breaking: raw LZMA and ARJ are recognised by their structure.** A raw `.lzma` stream (by the same header test xz uses to recognise the format) and an ARJ archive (by its header and header CRC) now fail `content_not_inspected` under any name, and `archive_nesting` inside a ZIP, like the other archive formats. Legacy MATLAB v4 `.mat` files can share the LZMA header pattern and are also treated as unreadable archives.
- **Breaking: ZIP64 end records must agree with the archive.** An archive whose end record uses ZIP64 markers is now held to the same rules as one that does not: its ZIP64 record and locator must say one disk, entry counts equal to the entries read, and the directory where it really is, or it fails `archive_integrity`.
- **Breaking: `archive_symlink` reads every place a link can be declared.** Besides the Unix mode bits, an entry now fails when the Windows reparse-point attribute is set, or a Unix extra field (ASi `0x756E` or PKWARE `0x000D`) declares a link, in the central directory or the local header.
- **Breaking: files inside archives must be what their name says (ASVS 5.2.2).** The new `archive_type_mismatch` (high) fails a ZIP, or a ZIP nested in it, holding a file whose extension has a known signature that its content does not match: a `.png` holding PHP, an empty `.pdf`. `.xml` and `.svg` entries are exempt (`archive_entry_signature_exempt`), since their signature is an optional XML declaration that Office and OpenDocument parts often leave out.
- **Breaking: archives inside archives are opened.** A ZIP inside a ZIP (found by its bytes, whatever it is named) is opened and checked like the outer one, down to three levels (`limits.max_archive_depth`), so `../` paths, dangerous or unsafe names and symlinks in it fail, and a broken one fails `archive_integrity`. Entry count, unpacked size and ratio are one budget across all levels, so nesting cannot multiply a bomb past the limits, and a nested archive that unpacks to more than the ratio allows fails `archive_bomb`. The new `archive_nesting` (high) fails a ZIP deeper than that, or an archive inside in a format nothing here parses (such as a `.tar.gz`). Entries are read in pieces, never held whole, except a nested ZIP that is opened.
- **Breaking: archive entry names follow the rules for upload names.** The new `archive_unsafe_names` (high) fails a ZIP whose entry path has, in any folder or file name, a Windows device name (`CON.txt`, `aux/readme.txt`), a character Windows forbids (`<>:"|?*`, so also `name:stream`), or a control or invisible character. Before, these passed and failed only when extracted, or hid the real name. ZIPs made on a Mac that keep the `Icon` + carriage return file for folder icons now fail too.
- **Breaking: invisible characters in file names fail.** Direction overrides, embeddings and isolates (U+202E placed in `invoice[U+202E]fdp.exe` makes it display as `invoiceexe.pdf`), directional marks, zero-width spaces and joiners, the byte order mark, the soft hyphen and C1 control characters now fail `dangerous_characters` (high) instead of only the medium `allowed_characters`. `sanitize_filename` removes them, and the CLI shows them escaped.
- **Breaking: renamed archives in formats nothing here parses fail.** gzip, 7-Zip, RAR, xz, Zstandard, bzip2, tar, Cabinet, lzip, Unix compress and ISO 9660 data now fails `content_not_inspected` (high) under any name, recognised by its bytes (`uninspected_archive_signatures` in `rules.json`). Before, a `.tar.gz` holding `../../evil.php` renamed `notes.txt` passed.
- **Breaking: archive checks follow the content, not just the name.** Data a ZIP reader could open (it starts with a local file header, or has a ZIP end record where readers look for one) now gets the archive checks under any name. Before, a ZIP renamed `.txt` or `.csv`, or appended to an image, passed with only a LOW "cannot verify" finding even when it held `../` paths or `.php` files. ZIP-based formats outside the archive list (`.epub`, `.apk`, ...) are now inspected too, so one holding names on the dangerous list (an EPUB's `.xhtml` pages) fails `archive_dangerous_contents`.
- `rewrite_image` builds its output from the decoded pixels alone (palette and transparency kept), so no comment, EXIF, XMP, ICC profile or other block of the original survives, and it opens only PNG, GIF, JPEG, BMP, WebP and TIFF.
- `rewrite_images` without Pillow now stops start-up (`ImportError`, a clean error in the CLI and service). Before, each image got a LOW finding and the upload passed without the requested check.
- `upload-sentinel serve` refuses to listen on a non-loopback address without an API key (it used to warn). **Breaking** for the Docker image, which listens on `0.0.0.0`: set `UPLOAD_SENTINEL_API_KEY`, or pass `--allow-unauthenticated` when something in front of it already controls access.
- The CLI shows control characters in file names, archive entry names and messages as `\xNN`, so a scanned file cannot send escape sequences to the terminal, and with `rich` installed, `[...]` in a name is no longer read as markup.
- ZIP entries are now decompressed (capped at the archive limits) and must really hold the size and CRC they declare, so declared sizes can no longer hide a bomb. Encrypted entries and compression methods other than stored and deflate fail `archive_integrity`. **Breaking:** archive formats nothing here parses (`.7z`, `.rar`, `.tar`, `.gz`, `.tgz`, `.bz2`, `.xz`, `.zst`, `.cab`, `.iso` and others) now fail `content_not_inspected` (high) instead of passing content checks unexamined.
- `sanitize_filename` now always returns a safe name: no separators of either kind, control characters or `..`, no trailing dot or space, Windows device names (`CON`, `LPT1`...) prefixed with `_`, and at most `max_length` UTF-8 bytes even when the extension is long (an extension is kept only if it is 1 to 16 ASCII letters or digits). `generate_filename` keeps only such an extension (the old `FilenameValidator.generate_safe_name`, now removed, kept any extension, so `a.p<hp` gave a "safe" name ending in `.p<hp`). Both sanitizers now use the same ASCII-only text rules as the validators instead of `pathlib`.
- The command engine no longer passes the service's whole environment to the scanner program: it sees `PATH`, `HOME`, locale and temporary-directory variables plus any names in the new `pass_env` option, so API keys and key passwords stay out of it. Its output is read as it arrives with only the first 1 MiB kept (before, all of it was held in memory, then cut). On POSIX it runs in its own process group, killed when the scan ends or times out, so helpers it started cannot outlive the scan.
- Broader SVG checks that fail closed. Any `on…=` event handler attribute (with any spacing), script and embedding elements (`script`, `foreignObject`, `iframe`, `embed`, `object`, `handler`, `listener`) under any namespace prefix, `javascript:`, `vbscript:` and `data:text/html` even when spelled with numeric character references or tabs and newlines, and `<?xml-stylesheet` all fail as `svg_script`. Markup declarations or an internal DTD subset, a named character reference XML does not define (such as `&colon;`), and an XML declaration naming an encoding the scan cannot read fail as `svg_encoding`. Active elements are matched under any namespace prefix, non-ASCII included. `data-onclick` and similar attributes no longer count as handlers.

### Added

- `serve --workers N` (or `UPLOAD_SENTINEL_WORKERS`) runs several worker processes, for many uploads at once.
- An opt-in result cache (`cache_size=N`, `serve --cache-size N` or `UPLOAD_SENTINEL_CACHE_SIZE`) reuses the findings for an upload seen before (same bytes, name and content type). The malware scan always runs.
- Python 3.14 and 3.15 are tested in CI and listed as supported.
- `block_csv_formulas` (`rules.content.block_csv_formulas`, off by default): a `.csv` or `.tsv` with a cell that starts with a formula character (`=`, `+`, `-`, `@`, tab, CR, LF, NUL, or the full-width forms, per OWASP CSV Injection and ASVS 1.2.10) fails the new `csv_formula` finding (high), unless the cell is a plain number. Cells are split on `,`, `;` and tab and rows on CR LF, LF and CR, after leading spaces and an opening quote; UTF-8 and UTF-16 byte order marks are honoured. The finding names the line and cell, never the cell's text.
- `upload_sentinel.sanitizers.content_disposition(filename, inline=False)` (ASVS 5.4.1, 5.4.2): a safe `Content-Disposition` header value for serving a file. The name is sanitised and given both as an ASCII `filename="..."` and, when needed, as an RFC 5987 `filename*=UTF-8''...`; the value is printable ASCII only, so a name cannot inject a header.
- The archive limits can be set per upload feature (ASVS 5.1.1, 5.2.3): `max_unpacked_size` (100 MB), `max_compression_ratio` (100), `max_archive_entries` (10,000) and `max_archive_depth` (3), in Python and under `rules.content` in a policy. The defaults are unchanged.
- `block_active_content` (`rules.content.block_active_content`, off by default; needs the new `pdf` extra, pikepdf, and stops start-up without it): a PDF that can run code, carry files or send form data (`/JavaScript`, `/JS`, `/Launch`, `/EmbeddedFile(s)`, `/EF`, `/FileAttachment`, `/GoToE`, `/RichMedia`, `/XFA`, `/AA`, `/SubmitForm`, `/ImportData`) fails the new `active_content` finding (high). PDFs are read with pikepdf (QPDF): every object, object streams included, within the archive size limits; an encrypted or damaged PDF, one using LZW, or one too large to read fails closed. PDFs are recognised by their header under any name. Needs content checks on. Office packages fail for macro projects, ActiveX, embedded OLE objects or macro-enabled documents, a macro-enabled content type, templates or objects loaded from elsewhere (template injection) and DDE fields and links, read from every XML part with Python's XML parser (namespaces, character references; a part with a DTD or that is not well-formed fails); OpenDocument for Basic and script folders; RTF for embedded objects. Legacy binary Office files (OLE compound files) cannot be checked and fail. Documents embedded in an Office file, or held in any ZIP, are judged the same way, down to `max_archive_depth` and within the archive size budget; an ordinary ZIP gets an `active_content` finding only when something inside it fails.
- `UploadInput` (what `validate_upload` takes) is exported from `upload_sentinel`, and `sanitize_filename`, `generate_filename` and `rewrite_image` from `upload_sentinel.sanitizers`.
- `require_signature` (`rules.magic_bytes.require_signature` in a policy, off by default): an extension with no known signature, such as `.txt` or a name with no extension, fails `magic_bytes` (high) instead of passing with a LOW "cannot verify" finding. For services that should accept only types they can verify. It needs the magic bytes check on; turning it on with that check off is an error.
- `Scanner`, the protocol every malware engine meets, is now exported from `upload_sentinel.scanners`, and the README shows how to bring your own scanner (a vendor SDK, an internal service, a hash blocklist) from Python. Custom scanners are held to the same fail-closed rules as ClamAV and YARA; no behaviour changes.
- Scanner plugins for policy files: an installed package can register a scanner under the `upload_sentinel.scanners` entry-point group, and `rules.malware.engine` can name it, with an optional `options` mapping passed to its factory. A plugin can never replace `clamd` or `yara`, and an unknown, duplicated or broken plugin stops start-up.
- ICAP scanning (`engine: icap` with `url: icap://host[:port]/service` in a policy, or `IcapScanner` from Python), so any antivirus or DLP product that speaks ICAP (RFC 3507) can scan uploads. Only `204` with no threat header is clean; anything unexpected fails closed. `icaps://` is ICAP over TLS (port 11344 by default) with the certificate and host name checked. `icap` is a built-in name that a plugin cannot take.
- HTTP scanning APIs (`engine: http` with a `url` and an `http` mapping in a policy, or `HttpScanner` from Python): POST the upload to a scanning API (raw bytes or multipart) and map its JSON reply to a verdict with `verdict_field`, `clean_values`, `detected_values` and an optional `signatures_field`. Only a 200 with a matching verdict of the same type counts; anything else fails closed. HTTPS with certificate checks is required, except plain HTTP to `localhost`. In a policy the API key comes from the environment variable `api_key_env` names, never the policy itself, and an unset variable stops start-up. `http` is a built-in name that a plugin cannot take.
- `rules.malware.tls`, shared by the ICAP and HTTP engines: `ca_file` to trust a private CA, and a client certificate for servers that demand one (mutual TLS) with `cert_file`, `key_file` and `key_password_env` (an encrypted key's password comes from the environment, never the policy). The Python scanners take `ca_file`, `cert_file`, `key_file` and `key_password`. It is accepted only with an `icaps://` or `https://` url, since a plain connection would ignore it.
- `CommandScanner` for the Python API: run a command-line scanner without a shell and read the verdict from its exit code (0 clean, 1 detected by default), with an optional `signature_pattern` to name what was found. Anything else fails closed. Bytes go to stdin; `input="file"` is an opt-in mode that writes a private temporary file, deleted after every scan, for scanners that only take a path. In a policy, `engine: command` with a `command` mapping, which also needs `UPLOAD_SENTINEL_ALLOW_COMMAND=1` in the environment, so a policy alone can never start a program. `command` is a built-in name that a plugin cannot take.

## [0.2.0] - 2026-12-09

Optional malware scanning, a much stricter ZIP check, and an OWASP ASVS mapping. Still alpha.

### Security

- Loading a file from disk no longer trusts a size measured before reading: if the file grew while being read, it is now treated as truncated (content checks fail closed) instead of being inspected as if complete.
- ZIP archives are now checked for **structure**, so the entry list the checks inspect is the one an extractor would see. Each of these fails as `archive_integrity` (high):
  - data before the first entry or after the end record (for example one archive hidden in another's end-record comment, or appended to it);
  - entries that do not tile the file with no gap, overlap or duplicate, or whose local header disagrees with the central directory (signature, method, flags, name, sizes, CRC);
  - an end record that does not confirm the directory offset and entry count that were parsed, or that spans more than one disk;
  - an entry that uses a data descriptor but is not deflate (stored, bzip2, LZMA and encrypted ones are rejected), whose stream does not end exactly where the directory says, or whose size, CRC or descriptor do not match. These are inflated in small pieces, stopping at the declared size, and only when the archive's declared sizes are within the limits.
- A ZIP entry that is a symbolic link is now a HIGH `archive_symlink` finding (ASVS 5.2.5), read from the Unix mode in the central directory.

Some ZIP shapes were not yet covered by this release; 0.3.0 checks them.

### Added

- Optional malware scanning. It is off unless you turn it on.
  - `UploadSentinel(scan_malware=scanner)` passes the file's bytes to a `Scanner` and fails closed on a detection, an error, an unusable reply or a file too large to scan.
  - `upload_sentinel.scanners.ClamdScanner` speaks clamd's INSTREAM protocol over TCP or a Unix socket using only the standard library, with one total time budget per scan.
  - `upload_sentinel.scanners.YaraScanner` (`pip install 'upload-sentinel[yara]'`) takes rules from a file, a directory or a string, compiles them once at start-up, and refuses an empty, broken, private-only or `include`-using rule set.
  - Policy files: `rules.malware` with `engine: clamd` (optional `address`, `timeout`) or `engine: yara` (`rules_path`, `timeout`). The schema and strict parser reject typos, a missing engine and the other engine's keys; the CLI (`--policy`) and the HTTP service use it, and `audit` reports an "Antivirus / Sandbox" control.
  - `examples/clamav/`: a docker-compose example running the HTTP service next to a ClamAV daemon.
- `docs/asvs-mapping.md`: how Upload Sentinel lines up with the OWASP ASVS 5.0 file-handling requirements, with what is supported, partial, left to the integrator or not covered.

### Changed

- **Stricter ZIP handling (may reject files that passed before):** ZIPs with symlink entries, self-extractors and launcher prefixes, padding between entries, or stored/bzip2/LZMA entries that use a data descriptor now fail. Ordinary documents, jars and archives from Python, Info-ZIP and bsdtar passed my checks, including streaming and ZIP64 output; Office, LibreOffice and `jar` output was not tested.
- The README no longer says the HTTP service validates in a temporary directory: the validators work on bytes in memory, though the multipart parser may spool a large upload to a temporary file.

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

[Unreleased]: https://github.com/AderCode/upload-sentinel/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/AderCode/upload-sentinel/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/AderCode/upload-sentinel/releases/tag/v0.1.0
