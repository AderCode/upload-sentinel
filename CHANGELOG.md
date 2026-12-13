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
3. **Policy files.** Rename `rules.filename.sanitize` to `rules.filename.check`. `rules.extensions.mode` without the list it names is now an error. So is a list key with no value (`allowed:` alone), an extension entry that is not one extension (`*.pdf`, `tar.gz`), and a key given twice.
4. **Limits that are now on by default.** Files over 10 MB, empty files and images over 50 megapixels fail. Raise `max_file_size` or `max_image_pixels` if you accept more; `max_file_size=None` is now an error.
5. **The extension check always runs.** With no allowlist, the built-in list of dangerous extensions is enforced. To accept one of them (such as `.svg`), name it in an allowlist.
6. **Stricter checks.** Files that passed before may now fail: Windows device names and over-long names, invisible or direction-changing characters in names, archives found by their bytes under any name, nested ZIPs, archive entry names and types, links declared in any ZIP field, inconsistent ZIP64 end records, archive formats nothing here parses (now also raw LZMA and ARJ, and renamed ones), and, with `content_types.allowed`, a file sent without a Content-Type (pass `--content-type` to the CLI).
7. **The HTTP service and Docker image.** `upload-sentinel serve` refuses a non-loopback address without an API key: set `UPLOAD_SENTINEL_API_KEY`, or pass `--allow-unauthenticated` when something in front of it controls access. The image now runs on Python 3.15.
8. **`rewrite_images` without Pillow** stops start-up instead of passing images with a LOW finding. **`block_active_content` needs pikepdf** (`pip install 'upload-sentinel[pdf]'`, included in the Docker image) and stops start-up without it.

New opt-in checks (`require_signature`, `block_active_content`, `block_csv_formulas`) and settings (the archive limits) change nothing unless you turn them on.

### Security

- **Breaking: archive checks follow the content, not just the name.** Data a ZIP reader could open (it starts with a local file header, or has a ZIP end record where readers look for one) now gets the archive checks under any name. Before, a ZIP renamed `.txt` or `.csv`, or appended to an image, passed with only a LOW "cannot verify" finding even when it held `../` paths or `.php` files. ZIP-based formats outside the archive list (`.epub`, `.apk`, ...) are now inspected too, so one holding names on the dangerous list (an EPUB's `.xhtml` pages) fails `archive_dangerous_contents`.
- **Breaking: archive formats nothing here parses fail `content_not_inspected` (high)** instead of passing content checks unexamined, by extension (`uninspected_archive_extensions`, now also `.ar`, `.a`, `.deb`, `.cpio`, `.lz4`, `.lzh`, `.lha`, `.tbz` and `.tlz`) and under any name by their bytes, at the positions `spec/SPEC.md` §4.6 states: gzip, 7-Zip, RAR, xz, Zstandard, bzip2, Cabinet, lzip, Unix compress, ISO 9660, ar (and Debian packages), cpio, LZ4 and LHA (`uninspected_archive_signatures` in `rules.json`); tar of any format, by a header checksum read as tar readers read it, at any 512-byte boundary in the first 8 KB; ARJ, by its header and header CRC; and a raw LZMA stream, by the header test xz uses plus a trial decode of its start with a dictionary of at most 8 MiB (an empty or cut-off stream is judged by its header alone). Inside a ZIP they fail `archive_nesting`. A file whose header only looks like LZMA (legacy MATLAB v4 `.mat` files, some uncompressed TIFFs, the Kotlin builtins files in a `.jar`) is refused only when it also passes that test, which some such files do.
- **Breaking: archives inside archives are opened.** A ZIP inside a ZIP (found by its bytes, whatever it is named, directory-named entries included) is opened and checked like the outer one, down to three levels (`limits.max_archive_depth`), so `../` paths, dangerous or unsafe names and symlinks in it fail, and a broken one fails `archive_integrity`. Entry count, unpacked size and ratio are one budget across all levels, so nesting cannot multiply a bomb past the limits, and a nested archive that unpacks to more than the ratio allows fails `archive_bomb`. The new `archive_nesting` (high) fails a ZIP deeper than that, or an archive inside in a format nothing here parses (such as a `.tar.gz`). Entries are read in pieces, never held whole, except a nested ZIP that is opened.
- **Breaking: ZIP entries must hold what they declare.** Every entry is decompressed (capped at the archive limits) and must hold exactly the size and CRC it declares, so declared sizes can no longer hide a bomb. Entries flagged as encrypted, patched or strongly encrypted, and compression methods other than stored and deflate, fail `archive_integrity` before anything reads them, and the local header must agree with the directory on those flags. An end record that uses ZIP64 markers is held to the same rules as one that does not: one disk, entry counts equal to the entries read, and the directory where it really is.
- **Breaking: `archive_symlink` reads every place a link can be declared.** Besides the Unix mode bits, an entry now fails when the Windows reparse-point attribute is set, or a Unix extra field (ASi `0x756E` or PKWARE `0x000D`) declares a link, in the central directory or the local header.
- **Breaking: files inside archives must be what their name says (ASVS 5.2.2).** The new `archive_type_mismatch` (high) fails a ZIP, or a ZIP nested in it, holding a file whose extension has a known signature that its content does not match: a `.png` holding PHP, an empty `.pdf`. `.xml` and `.svg` entries are exempt (`archive_entry_signature_exempt`), since their signature is an optional XML declaration that Office and OpenDocument parts often leave out.
- **Breaking: archive entry names follow the rules for upload names.** The new `archive_unsafe_names` (high) fails a ZIP whose entry path has, in any folder or file name, a Windows device name (`CON.txt`, `aux/readme.txt`), a character Windows forbids (`<>:"|?*`, so also `name:stream`), or a control or invisible character. Before, these passed and failed only when extracted, or hid the real name. ZIPs made on a Mac that keep the `Icon` + carriage return file for folder icons now fail too. Each entry is judged under every name an extractor may give it: the name as stored (on every platform), its bytes read as UTF-8 when it is not flagged UTF-8 (a stray byte reads as U+FFFD), and an Info-ZIP Unicode Path name; findings show both. A name flagged UTF-8 must be valid UTF-8.
- Archive entry names are judged by the name an extractor would write. Every archive check that looks at an entry's name (dangerous and double extensions, type, unsafe names, and which documents inside are checked for active content) now splits it on `/` and `\` and drops empty parts and parts made only of dots and spaces, so `docs/b.txt/.` and `./b.txt` are judged as `b.txt`. An entry that holds data but has no file name left (`.`, `./`) fails `archive_unsafe_names`.
- **Breaking: invisible characters in file names fail.** Direction overrides, embeddings and isolates (U+202E placed in `invoice[U+202E]fdp.exe` makes it display as `invoiceexe.pdf`), directional marks, zero-width spaces and joiners, the byte order mark, the soft hyphen, C1 control characters, every other Unicode format character (category Cf, as of Unicode 15.1), the line and paragraph separators and tag characters now fail `dangerous_characters` (high) in file names and archive entry names, instead of only the medium `allowed_characters`. `sanitize_filename` removes them, and the CLI shows them escaped.
- **Breaking: with a Content-Type allowlist** (`content_types.allowed`), a request that sends no Content-Type fails `content_type_allowlist` (high) instead of passing with a LOW note. From the CLI, pass `--content-type`.
- The built-in list of dangerous extensions grows. Added: `.phar`, `.php2`/`.php6`/`.php8`, `.phtm`, `.inc`, ColdFusion (`.cfm`, `.cfml`, `.cfc`), `.jspf`, Razor (`.cshtml`, `.vbhtml`), `.cer`, `.cdx`, `.config`, `.shtm`, `.stm`, `.js`/`.jse`/`.mjs`, `.vb`, `.reg`, `.scf`, `.lnk`, `.cpl`, `.msc`, `.dll`, `.ps1xml`, `.xht`, `.svc`, `.soap`, `.rem`, `.axd`, `.xamlx`, `.master`, `.mht`, `.mhtml`, `.url`, `.chm`, `.hlp`, `.sct`, `.jnlp`, `.application`, `.appref-ms`, `.msp`, `.mst`, `.gadget`, `.ws`, `.ade`, `.adp`, Excel add-ins and web queries (`.xll`, `.xlam`, `.iqy`, `.slk`), macro-enabled Office files (`.docm`, `.dotm`, `.xlsm`, `.xltm`, `.pptm`, `.potm`, `.ppsm`, `.ppam`, `.sldm`), `.one`, disk images (`.iso`, `.img`, `.vhd`, `.vhdx`, `.dmg`), app packages and installers (`.msix`, `.msixbundle`, `.appx`, `.appxbundle`, `.appinstaller`, `.apk`, `.pkg`, `.appimage`, `.inf`, `.xbap`, `.diagcab`) and other launchers (`.settingcontent-ms`, `.library-ms`, `.searchconnector-ms`, `.desktop`, `.command`).
  - The server configuration files `.htaccess`, `.htpasswd` and `.user.ini` fail by name, even when their extension is allowed.
  - The blocklist and the double-extension check cut an extension at `;` or `:` (as IIS and NTFS streams do); the allowlist never does.
  - Archive entries follow the same rules, including the double-extension check (`img/shell.php.jpg` inside a ZIP now fails `archive_dangerous_contents`), so an Office package that embeds a macro-enabled document fails even without `block_active_content`. `.xml` stays off the list, since Office and OpenDocument packages are made of it.
  - `CONIN$`, `CONOUT$`, `COM0` and `LPT0` count as reserved names.
- A name that is only a dot and a word, such as `.php` or `.html`, is treated as having that extension by the blocklist, archive entry checks, magic bytes and content checks (it used to count as having none). The allowlist still never accepts such a name.
- The filename and extension checks take time in proportion to the name's length in compiled code (about 0.08 s for a name of a million characters, from up to 1.6 s), and their messages quote at most 200 characters of the name and list at most 20 characters or extensions. A name over `max_length` still fails `filename_length`.
- `sanitize_filename` now always returns a safe name: no separators of either kind, control characters, `%00` or `..`, no trailing dot or space, Windows device names (`CON`, `LPT1`...) prefixed with `_`, and at most `max_length` UTF-8 bytes even when the extension is long (an extension is kept only if it is 1 to 16 ASCII letters or digits). It repeats its clean-up until the name settles, and replaces the dot before any dangerous extension other than the final one (`payload.php.jpg` becomes `payload_php.jpg`), so its result passes the library's own filename, `null_byte_injection`, double-extension and blocklist checks unless the original's own final extension is dangerous. `generate_filename` keeps only such an extension (the old `FilenameValidator.generate_safe_name`, now removed, kept any extension, so `a.p<hp` gave a "safe" name ending in `.p<hp`). Both sanitizers use the same ASCII-only text rules as the validators instead of `pathlib`.
- Broader SVG checks that fail closed. Any `on…=` event handler attribute (with any spacing), script and embedding elements (`script`, `foreignObject`, `iframe`, `embed`, `object`, `handler`, `listener`) under any namespace prefix (non-ASCII included), `javascript:`, `vbscript:` and `data:text/html` even when spelled with numeric character references or tabs and newlines, and `<?xml-stylesheet` all fail as `svg_script`. Every `href` and `xlink:href` is judged on its own, and so are the values an animation of an href sets (`attributeName` and the values read with character references decoded). Markup declarations or an internal DTD subset, a named character reference XML does not define (such as `&colon;`), and an XML declaration naming an encoding the scan cannot read fail as `svg_encoding`. `data-onclick` and similar attributes no longer count as handlers.
- The image embedded-code patterns add a server-side include command (`<!--#exec`) and drop `<%`, two bytes that occur by chance in compressed image data, so ordinary photos failed `image_embedded_content`.
- `rewrite_image` builds its output from the decoded pixels alone, so no comment, EXIF, XMP, ICC profile or other block of the original survives, and it opens only PNG, GIF, JPEG, BMP, WebP and TIFF. It keeps a palette image's transparency and alpha table, turns the image upright as its EXIF orientation says, holds one copy of the pixels instead of three, keeps only the first frame or page, and writes TIFFs deflate-compressed.
- `rewrite_images` without Pillow now stops start-up (`ImportError`, a clean error in the CLI and service). Before, each image got a LOW finding and the upload passed without the requested check.
- A content check that breaks on some input fails the file with `content_not_inspected` (high) instead of raising out of `validate` (the service answered 500).
- The HTTP service refuses a request without the API key before reading any of its body (only `/healthz` stays open), answers `/healthz` on the event loop so busy validation threads cannot stall it, answers 422 unless the request holds exactly one `file` part, and validates the filename as the client sent it rather than the shortened one the multipart parser reports for a Windows path; a part that names its filename more than once, or in the `filename*` form, gets 422.
- `upload-sentinel serve` refuses to listen on a non-loopback address without an API key (it used to warn). **Breaking** for the Docker image, which listens on `0.0.0.0`: set `UPLOAD_SENTINEL_API_KEY`, or pass `--allow-unauthenticated` when something in front of it already controls access.
- The CLI shows control characters in file names, archive entry names, messages and policy errors as `\xNN`, so a scanned file cannot send escape sequences to the terminal, and with `rich` installed, `[...]` in a name is no longer read as markup.
- A policy that gives a key twice is an error; before, the last one won silently, so a second `content` mapping could turn the content checks off.

### Added

- `serve --workers N` (or `UPLOAD_SENTINEL_WORKERS`) runs several worker processes, for many uploads at once.
- An opt-in result cache (`cache_size=N`, `serve --cache-size N` or `UPLOAD_SENTINEL_CACHE_SIZE`) reuses the findings for an upload seen before (same bytes, name and content type). The malware scan always runs.
- Python 3.14 and 3.15 are tested in CI and listed as supported.
- **Breaking: image pixel limit (ASVS 5.2.6), on by default.** Width and height are read from the image header (PNG, GIF, JPEG, BMP, WebP, TIFF) without decoding; an image over `content.max_image_pixels` (50,000,000 by default; Python `max_image_pixels=`), or whose header cannot be read, fails the new `image_dimensions` finding (high). Raise the limit to accept larger images. With `rewrite_images` on, nothing over the limit is decoded, and `rewrite_image()` takes a `max_pixels` limit.
  - Every size a decoder may use counts: every GIF frame, every WebP bitstream and animation frame (each must fit the canvas), and the largest TIFF page, SubIFDs included, with a tile larger than its page counting as the page's size (also in `rewrite_image`, before decoding).
  - Headers are read as decoders read them. Unreadable: a second PNG `IHDR` before the image data; a JPEG without exactly one frame header up to the start of scan, a frame header after the first scan, or a marker decoders disagree on (JPG `C8`, DHP `DE`, JPG0–JPG13 `F0`–`FD`, or one without a length before the frame header); a TIFF with a repeated width or length tag, overlapping IFDs, or more entries than the file can hold.
- `block_csv_formulas` (`rules.content.block_csv_formulas`, off by default): a `.csv` or `.tsv` with a cell that starts with a formula character (`=`, `+`, `-`, `@`, tab, CR, LF, NUL, or the full-width forms, per OWASP CSV Injection and ASVS 1.2.10) fails the new `csv_formula` finding (high), unless the cell is a plain number. Cells are split on `,`, `;`, tab and the character a first line `sep=X` names (a `sep=` line naming no usable separator fails), and rows on CR LF, LF and CR, after leading spaces, quotes, vertical tabs and form feeds; a plain number means ASCII digits only; UTF-8 and UTF-16 byte order marks are honoured. The finding names the line and cell, never the cell's text.
- `upload_sentinel.sanitizers.content_disposition(filename, inline=False)` (ASVS 5.4.1, 5.4.2): a safe `Content-Disposition` header value for serving a file. The name is sanitised and given both as an ASCII `filename="..."` and, when needed, as an RFC 5987 `filename*=UTF-8''...`; the value is printable ASCII only, so a name cannot inject a header.
- The archive limits can be set per upload feature (ASVS 5.1.1, 5.2.3): `max_unpacked_size` (100 MB), `max_compression_ratio` (100), `max_archive_entries` (10,000) and `max_archive_depth` (3), in Python and under `rules.content` in a policy. The defaults are unchanged.
- `block_active_content` (`rules.content.block_active_content`, off by default; needs content checks on and the new `pdf` extra, pikepdf, and stops start-up without it) fails the new `active_content` finding (high):
  - **PDF:** one that can run code, carry files or send form data (`/JavaScript`, `/JS`, `/Launch`, `/EmbeddedFile(s)`, `/EF`, `/FileAttachment`, `/GoToE`, `/RichMedia`, `/XFA`, `/AA`, `/SubmitForm`, `/ImportData`). PDFs are first read once by a tokenizer that takes time linear in their size and counts what QPDF would parse (at most 100,000 objects and 1,000,000 values), then with pikepdf (QPDF): every object, object streams included, within the archive size limits. An encrypted or damaged PDF, one using LZW, or one too large to read fails. A PDF is recognised by its header under any name; a ZIP not named `.pdf` that also has a PDF header counts as a PDF only when a reader would find its cross-reference data.
  - **Office:** macro projects (by part name, relationship or content type), Excel 4.0 macro sheets, ActiveX, embedded OLE objects or macro-enabled documents, a macro-enabled content type, templates or objects loaded from elsewhere (template injection), and DDE fields and links, read from every XML part with Python's XML parser (namespaces, character references; a part with a DTD or that is not well-formed fails).
  - **OpenDocument:** Basic and script folders, however their entry names are spelled (`./`, `//`, `\`), and scripts or macro bindings in a flat OpenDocument file (`.fodt` and friends, or XML in the OpenDocument namespace under any name). A ZIP with both the Office and the OpenDocument markers gets both rule sets.
  - **RTF:** embedded objects. **Legacy binary Office files** (OLE compound files) cannot be checked and fail.
  - A file that reads as more than one kind of document (PDF, legacy Office, RTF, ZIP) fails, and so does one that cannot be read. Documents embedded in an Office file, or held in any ZIP, are judged the same way, down to `max_archive_depth` and within the archive size budget; an ordinary ZIP gets an `active_content` finding only when something inside it fails.
- `UploadInput` (what `validate_upload` takes) is exported from `upload_sentinel`, and `sanitize_filename`, `generate_filename` and `rewrite_image` from `upload_sentinel.sanitizers`.
- `require_signature` (`rules.magic_bytes.require_signature` in a policy, off by default): an extension with no known signature, such as `.txt` or a name with no extension, fails `magic_bytes` (high) instead of passing with a LOW "cannot verify" finding. For services that should accept only types they can verify. It needs the magic bytes check on; turning it on with that check off is an error.
- `Scanner`, the protocol every malware engine meets, is now exported from `upload_sentinel.scanners`, and the README shows how to bring your own scanner (a vendor SDK, an internal service, a hash blocklist) from Python. Custom scanners are held to the same fail-closed rules as ClamAV and YARA; no behaviour changes.
- Scanner plugins for policy files: an installed package can register a scanner under the `upload_sentinel.scanners` entry-point group, and `rules.malware.engine` can name it, with an optional `options` mapping passed to its factory. A plugin can never take a built-in name (`clamd`, `yara`, `icap`, `http`, `command`), and an unknown, duplicated or broken plugin stops start-up.
- ICAP scanning (`engine: icap` with `url: icap://host[:port]/service` in a policy, or `IcapScanner` from Python), so any antivirus or DLP product that speaks ICAP (RFC 3507) can scan uploads. Only `204` with no threat header is clean; anything unexpected fails closed. `icaps://` is ICAP over TLS (port 11344 by default) with the certificate and host name checked.
- HTTP scanning APIs (`engine: http` with a `url` and an `http` mapping in a policy, or `HttpScanner` from Python): POST the upload to a scanning API (raw bytes or multipart) and map its JSON reply to a verdict with `verdict_field`, `clean_values`, `detected_values` and an optional `signatures_field`. Only a 200 with a matching verdict of the same type counts; anything else fails closed. `timeout` bounds the whole exchange, however slowly the server replies. HTTPS with certificate checks is required, except plain HTTP to `localhost`. In a policy the API key comes from the environment variable `api_key_env` names, never the policy itself, and an unset variable stops start-up.
- `rules.malware.tls`, shared by the ICAP and HTTP engines: `ca_file` to trust a private CA, and a client certificate for servers that demand one (mutual TLS) with `cert_file`, `key_file` and `key_password_env` (an encrypted key's password comes from the environment, never the policy). The Python scanners take `ca_file`, `cert_file`, `key_file` and `key_password`. It is accepted only with an `icaps://` or `https://` url, since a plain connection would ignore it.
- `CommandScanner` for the Python API: run a command-line scanner without a shell and read the verdict from its exit code (0 clean, 1 detected by default), with an optional `signature_pattern` to name what was found. Anything else fails closed. Bytes go to stdin; `input="file"` is an opt-in mode that writes a private temporary file, deleted after every scan, for scanners that only take a path. The program sees only `PATH`, `HOME`, locale and temporary-directory variables plus any names in `pass_env`; only the first 1 MiB of its output is kept; on POSIX it runs in its own process group, killed when the scan ends or times out. In a policy, `engine: command` with a `command` mapping, which also needs `UPLOAD_SENTINEL_ALLOW_COMMAND=1` in the environment, so a policy alone can never start a program.

### Changed

- **Breaking: clearer Python options.** `UploadSentinel(...)` takes its options by keyword only, so a positional call can no longer bind to the wrong option when one is added. `sanitize_filename=` is now `check_filename=` (it turns the filename *check* on or off, and shared its name with the `sanitize_filename()` function), and `scan_malware=` is now `scanner=` (it takes a scanner, not a yes or no). `Policy.sanitize_filename` is now `Policy.check_filename`, and in policy files `rules.filename.sanitize` is now `rules.filename.check`, like `rules.content.check` (the old key is an error that names the new one). `ClamdScanner` and `IcapScanner` take `timeout` by keyword only, like the other scanners.
- **Breaking: the size check is always on, 10 MB by default (ASVS 5.2.1).** Before, `UploadSentinel()` and a policy with no `file_size` section had no size limit. Now a file over `max_file_size` (10 MB unless set; `limits.default_max_file_size`) fails `file_size` (high), and an empty file fails `file_size_empty` (high). `validate(path)` reads at most the limit (it used to read up to 100 MB with no limit set), and the HTTP service caps request bodies at the same value. Raise the limit to accept larger files; `max_file_size=None` is now an error rather than "no limit". `Policy.to_dict()` always writes `file_size.max`.
- An upload over `max_file_size` is judged as cut off at the limit: it fails `file_size`, and its content is neither inspected (`content_not_inspected`) nor sent to a malware scanner (`malware_not_scanned`), so a large upload costs no more than one at the limit. An `UploadInput` whose `size` is smaller than its data is judged by the data's length.
- **Breaking: the extension check is always on.** With no allowlist, the built-in list of dangerous extensions (`.php`, `.exe`, `.svg`, `.html`, ...) is now enforced as a blocklist; before, `UploadSentinel()`, `upload-sentinel scan` without `-e`, and a policy with no `extensions` list checked no extension at all. To accept a type on that list, such as `.svg`, name it in an allowlist. A policy that sets `rules.extensions.mode` without the list for it is now an error; leave `mode` out to use the built-in list alone.
- **Breaking: reserved device names and over-long filenames fail.** `reserved_name` and `filename_length` are now high instead of medium, so `CON.txt`, `nul.pdf` or a name over `max_length` UTF-8 bytes (255 by default) fails the upload instead of only being reported. Windows cannot store such a file, and most filesystems cannot store a name that long. The reserved list also gains `COM¹`, `COM²`, `COM³`, `LPT¹`, `LPT²` and `LPT³`, which Windows treats as port names. Raise `max_filename_length`, or turn the filename check off (`check_filename=False`, `filename.check: false`), to accept them.
- **Breaking: a list that is given must name something.** In a policy, `extensions.allowed`, `extensions.blocked` or `content_types.allowed` with a `null` value is an error, as `[]` already was; leave the key out for no list. Each extension entry must be one extension such as `.pdf` or `pdf`: an entry that could never match (`*.pdf`, `tar.gz`, `.pdf ` with a space) is an error. `UploadSentinel(...)` refuses an empty list or a bare string for `allowed_extensions`, `blocked_extensions` and `allowed_content_types` (only `None` means no list), checks extension entries the same way and adds a missing leading dot, as policies do. `upload-sentinel scan -e` and `init -e` refuse an empty or invalid entry.
- Size settings have a ceiling: `file_size.max` and `content.max_unpacked_size` (and `max_file_size=`, `max_unpacked_size=` in Python) must be at least 1 byte and at most 2^53 bytes (`limits.max_size_setting`); a larger value is refused when it is set instead of loading and then making scans raise. `validate(path)` no longer asks the operating system for the whole limit up front, so a large limit works with a small file.
- Policy errors are clean `ValueError`s naming the file: a YAML syntax error, a key given twice, and a policy nested too deeply for the YAML parser (which raised `RecursionError`). They name unknown keys with `repr()`.
- `upload-sentinel scan` refuses `-e`, `-s` or `--no-content` together with `-p` instead of ignoring them, and refuses anything that is not a regular file (a FIFO or device is no longer read, so it cannot hang a scan). With `--json` it lists a file it could not scan as `{"filename", "passed": false, "error"}`. `scan -s` and `init -s` refuse a size the library would refuse (unparseable, 0, under 1 byte) with a usage error (exit 2) instead of a traceback or a policy `scan` cannot load.
- `upload-sentinel init` no longer overwrites an existing output file (or writes through a link at that path); pass the new `--force` to replace it. It checks the policy it is about to write as `scan -p` would and refuses one that would not load.
- A built-in malware scanner (ClamAV, ICAP, HTTP, command, YARA) now runs while the other checks run, so its wait overlaps theirs instead of adding to it. Findings and their order are unchanged. Custom scanners still run last, on the calling thread.
- Filename findings now give `owasp_reference: "Filename Safety"`, the cheat sheet's current section name, instead of "Filename Sanitization" (the CLI `audit` list too). The reference is human text, not part of the spec's contract.
- The Docker image runs on Python 3.15 (was 3.12).
- The README and `scan --help` say that a Content-Type is checked only against a content-type allowlist (`content_types.allowed`), and the README says to write sizes in policies as quoted strings such as `"10MB"`, since YAML 1.1 reads an unquoted `010` as 8.
- The specification (`spec/SPEC.md`) now spells out, precisely enough to port: how `%00` is removed from a filename (one pass); how CP437 entry names read control bytes and what a directory entry is; the PDF scan's tokens, literal strings, name escapes, stream data and reading of `/Size`, `/Index` and `/Length`; the `startxref` test that decides whether a ZIP is also a PDF; which XML declaration the SVG scan judges; and the CSV check's plain-number rule.

### Removed

- **Breaking:** Python 3.10 support (it reached end of life); 0.3.0 needs Python 3.11 or newer.
- **Breaking: `score`,** from `ValidationResult` and from the JSON of the CLI and HTTP service. It counted passing INFO findings too, so a file that failed could still show a high score such as `13/14`. Use `passed`, and `failed_checks` for the failures; the CLI now shows the number of failed checks.
- **Breaking:** `FilenameValidator.generate_safe_name()`; use `upload_sentinel.sanitizers.generate_filename()`, which it only called.

### Fixed

- `ClamdScanner` closes its socket when a scan's time runs out while it is still connecting. Before, each such scan left a socket open until garbage collection. The new ICAP scanner shares the fix.
- `upload_sentinel.__version__` is read from the installed package's metadata, so it always matches the version `pip` reports.
- `format_size` uses integer arithmetic, so it formats any size.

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
