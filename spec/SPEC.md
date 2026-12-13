# Upload Sentinel specification (draft 0.1)

Language-neutral definition of what an Upload Sentinel implementation does. The Python
package is the reference implementation; **this document, `spec/data/`, `spec/policy.schema.json`
and `spec/vectors/` are the contract.** An implementation conforms when it passes every case in
`spec/vectors/` and rejects every policy `policy.schema.json` rejects.

Status: draft. The Python reference is published on PyPI, but the project is pre-1.0, so this may change incompatibly until 1.0; such changes are called out in `CHANGELOG.md`.

## 1. Model

**Input** — what is validated:

| Field | Meaning |
|---|---|
| `filename` | Client-supplied, untrusted string, used verbatim. It is **never** turned into a filesystem path; implementations must not write the upload to disk under this name. |
| `data` | The file's bytes (possibly only a prefix, see `size`). |
| `content_type` | Optional client-supplied header value. |
| `size` | The file's true size in bytes. If `len(data) < size` the input is *truncated*. Defaults to `len(data)`, and is never taken as less than it. An input whose `size` is over `file_size.max` is judged as truncated to its first `file_size.max` bytes: it fails `file_size` anyway, and its content is neither inspected nor scanned. |

**Result** — an ordered list of *findings* plus a verdict:

| Field | Meaning |
|---|---|
| `check` | Stable identifier of the check (e.g. `path_traversal`). |
| `severity` | `critical`, `high`, `medium`, `low`, `info`. |
| `passed` | Whether this check passed. |
| `message`, `details`, `owasp_reference` | Human text. **Not** part of the contract. |

The upload **passes** iff no finding with `passed = false` has severity `critical` or `high`.
Medium and low failures are advisory (strict mode, a CLI concern, fails on any failed finding).

Findings are produced by validators run in a fixed order (section 4). Order inside a validator is
fixed too. Conformance compares the exact ordered list of `(check, passed, severity)`.

## 2. Text rules

These are deliberately independent of language, locale and platform path libraries.

- **ASCII case folding.** `lower`/`upper` change only `A-Z` / `a-z`. No Unicode or locale rules
  (Java: never plain `toLowerCase()`; the Kelvin sign U+212A must stay as is).
- **ASCII whitespace** is exactly space, `\t`, `\n`, `\r`, `\f`, `\v`.
- **`basename(name)`** — the text after the last `/` or `\` (empty if the name ends in one).
- **`split_ext(name)`** — first remove all trailing `.` and space characters (Windows ignores
  them, so `shell.php.` and `shell.php ` run as `shell.php`). Then let `i` be the index of the
  last `.`. If there is none or `i == 0` the extension is `""` and the stem is the (stripped)
  name. Otherwise stem = `name[:i]` and extension = ASCII-lowercase of `name[i:]` (including the
  dot). So `.bashrc` has no extension, `a.` has stem `a` and no extension, `shell.php.` has
  extension `.php`, `archive.tar.gz` has stem `archive.tar` and extension `.gz`.
- **`type_ext(name)`** — the extension that decides what a file is treated as: `split_ext(name).ext`, except that when that is `""` and `name` with trailing `.` and space removed starts with `.` and is longer than one character, it is that stripped name ASCII-lowercased (`.php` has type extension `.php`, `.bashrc` has `.bashrc`). Servers and browsers may treat `.php` as PHP, so every rule below uses it except the allowlist, which uses `split_ext` (a name with no ordinary extension is never allowed).
- **Length** of a filename is its length in UTF-8 **bytes**. (Corpus inputs contain no lone
  surrogates.)
- **Substring matching** on file content works on raw bytes after ASCII-lowercasing the bytes.
  Do not decode the content as text first.

## 3. Policy

`policy.schema.json` is normative: unknown keys, wrong types, an empty allowlist, a list key
given with a `null` value (`allowed:` with nothing after it), an extension entry that is not a
single extension (it must match `^\.?[A-Za-z0-9_+-]+$`, so `*.pdf`, `tar.gz` and `.pdf ` are
errors), a `blocked` list in allowlist mode (or `allowed` in blocklist mode), a `mode` given
without its list, etc. are errors. Only leaving a list's key out means "no list". With no list at all, the extension check still runs in blocklist mode with the built-in
dangerous list. Defaults:

| Setting | Default |
|---|---|
| `extensions.mode` | `allowlist` when `allowed` is set, `blocklist` otherwise (the dangerous list alone when nothing is listed) |
| `extensions.check_double_extensions`, `check_null_bytes` | `true` |
| `file_size.max` | `10485760` bytes, 10 MB (`limits.default_max_file_size`) |
| `filename.check` | `true` |
| `filename.max_length` | `255` (UTF-8 bytes) |
| `magic_bytes.enabled` | `true` |
| `magic_bytes.require_signature` | `false` (`true` with `enabled: false` is an invalid policy) |
| `content.check` | `true` |
| `content.rewrite_images` | `false` (optional capability, outside conformance) |
| `content.max_image_pixels` | `50000000` (`limits.default_max_image_pixels`) |
| `content.max_unpacked_size` | `limits.max_decompress_size` (100 MB); a size as for `file_size.max`. Used wherever this spec says `max_decompress_size` |
| `content.max_compression_ratio` | `limits.max_decompress_ratio` (100). Used wherever this spec says `max_decompress_ratio` |
| `content.max_archive_entries` | `limits.max_archive_entries` (10,000). Used wherever this spec says `max_archive_entries` |
| `content.max_archive_depth` | `limits.max_archive_depth` (3). Used wherever this spec says `max_archive_depth` |
| `content.block_csv_formulas` | `false` (optional capability; `true` with `check: false` is an invalid policy) |
| `content.block_active_content` | `false` (optional capability; `true` with `check: false` is an invalid policy; it needs a full PDF parser, and an implementation without one stops start-up when it is on) |
| `malware` | absent or `null`: no scanning |

Extensions in a policy get a leading `.` added if missing. A section that is `null`/empty means
"all defaults". `file_size.max` is bytes or `<number><unit>` with unit `B|KB|MB|GB`
(case-insensitive, binary multiples, decimal numbers allowed, value truncated toward zero; a bare
number means bytes; ASCII digits only; surrounding ASCII whitespace allowed). `file_size.max` and
`content.max_unpacked_size` must come to at least 1 byte and at most `limits.max_size_setting`
(2^53 bytes, the largest integer every JSON reader holds exactly); a larger value is an invalid
policy.

A number anywhere in a YAML policy must be a plain decimal, which every YAML version and JSON read
alike: an integer is an optional sign and ASCII digits without a leading zero (`0` itself is
fine); a float is an optional sign, digits with a `.` (`2.5`, `.5`, `2.`) and an optional
exponent, or YAML's `.inf` and `.nan` (which the range checks then refuse). An unquoted scalar
that YAML 1.1 reads as a number in any other form (octal `010`, hex `0x10`, binary `0b10`, base
60 `1:00:00`, or with `_` as in `1_000`) makes the policy invalid, even where a string is
allowed; quoted, it is a string.

Validators that are enabled, in this order (the pipeline):

1. **Extension** — always. Allowlist mode iff `extensions.allowed` is set; otherwise blocklist mode, with the dangerous list plus `extensions.blocked` if set.
2. **Content-Type** — iff `content_types.allowed` is set.
3. **File size** — always, with `file_size.max` or its default.
4. **Filename** — iff `filename.check`.
5. **Magic bytes** — iff `magic_bytes.enabled`.
6. **Content** — iff `content.check` or `content.rewrite_images`.
7. **Malware** — iff a scanner is supplied (§4.7), either by the integrator or by `malware.engine` in the policy.

## 4. Validators

Constants come from `spec/data/` (`rules.json` for limits and patterns, `signatures.json`,
`dangerous_extensions.json`, `mime_types.json`, `reserved_names.json`). Object key order in those
files is significant where noted.

### 4.1 Extension
`name = basename(filename)`; `clean = name` with every `\x00` removed and then every `%00` removed in one left-to-right pass (so `%%0000` leaves `%00`);
`ext = split_ext(clean).ext` and `text = type_ext(clean)`. `cut(e)` is `e` up to (not including) its first `;` or `:`, which IIS and NTFS
streams treat as the end of a name; it is used only where it makes a check stricter, never for the allowlist.
`dangerous_name` is true iff `clean`, with trailing `.` and space removed and ASCII-lowercased, is in the
`names` of `dangerous_extensions.json` (server configuration files such as `.htaccess`).

| Finding | When | Failed severity |
|---|---|---|
| `null_byte_injection` | if `check_null_bytes`; always emitted; checks the **full** filename for `\x00` or `%00` | critical |
| `double_extension` | if `check_double_extensions`; always emitted. Split `clean` on every `.` (keep empty segments) into `parts`. If `len(parts) <= 2`: passed (info). Else extensions = `"." + asciilower(p)` for `parts[1:]`; if `cut()` of any except the last is in the dangerous list: failed. Otherwise passed (low). | critical |
| `extension_allowlist` | allowlist mode; passed iff `ext` (uncut) is in the (ASCII-lowercased) allowlist and not `dangerous_name` | critical |
| `extension_blocklist` | blocklist mode; blocked set = dangerous list ∪ custom blocked; passed iff `cut(text)` is not in it and not `dangerous_name` | high |

### 4.2 Content-Type
`ext = type_ext(basename(filename))`. If no content type: with an allowlist configured, one `content_type_allowlist` finding, failed (high), since a missing type cannot be in it; otherwise one `content_type` finding, passed (low).
Otherwise `ct` = ASCII-lowercase of the text before the first `;`, with leading/trailing space and tab trimmed.

| Finding | When | Failed severity |
|---|---|---|
| `content_type_allowlist` | iff an allowlist is configured; passed iff `ct` in it | high |
| `content_type_extension_mismatch` / `content_type_extension_match` | iff `mime_types.json` has `ext`; passed iff `ct` is one of its types | medium |

### 4.3 File size
| Finding | When | Failed severity |
|---|---|---|
| `file_size_empty` | only if `size == 0` (failed) | high |
| `file_size` | always; failed iff `size > max` | high |

### 4.4 Filename (examined verbatim, including directory parts)
In order:

| Finding | Rule | Failed severity |
|---|---|---|
| `filename_empty` | only emitted if the filename is `""` (failed) | high |
| `path_traversal` | failed if the ASCII-lowercased name contains any of `path_traversal_patterns`, **or** contains `/` or `\` | critical |
| `dangerous_characters` | failed if any character is in `dangerous_filename_chars`, is `\x00`, or has a code point in `dangerous_filename_control_ranges` (C0 controls, DEL, C1 controls, and invisible format characters such as direction overrides, isolates and zero-width spaces) | high |
| `filename_length` | failed iff UTF-8 byte length `> max_length` | high |
| `filename_format` | failed if, for `name = basename`, `stem = split_ext(name).stem`: stem starts with `.`, ` ` or `-`; stem ends with ` `; stem contains `..`; or `name` ends with `.` or ` ` | medium |
| `allowed_characters` | failed if any character is outside the safe set (default: `A-Z a-z 0-9 - _ . space`; or exactly the characters of `allowed_chars`). `allowed_chars` is a literal set, not a regex. | medium |
| `reserved_name` | `stem = asciiupper(basename.split(".")[0])` with trailing spaces removed; failed if in `reserved_names` | high |

### 4.5 Magic bytes
`ext = type_ext(basename(filename))`. Emits exactly one `magic_bytes` finding:

- `ext` has no signatures: passed (low); with `magic_bytes.require_signature`, failed (high).
- Else take the first `max(max signature end offset, 512)` bytes. If empty: failed (high).
- A signature matches if `header[offset:offset+len] == bytes`. Try signatures in file order, first match wins.
  For a `RIFF` signature on an extension listed in `riff_form_types`, `header[8:12]` must also equal that form type or the signature does not match.
- Match: passed (info). No match: failed (high).

### 4.6 Content
An implementation that cannot complete these checks on an input (any internal error) reports exactly one finding `content_not_inspected`, failed (high), and nothing else from this section; it never raises out of validation. If the input is truncated: exactly one finding `content_not_inspected`, failed (high); nothing else. Otherwise let `ext = type_ext(basename(filename))`. If `ext` is in `uninspected_archive_extensions` (formats nothing here parses), or the data matches an entry of `uninspected_archive_signatures` (every one of its `parts` has `data[offset:offset+len] == bytes`), or is an **ARJ** archive (bytes `60 EA`, a u16le size `s` with 1 ≤ `s` ≤ 2600, and a u32le at `4 + s` equal to the CRC-32 of `data[4:4+s]`), or a raw **LZMA** stream (at least 14 bytes; byte 0 below 225 with `lc + lp ≤ 4`, where `lc = b0 mod 9` and `lp = (b0 div 9) mod 5`; a u64le uncompressed size at 5 that is `2^64 - 1` or at most `2^38`; byte 13 equal to 0; a u32le dictionary size at 1 of at least 4096; and, if the uncompressed size is 0 (an empty stream), a dictionary size equal to `2^n` or `2^n + 2^(n-1)` for some `12 ≤ n ≤ 31`, else an LZMA decoder that, given the first 65,536 bytes, produces 256 bytes (or all of a smaller declared uncompressed size), or reaches the end of a non-empty stream, without an error; if bytes 14–17 are all 0 and those bytes are all one value, the decoder must go on to produce a byte of another value within the first 1,048,576 bytes of output, without an error; if the data is shorter than 65,536 bytes and ends before the decoder decides, or the output stays one value for that long, the dictionary size decides as for an empty stream; the first 256 bytes do not depend on the dictionary size, so the decoder uses a dictionary of at most 8 MiB, never the declared one), or a **tar** header of any format at any 512-byte boundary in the first 8192 bytes (GNU tar skips blocks that are not headers): a 512-byte block whose checksum field, bytes 148–155 read as tar readers read a number, equals the sum of the block's bytes with bytes 148–155 counted as spaces, taking the bytes as unsigned or as signed. A tar number is base-256 if its first byte is `80` (the rest, big-endian) or `FF` (negative); otherwise leading spaces are skipped, it ends at the first NUL or space (whatever follows is ignored), and what remains must be one or more of `0`–`7`. The other fields are not checked, since readers accept almost anything in them), or a **cpio** archive (`070701` or `070702` followed by 104 hex digits; `070707` followed by 70 octal digits; or, in either byte order, a u16 `0o070707` at 0, a u16 mode at 6 whose `0o170000` bits are a file type (`0o010000`, `0o020000`, `0o040000`, `0o060000`, `0o100000`, `0o120000` or `0o140000`), and a u16 name size `n` at 20 with 2 ≤ `n` ≤ 1024 whose name, the `n` bytes from 26, has its only NUL at its end), so such an archive is caught under any name: exactly one finding `content_not_inspected`, failed (high); nothing else. Otherwise emit in this order:

**Archive** (`ext` in `archive_extensions`, or the data *looks like a ZIP*, whatever its name: it starts with `PK\x03\x04`, or `PK\x05\x06` occurs in its last 65,557 bytes (22 plus the largest comment) at a position `p` with `p + 22 <= len(data)` that looks real: both u16le at `p + 4` and `p + 6` equal to 0 or `0xFFFF`; or the 4 bytes at `p - 20` are `PK\x06\x07` (a ZIP64 locator); or `PK\x01\x02` (a central directory header) sits at `p` minus the u32le directory size at `p + 12`, or at the u32le directory offset at `p + 16`. Readers ignore the disk numbers, so they alone never rule a record out. For an entry judged by its first and last bytes (below), a directory that starts before the last bytes is looked for in the whole entry; ZIP readers locate an archive from its end record, so a ZIP appended to another file is found too). If the data is not a well-formed ZIP (anything the parser cannot read cleanly), any entry's general-purpose flags (in its central directory record) set bit 0, 5, 6 or 13 (encrypted, patched data, strong encryption, encrypted directory: whatever the archive's sizes, since no entry is read before this), or any entry name, taken from the file *before* any truncation, contains a NUL byte: one `archive_integrity` failed (high), and nothing else from this group. The same goes for an archive that is **not canonical**: the last end-of-central-directory record (found by searching from the end of the data) must be followed by exactly its declared comment length. The **start of the central directory** is the position of that record minus the central directory size (minus the ZIP64 record and locator when present). If no field of the record holds its ZIP64 marker (`0xFFFF` or `0xFFFFFFFF`), the directory offset it declares must equal that start, both disk numbers must be 0, and the declared entry counts must equal each other and the number of entries read. If any does, the 20 bytes before the record must be a ZIP64 end of central directory locator (`PK\x06\x07`) naming disk 0, a total of 1 disk, and a ZIP64 end record at exactly 56 bytes before the locator; that record (`PK\x06\x06`, record size 44) must meet the same four rules with its 64-bit fields, and each field of the record that does not hold its marker must equal the ZIP64 value. Anything else is not canonical. The first entry must start at offset 0 (an archive with no entries must start with its end record), so nothing may come before the first entry or after the end record. It must also be **contiguous**: sort the entries by offset; the first is at 0, and each entry's local header must start with `PK\x03\x04`, agree with the central directory on the method, on the encrypted, data-descriptor, patched-data, strong-encryption and UTF-8 flags (bits 0, 3, 5, 6 and 11) and on the name (the raw local name bytes equal the directory name encoded as UTF-8 if the UTF-8 flag is set, else CP437), and, unless it uses a data descriptor, on the compressed and uncompressed sizes (a local size of `0xFFFFFFFF` is read from the local ZIP64 extra field, uncompressed size first). An entry ends at `offset + 30 + local name length + local extra length + compressed size`, where the compressed size is the central directory's; the next entry (or the start of the central directory for the last) must begin exactly there, or, for an entry with a data descriptor, 12, 16, 20 or 24 bytes later. Any other gap, overlap or duplicate offset makes the archive non-canonical. For an entry **with** a data descriptor the slack width gives the layout (12 or 20 bytes: no signature, 16 or 24: `PK\x07\x08` first; 20 or 24: 64-bit sizes) and it must repeat the directory's CRC, compressed size and uncompressed size, and the entry's method must be deflate (8). **Every** entry, with or without a descriptor, must hold what it declares, otherwise the archive is non-canonical: it must not be encrypted; its method must be stored (0) or deflate (8); stored bytes must be exactly the declared uncompressed size with the directory's CRC; deflated bytes must inflate (raw deflate) to a stream that ends exactly at the compressed size, produces exactly the declared uncompressed size (stop and fail as soon as it would exceed it) and has the directory's CRC. The local header of such an entry must have its CRC and sizes equal to 0, to `0xFFFFFFFF`, or to the directory's values; for an entry without a descriptor the local CRC must equal the directory's. The descriptor's layout is identified by the width of the gap, not by sniffing its bytes. Inflation is an implementation detail (the piece size is not normative), but the result is not: the stream must be complete, end exactly at the compressed size with nothing after it, and match the declared size and CRC. It is skipped when the sum of the declared uncompressed sizes of **all** entries exceeds `max_decompress_size` or `max_decompress_ratio` times the size of the data, because `archive_size` or `archive_bomb` fails such an archive anyway. Else, using the sizes **declared** in the central directory:

| Finding | Rule | Failed severity |
|---|---|---|
| `archive_entry_count` | only if entries `> max_archive_entries` | high |
| `archive_bomb` | `ratio = sum(declared uncompressed sizes) / len(data)`; always emitted; failed iff `ratio > max_decompress_ratio` | critical |
| `archive_size` | only if the sum `> max_decompress_size` | high |
| `archive_dangerous_contents` | only if, for some entry, with `base` = its base name with `\x00` and `%00` removed as in §4.1: `cut(type_ext(base))` is in the dangerous list, `base` is a dangerous name, or `base` has a dangerous extension before its last one (the `double_extension` rule of §4.1) | high |
| `archive_path_traversal` | only if some entry is unsafe: starts with `/` (after turning `\` into `/`), starts with a drive letter and `:`, or has a path component equal to `..` | critical |
| `archive_unsafe_names` | only if, for some entry, some component of its name (split on `/` and `\`, empty parts skipped) has a character in `dangerous_filename_chars` or in `dangerous_filename_control_ranges`, or is a reserved name (`asciiupper` of the text before its first `.`, trailing spaces removed, is in `reserved_names`) | high |
| `archive_symlink` | only if some entry is marked as a link by anything an extractor might read, in the central directory or its local header: its Unix mode `(external_attr >> 16) & 0o170000 == 0o120000` (whatever the "created by" system byte says); the Windows reparse-point attribute `external_attr & 0x400`; an extra field block `0x756E` (ASi Unix) that is shorter than 14 bytes, whose mode (u16 at 4) is a link, whose link size (u32 at 6) is not 0, or that is longer than 14 bytes; or a block `0x000D` (PKWARE Unix) longer than 12 bytes. Extra field blocks are a u16 id and a u16 size then that many bytes; an extra field the blocks do not fill exactly also counts as a link | high |
| `archive_type_mismatch` | only if some entry *at a level that was read* has a `type_ext` (of its base name) with signatures that is not in `archive_entry_signature_exempt`, and its decompressed bytes match none of them by the rule of §4.5 (an empty entry matches none) | high |
| `archive_nesting` | only if some entry *at a level that was read* is an archive that was not opened: its first bytes match `uninspected_archive_signatures`, or it is a ZIP (starts with `PK\x03\x04`, or has an end record as defined above) at level `max_archive_depth` | high |

**Entry names.** An entry's name is its central-directory name, decoded as UTF-8 if the UTF-8 flag (bit 11) is set, else as CP437. With the flag set, bytes that are not valid UTF-8 (strictly: no overlong forms, surrogates or values above U+10FFFF) make the archive not well-formed: `archive_integrity`. CP437 is the IBM PC code page as Python's `cp437` codec reads it: bytes `00`–`7F` are U+0000–U+007F, so the control bytes `00`–`1F` and `7F` stay control characters (and fail `archive_unsafe_names`), never the graphic symbols the code page also shows for them, and `80`–`FF` are the code page's characters (`80` is U+00C7, `FF` is U+00A0). The name is used as stored, on every platform: a `\` is never turned into a `/` (rules that care split on both). An entry is a **directory** if its name ends in `/`; a name ending in `\` is not one, since extractors on Unix write it as a file whose name ends in a backslash. Either way its base name is empty, so it has no type. Directory or not, every entry's data is read and judged like any other entry's (as a nested archive, or by the active-content rules), since a reader that walks the entries reads a directory entry's data too. When the flag is clear and the raw name bytes are valid UTF-8, or hold at least one well-formed UTF-8 sequence of two to four bytes, their UTF-8 reading, with each byte that is not part of a valid sequence read as U+FFFD (as Python's `errors="replace"` does), is another name of the entry (Info-ZIP on Unix writes and extracts the raw bytes, so one stray byte does not stop the rest from showing as UTF-8). An entry may also carry an Info-ZIP Unicode Path extra field (header `0x7075`: a version byte, a CRC-32, then a UTF-8 name; read from the central directory's extra field, CRC not checked). Some extractors write that name and others ignore it, so when it, or the UTF-8 reading above, is present and differs from the entry's name, every rule that looks at entry names (the rows above, `archive_type_mismatch`, and the active-content rules below) applies to both, and the entry fails a rule if either name does. A finding shows such an entry as its name followed by `(Unicode Path name: ...)`.

**Nested archives.** The archive above is level 1. A ZIP inside it (an entry whose decompressed bytes start with `PK\x03\x04` or have an end record where readers look for one; the entry's name does not matter) is level 2, and so on; levels up to `max_archive_depth` are opened, in breadth-first order, and each is held to every rule of the integrity paragraph above, as its own data. If any of them fails, the whole group is exactly one `archive_integrity` failed (high), as for the outer archive. Every other row of the table is decided over the entries of **all** levels read: the entry count, the declared sizes summed over all of them (an archive entry counts with its own size and again through its entries), every entry's own name and mode. `archive_bomb` also fails if a nested archive's declared sizes sum to more than `max_decompress_ratio` times its own size; such an archive's entries are not read. Levels stop being read as soon as the entries collected so far break `max_archive_entries`, `max_decompress_size`, or `max_decompress_ratio` against the outer data, since their findings fail the file anyway: no further level is opened, not even one already found, so a nested archive found before that point is not held to the integrity rules. Implementations need not hold an entry whole to classify it: its first and last bytes decide.

**Image** (`ext` in `image_extensions`): for each `image_embedded_patterns` entry in order, if the ASCII-lowercased data contains the pattern: one `image_embedded_content` failed (high). Then exactly one `image_dimensions` finding, as below. (The rewrite check, if enabled, comes last and is outside conformance.)

**Image dimensions** (after the embedded-pattern findings). Read the width `w` and height `h` from the header as described below, never by decoding pixel data. All integers are unsigned unless stated; "u16le" is a 16-bit little-endian integer at the given byte offset, and so on. Any read past the end of `data`, any value that does not match, or a width or height of 0 makes the header **unreadable**.

- **Unreadable:** one `image_dimensions` failed (high), "image dimensions could not be read".
- **`w × h > max_image_pixels`** (computed without overflow; both fit in 32 bits, so the product fits in 64): one `image_dimensions` failed (high), naming `w`, `h` and the limit.
- **Otherwise:** one `image_dimensions` passed (info).

When `image_dimensions` failed, `image_rewrite` is not attempted (no finding for it), so an over-limit image is never decoded.

**PNG** (`.png`). Bytes 0–7 are `89 50 4E 47 0D 0A 1A 0A`; the chunk at 8 has length u32be(8) = 13 and type bytes 12–15 = `IHDR`; `w` = u32be(16), `h` = u32be(20). Then the chunks from offset 33 are walked (a u32be length `n`, a 4-byte type, `n` bytes, a CRC) until an `IDAT` chunk or fewer than 8 bytes remain; another `IHDR` among them is unreadable (a decoder may take its size).

**GIF** (`.gif`). Bytes 0–5 are `GIF87a` or `GIF89a`. Screen width u16le(6), height u16le(8), flags byte 10; if `flags & 0x80`, a global colour table of `3 × 2^((flags & 7) + 1)` bytes follows the 7-byte screen descriptor (which starts at 6). Then walk the blocks: `0x21` (extension): a label byte, then sub-blocks (a size byte `n`, then `n` bytes) until a size of 0; `0x2C` (image): left u16le, top u16le, frame width u16le, frame height u16le, flags byte; if `flags & 0x80`, a local colour table as above; then one byte (LZW minimum code size), then sub-blocks until a size of 0; `0x3B`: end. Any other byte, or the data ending before `0x3B`, is unreadable. `w` = the larger of the screen width and every frame's `left + width`; `h` likewise with `top + height` (a frame outside the screen still makes some decoders grow the canvas). At most 100,000 blocks are read; more is unreadable.

**JPEG** (`.jpg`, `.jpeg`). Bytes 0–1 are `FF D8`; position `p` = 2. Repeat: byte `p` must be `FF`; skip further `FF` fill bytes; the next byte is the marker `M`. If `M` is `DA` (start of scan): exactly one frame header must have been read, else the header is unreadable; then the rest of the image, up to the first EOI (`FF D9`) or the end of the data, is read too, since some decoders take a frame header after the first scan as the size: from the start of scan, find the next marker, `FF` (with any further `FF`) followed by a byte that is not `00` (a stuffed byte), `D0`–`D7` (restart) or `FF`; `D9` ends the image (anything after it, such as a second image in an MPO file, is not read); a frame header, `C8`, `DE` or `F0`–`FD` is unreadable; any other marker has a length `L` as below and its segment is skipped. At most 10,000 such markers are read, else unreadable. Otherwise only markers that carry a length and that decoders agree on may come: `C0`–`C7`, `C9`–`CF`, `DB`–`DD`, `DF`–`EF` and `FE`. Any other is unreadable: `00` (which decoders read as a stuffed byte and scan past), `01`, `02`–`BF`, `D0`–`D7`, a second `D8`, `D9`, and `C8` (JPG), `DE` (DHP) and `F0`–`FD` (JPGn), which one decoder skips byte by byte, another reads as a frame header (DHP) and libjpeg refuses. A length `L` = u16be right after `M` (counting itself, `L ≥ 2`). If `M` is a frame header (`C0`–`C3`, `C5`–`C7`, `C9`–`CB`, `CD`–`CF`): a second one is unreadable (decoders differ on which they keep); else the byte after `L` is the precision, then `h` = u16be and `w` = u16be. Skip the segment (`L` bytes after `M`) and repeat. `h = 0` (height defined later by a DNL marker) is unreadable. At most 10,000 segments are read; a header with no start of scan within them, or within the data, is unreadable.

**BMP** (`.bmp`). Bytes 0–1 are `BM`; the DIB header size `s` = u32le(14). If `s` = 12: `w` = u16le(18), `h` = u16le(20). If `s` ≥ 40: `w` = s32le(18), which must be > 0, and `h` = the absolute value of s32le(22) (negative means top-down). Any other `s` is unreadable.

**WebP** (`.webp`). Bytes 0–3 `RIFF`, 8–11 `WEBP`; the first chunk type is bytes 12–15, its data starts at 20.
- `VP8X`: `w` = u24le(24) + 1, `h` = u24le(27) + 1 (the canvas). The chunks after it, from `20 + L + (L mod 2)` where `L` = u32le(16), are then read in turn (type 4 bytes, size `n` u32le, data, a pad byte if `n` is odd) to the end of the data: every `VP8 ` and `VP8L` chunk's bitstream size (read as below from its data), and every `ANMF` frame's size (u24le at data offset 6, plus 1, by u24le at 9, plus 1) and the bitstreams among the chunks inside it (from data offset 16 to its end), must be at most `w` by `h`, else unreadable, since some decoders size the picture by its bitstream. A chunk that runs past the end of the data or of its frame, an `ANMF` inside an `ANMF`, or more than 100,000 chunks at one level is unreadable.
- `VP8 ` (lossy), with its data at `d` (20 for the first chunk): bytes `d+3`–`d+5` are `9D 01 2A`; `w` = u16le(d+6) & 0x3FFF, `h` = u16le(d+8) & 0x3FFF.
- `VP8L` (lossless), with its data at `d`: byte `d` is `2F`; with `b` = u32le(d+1), `w` = (b & 0x3FFF) + 1, `h` = ((b >> 14) & 0x3FFF) + 1.
- Any other first chunk is unreadable.

**TIFF** (`.tif`, `.tiff`). Bytes 0–3 are `49 49 2A 00` (little-endian, "II") or `4D 4D 00 2A` (big-endian, "MM"); BigTIFF (`2B`) is unreadable. The first IFD offset is u32(4). For each IFD: an entry count `n` = u16, then `n` 12-byte entries (tag u16, type u16, count u32, value u32 or offset), then the next IFD offset u32 (0 ends the chain). An entry with tag 330 (SubIFDs) of type 4 (LONG) or 13 (IFD) and count `k ≥ 1` names `k` more IFDs (the offset in its value field if `k` = 1, else `k` u32 offsets at the offset it gives), read like the others, chains and SubIFDs of their own included; any other type or a count of 0 is unreadable, and each offset read counts as one entry towards the limit below. In each IFD, tag 256 (ImageWidth) and tag 257 (ImageLength) must be present, each exactly once, with count 1 and type 3 (SHORT, the value in the first 2 bytes of the value field) or 4 (LONG); tags 322 (TileWidth) and 323 (TileLength) are optional, but if either is present both must be, under the same rules. A page's size is `(max(width, tile width), max(length, tile length))`, since a decoder allocates a whole tile. `w` and `h` are taken from the page with the **largest** size product (any page may be decoded). An IFD whose bytes (from its count to its next-IFD offset) overlap those of an IFD already read, an IFD past the end, more than 1,000 IFDs, or more entries in all than `len(data) div 12` is unreadable.

**SVG** (`ext` in `svg_extensions`):
Let `low` be the ASCII-lowercased data. A file the scan cannot read in full fails (`svg_encoding`), and every way of carrying script is a separate `svg_script` failure.

1. `svg_encoding` failed (high), in this order, once for each that applies: the data starts with `FF FE` or `FE FF`, or contains a `0x00` byte; the *encoding declaration* (below) names an encoding that, trimmed of ASCII whitespace, is not in `svg_allowed_encodings`; `low` contains `<!entity`, `<!attlist`, `<!element` or `<!notation`, or has `<!doctype` followed by `[` before the next `>` (an internal DTD subset can give elements default attributes, such as an event handler, and define entities); `low` contains `&` followed by a letter, other than `&amp;`, `&lt;`, `&gt;`, `&quot;` and `&apos;` (XML defines no other named reference, so its meaning depends on the parser; a document type's public identifier can make a browser load HTML's).
2. One `svg_script` failed (critical) per name in `svg_active_elements` (in order of first appearance in `low`) that appears as `<`, an optional namespace prefix (one or more bytes other than ASCII whitespace, `<`, `>`, `/`, `=`, `"`, `'` and `:`, non-ASCII included, then `:`), the name, then ASCII whitespace, `/`, `>` or the end of the data.
3. One `svg_script` failed (critical) if `low` has an event handler attribute: ASCII whitespace, `/`, `"`, `'` or `:`, then `on`, a letter `a-z`, any of `a-z0-9_.:-`, optional ASCII whitespace, `=`.
4. Let `dec` be `low` with every numeric character reference `&#` (`x` hex digits, or decimal digits) and an optional `;` whose value is below 128 replaced by that byte (lowercased), then every tab, newline and carriage return removed. One `svg_script` failed (critical) per `svg_threats` entry (in order) found in `dec`.
5. One `svg_script` failed (critical) if `low` contains `<?xml-stylesheet`.
6. Find **every** occurrence in `low` of `href` or `xlink:href` followed by optional ASCII whitespace, `=`, optional ASCII whitespace and a quote (`"` or `'`); its value runs from that quote to the next `"` or `'`. Each occurrence is judged on its own, even one inside another's value, so the search resumes right after the `=`, never after the value. If `dec` (rule 4, character references decoded) also has `attributename`, optional white space, `=`, optional white space, a quote, optional spaces, `href` or `xlink:href`, optional spaces and a quote (an animation of an href), every value of `to`, `from`, `by` or `values` in `dec` (the name not preceded by a name character; the value runs from the quote after `=` to the next `"` or `'`; `values` split at `;`) is judged too, whichever element it belongs to. If any value, after trimming ASCII whitespace, does **not** start with `#`, one more `svg_script` failed (critical). At most one such finding.
7. If there are no findings so far: one `svg_script` passed (info).

The **encoding declaration** is found in `low` by position alone: it is the first `<?xml` anywhere in the data (not only at its start, and inside a comment, a CDATA section or other markup too; `<?xml-stylesheet` and other names that start with `xml` count) that is followed, before the next `>`, by `encoding` (the end of a longer word such as `xencoding` counts too), optional ASCII whitespace, `=`, optional ASCII whitespace and a `"` or `'`. Its value is every byte from there up to the next `"` or `'` (either quote closes it, and it may hold a `>`); without such a closing quote that `<?xml` does not count. Only the first such declaration is judged, so one in a comment before the document's own declaration is the one judged. A file with none fails nothing here (XML then reads it as UTF-8).

These are byte patterns, not a parser: they err towards failing (text such as ` onset=` in a `<text>` element fails too), and a clean result is still not proof of a safe file.

**HTML** (`ext` in `html_extensions`): one `html_upload` failed (high).

**Active content** (only with `content.block_active_content`, an optional capability outside the default pipeline; for a document it recognises, exactly one `active_content`). A file is judged as each **kind of document** it reads as: a **PDF** (`ext == ".pdf"`, or `%PDF-` wholly in the first 1024 bytes; but a file that is also a ZIP, as in the Archive paragraph, and is not named `.pdf` counts as a PDF only if a PDF reader would find cross-reference data in it: the last `startxref` that lies wholly in its last 1024 bytes is followed, after any white space (`00 09 0A 0C 0D 20`), by a run of ASCII digits, read whole as a base-10 number `N` with any number of leading zeros (more than 20 digits after the leading zeros is no number); and at offset `N`, or at `N` plus the position of the first `%PDF-` that lies wholly in the first 1024 bytes, an offset that must be inside the data, there is, after at most 64 bytes of that white space, `xref`, or 1 to 10 digits, one or more white space bytes, 1 to 5 digits, one or more white space bytes and `obj`), a **legacy Office** file (it starts with the OLE compound file signature below), an **RTF** (below) and a **ZIP** (as in the Archive paragraph). A file that reads as more than one kind fails (high): each reader would open it as the kind it expects, so it cannot be judged as any one of them. A file of exactly one kind is judged by that kind's rules below; a file of none gets no `active_content` unless something inside it fails. A PDF is read as a conforming PDF reader reads it, with a full parser: through its cross-reference data (tables or streams), every object it lists, objects inside object streams included, with every standard filter the reader decodes, indirect references resolved, and names with `#xx` escapes decoded. Its *names* are every dictionary key and every name value in the trailer and in every object (arrays and dictionaries searched, references not followed, since every object is visited; a name-like run inside a string is not a name). Failed (high) if the PDF is encrypted; if the parser cannot open it without reconstructing its cross-reference data, or reports any problem while reading it (a damaged file that readers may repair differently); if the **scan** below fails it; if an object stream's filter (references resolved) is `LZWDecode` or `LZW`, a filter with no memory bound in the reference parser; if the cross-reference data places an object (not in an object stream) anywhere but at the start of an object header the scan read; if its object streams decode to more than `min(max_decompress_size, max_decompress_ratio × len(data))` bytes in total (and, for a PDF inside a ZIP, more than what is left of the budget below); if it has more than 100,000 objects in its cross-reference data; or if the tokens of the scan and of its decoded object streams (each read by the same scan) number more than 1,000,000 together; or if its names include any of `active_content.pdf_names`. Otherwise passed (info). Matching is on whole names: `/JSON` is not `/JS`. The list includes the keys and types that carry embedded files (`EF`, `FileAttachment`) and actions that send or import form data (`SubmitForm`, `ImportData`); ordinary links and navigation (`URI`, `GoTo`, `GoToR`, `OpenAction` itself) are not active content here. An implementation needs a full PDF parser for this option (§3). The **scan** reads the bytes once, from the start, as the PDF syntax defines them. White space is `00 09 0A 0C 0D 20`; delimiters are `( ) < > [ ] { } / %`; every other byte is regular. White space before a token is skipped, and the scan ends, after the last token, at the end of the data. A **token** is, by its first byte: a comment (`%` and every byte after it up to, not including, the next CR or LF or the end of the data); a name (`/` and the regular bytes after it, none at all included: a lone `/` is a name); `<<` or `>>` (two `<` or two `>` are always these, never part of a hex string); `[`, `]`, `{` or `}`; a hex string (`<`, then any hex digits `0-9 A-F a-f` and white space, then `>`; any other byte there, or the end of the data, fails the scan, so `<z>` fails); a literal string (below); or a run of one or more regular bytes (a number, keyword or other word). Any other byte (a `)`, or a `>` not followed by `>`) fails the scan. A **literal string** starts at `(` with a depth of 1; then a `\` and the byte after it, whatever that byte is, are content, `(` adds 1 to the depth, `)` takes 1 away, and every other byte is content; the string ends at the `)` that brings the depth to 0. A `\` as the last byte of the data, or the end of the data before the depth is 0, fails the scan. A literal string counts as one token plus one for each unescaped parenthesis after its `(`, the last `)` included: `(a)` is 2 tokens and `(a(b)c)` is 4. An **integer** is a run of regular bytes matching `[+-]?[0-9]+`, read in base 10 with any number of leading zeros (`+05` and `0005` are 5). Comments are tokens (they count towards the limit below) but are skipped when the rules below speak of the next or previous token. `<<` and `[` must be closed by `>>` and `]` in order, at most 500 deep (counting both together); a `>>` or `]` that does not close the innermost open one, or a `<<` or `[` still open at the end of the data, fails the scan. `{` and `}` are tokens but are not paired. A name is **compared** after decoding its `#xx` escapes: in one pass, left to right, each `#` followed by two hex digits becomes the byte they give (`#23` gives `#`, not read again) and any other `#` stays as it is, so `/Si#7Ae` is `/Size` and `/L#5aW` is `/LZW`. The rules that name `/Size`, `/Index`, `/Length`, `/LZWDecode` and `/LZW` apply to such a name wherever it appears outside strings, comments and stream data: as a key or a value, at any depth. **Stream data** follows only a token `stream` (exactly those six bytes as a run of regular bytes) whose previous token is a `>>` that leaves no `<<` or `[` open. The `stream` token must be followed at once by `CR LF`, `LF` or `CR` (anything else, white space or a comment included, fails the scan), and the data starts after it. The dictionary's **length** is unknown when its `<<` is read; each `/Length` read while that `<<` is the only open bracket, if the next token is a name or a run of regular bytes, sets it to that token's value when the token is an integer that does not start with `-`, and to unknown otherwise (a string, a hex string or a bracket after `/Length` leaves it as it was); a `/Length` followed by two integers and `R` sets it to unknown. If the length is known, the data is exactly that many bytes, which must all be within the data; after it, white space only, and then the next token must be the run `endstream` (a comment there fails the scan, as does anything else); otherwise the data runs to the first occurrence of the bytes `endstream` at or after its start, even inside a longer run of regular bytes (none: the scan fails). The scan resumes at that `endstream`, which it reads as a token (in a longer run, the whole run is the token). An **object header** starts at the first of two integers followed by `obj`; its position is where that first integer starts. The scan fails if a name is `/LZWDecode` or `/LZW`; if a `/Size` is followed by an integer over 100,000 (by its digits, leading zeros and a `+` ignored; a negative one never is); if an `/Index` is followed by `[` and the tokens up to the next `]` are anything but integers (comments aside; a string, a hex string, a name, `<<`, `[` or `{` fails), an odd number of them, or counts (every second integer) of which one is over 100,000 or whose non-negative ones add up to more than 100,000; if a `/Size` or `/Index` is followed by two integers and `R`; if it reads more than 1,000,000 tokens; or if it finds more than 100,000 object headers. Every rule here is decided by reading forward, so the scan takes time linear in the size of the data.

Otherwise, a file starting with the OLE compound file signature `D0 CF 11 E0 A1 B1 1A E1` (legacy `.doc`, `.xls`, `.ppt`) fails (high): it cannot be checked. An **RTF** (`ext == ".rtf"` or the data starts with `{\rtf`) fails (high) if it contains `\obj` followed by any ASCII letters, compared ASCII-case-insensitively (`\object`, `\objdata`, `\objupdate`...). A ZIP (as in the Archive paragraph, opened only if it is a well-formed archive; otherwise `archive_integrity` already fails it and there is no `active_content`) is an **Office package** if it has an entry named `[Content_Types].xml`, and an **OpenDocument package** if it has `mimetype` or `META-INF/manifest.xml` (entry names compared ASCII-case-insensitively, under every name an entry goes by, each split on `/` and `\` with empty and `.` parts dropped and joined with `/`, as extractors resolve them); a ZIP with both markers is held to both rule sets; any other ZIP is judged only by what is inside it (below). Entry names here follow **Entry names** in the Archive paragraph, so an entry with a different Unicode Path name is judged under both. An Office package fails (high) if, for some entry, with its name split on `/` and `\` and compared ASCII-case-insensitively: the last part is in `zip_macro_files`; a folder part is in `zip_active_folders`; the last part starts with `zip_ole_object_prefix` and ends with `.bin`; or the last part's extension is in `macro_package_extensions`. Its **XML parts** are read with a namespace-aware XML parser, as a reader sees them: character references are decoded, elements and attributes are matched by namespace URI and local name whatever their prefix, and a namespace below means the transitional or the strict (ISO 29500) URI, or no namespace. The XML parts are `[Content_Types].xml` (any entry with that name, compared ASCII-case-insensitively), read first, then every other entry whose name ends `.xml` or `.rels`, or whose content type in it is an XML type (ending `xml` before any `;`): an `Override` whose `PartName`, percent-decoded and without its leading `/`, equals the entry's name, else the `Default` for the entry's extension, both compared ASCII-case-insensitively. Each is parsed once, at most its declared size. A part that is not well-formed, or that has a document type declaration or an entity declaration, cannot be judged and fails (high). An implementation may bound its work per package; a package it gives up on fails (high). The reference examines at most 500,000 elements (those whose names, or attribute names, could be one of the names below, and the elements of a part that is not plain UTF-8) and fails a package with more. The package also fails if an attribute of `[Content_Types].xml` contains one of `macro_content_type_words` (ASCII-case-insensitively; macro-enabled, VBA project and macro sheet types); if a part has a `Relationship` element (package relationships namespace) whose `TargetMode`, trimmed, is `External` and whose `Type`, trimmed, ends in `/` plus one of `external_relationship_types` (both ASCII-case-insensitively); if a part has a `Relationship` element whose `Type`, trimmed, ends in `/` plus one of `macro_relationship_types` (ASCII-case-insensitively, whatever its `TargetMode`: a VBA project or an Excel 4.0 macro sheet under any part name); if a part has a `ddeLink` element (SpreadsheetML namespace); or if, in a part, the field code of some field, or any `instr` attribute in the WordprocessingML namespace, contains `DDE` or `DDEAUTO` (ASCII-case-insensitively) at the start or after white space or `{`, not followed by an ASCII letter, digit or `_`. A field runs from an `fldChar` element whose `fldCharType` is `begin` to the matching one whose type is `end` (both in the WordprocessingML namespace); fields nest, and a field's code is the text of its own `instrText` elements joined in order, without those of the fields nested in it. The `instrText` text outside any field counts as one more field code. An OpenDocument package fails (high) if an entry's first path part (exact case; parts split on `/` and `\`, empty and `.` parts dropped) is in `odf_script_folders` and it has more parts. A **flat OpenDocument** file (a whole document in one XML file: `ext` is `.fodt`, `.fods`, `.fodp` or `.fodg`, or the data, after an optional UTF-8 BOM and white space, starts with `<` and names the namespace `urn:oasis:names:tc:opendocument:xmlns:office:1.0` in its first 65,536 bytes) is a fifth kind of document. It is parsed as XML with namespaces; a file not named as one whose root element is not `document` in that namespace is not one after all. It fails (high) if it has an element `scripts` in that namespace or any element in `urn:oasis:names:tc:opendocument:xmlns:script:1.0` (macros and event bindings), if it has more than 500,000 elements, or if it is not well-formed or declares a DTD or an entity (unless, by then, its root showed it is not a flat OpenDocument file). **Inside:** any ZIP that is well-formed (a package or not), at a level below `max_archive_depth` (the uploaded file is level 1), has each non-directory entry whose decompressed bytes are a PDF (by the entry's extension or header), start with the OLE signature, are an RTF (by extension or header), or are a ZIP (as in the Archive paragraph) judged by these same rules one level deeper; the file fails (high) if any of them would. Reading shares one budget of `min(max_decompress_size, max_decompress_ratio × len(data))` bytes with every level, counted as the Archive paragraph counts it: each ZIP is charged the sum of its entries' declared uncompressed sizes before anything in it is read, and one whose sum is more than what is left, or more than `max_decompress_ratio` times its own size, is not read at all, nor is anything after it (the archive findings fail such a file). No entry is read past its declared size, and only stored and deflate entries are read. A document that cannot be read at all fails (high) too. A document of any of these kinds that does not fail gets `active_content` passed (info); any other file gets no `active_content` unless something inside it fails.

**CSV formulas** (only with `content.block_csv_formulas`, an optional capability outside the default pipeline, and only if `ext` is in `csv_formulas.extensions`): exactly one `csv_formula`. Decode the data: after a UTF-8 byte order mark as UTF-8, after `FF FE` or `FE FF` as UTF-16, otherwise as UTF-8 if valid, else as Latin-1 (malformed sequences in the first two become U+FFFD). Split it into rows at CR LF, LF or CR, and each row into cells at every character in `csv_formulas.separators`. **Separator line:** if the first row, with leading spaces and `"` removed, starts with `sep=` (ASCII-case-insensitively), the rest of it, with trailing spaces removed and then one trailing `"` if two characters remain, names a separator: if that is one character that is not `"` and not in `csv_formulas.formula_prefixes` (unless it is already in `csv_formulas.separators`), every row is also split at it; otherwise (nothing, several characters, `"` or a formula character) `csv_formula` fails (high), because the cells cannot be told apart as a spreadsheet would. For each cell, remove every leading space, `"`, vertical tab (U+000B) and form feed (U+000C), in any order. Characters here are code points of the decoded text. Failed (high) if some cell is longer than one character, starts with a character in `csv_formulas.formula_prefixes`, and is not a plain number: the whole cell must be an optional `+` or `-`, then ASCII digits `0-9` with an optional `.` and any ASCII digits after it, or a `.` and ASCII digits; then an optional exponent (`e` or `E`, an optional `+` or `-`, ASCII digits); then any number of `"`; then any number of spaces, vertical tabs and form feeds, and nothing else (so `-1" ` is a number and `-1 "` is not; no other digit or white space, such as U+0660 or a no-break space, counts). Otherwise passed (info). Splitting on every separator, quotes included, may find more cells than one spreadsheet would; that only makes the check stricter.

**Polyglot** (always, last): if the first `header_read_bytes` bytes start with `GIF` and contain `PK\x03\x04`: `polyglot_detection` failed (critical).

### 4.7 Malware (optional)
Not part of the default pipeline: an implementation runs it only when the integrator supplies a **scanner** or the policy has a `malware` section (below) (an engine that takes the whole file's bytes and returns the names of the signatures or rules that matched, an empty list meaning none). It runs **last**, after the Content group, and never writes the file to disk, except for the command engine's opt-in file mode.

| Situation | Findings (nothing else from this group) |
|---|---|
| Input is truncated | `malware_not_scanned` failed (high); the scanner is **not** called |
| Scanner raises, times out or cannot be reached | `malware_scan_failed` failed (high) |
| Scanner returns anything other than a plain list of strings (a tuple, set, generator, subclass or other type) | `malware_scan_failed` failed (high) |
| Non-empty list (even `[""]`) | `malware_detected` failed (critical) |
| Empty list | `malware_scan` passed (info) |

Rules: fail closed, so only an empty list from the scanner passes. Signature names come from the engine and are untrusted: when shown in a message, anything outside printable ASCII is replaced with `?`, each name is cut at 100 characters, an empty name is shown as `(unnamed)`, and at most 10 names are listed followed by "and N more". Scanners enforce their own timeouts. A clean result means "this engine matched nothing", never "the file is safe".

**Policy section.** `rules.malware` is optional; absent or `null` means no scanning, and a mapping must name an `engine`. `engine: clamd` takes an optional `address` (`host:port` or an absolute Unix socket path, default `127.0.0.1:3310`); `engine: yara` takes a required `rules_path` (a rule file, or a directory of `.yar`/`.yara` files); `engine: icap` takes a required `url`, `engine: http` a required `url` and `http` mapping, and `engine: command` a required `command` mapping (all below). Each engine rejects the keys that belong only to the others. `timeout` (seconds, a number greater than zero, default 10) is optional for all of them. A relative `rules_path` is resolved against the directory of the policy file when the policy is loaded from a file. An implementation builds the engine when it loads the policy, so an unusable YARA rule set (missing, empty, no public rule, syntax error) stops start-up instead of scanning with nothing. A missing command-line program stops start-up too. A ClamAV daemon, ICAP server or HTTP API that cannot be reached is **not** detected at start-up: every upload then fails with `malware_scan_failed`. Engines are optional capabilities; a port that lacks one must reject a policy that names it.

**ICAP.** `url` is `icap://host[:port]/service` (port 1344 by default) or `icaps://host[:port]/service` for ICAP over TLS (port 11344 by default): port 1 to 65535, a non-empty service path, no user part, fragment, whitespace or control characters; a malformed `url` is rejected when the policy is parsed. `icaps://` checks the certificate and host name like HTTPS (below) and the `Host` header leaves out the scheme's default port. The engine sends one RESPMOD request (RFC 3507) with `Allow: 204`, a minimal encapsulated HTTP request header, an HTTP response header carrying `Content-Length`, and the bytes as a chunked body; nothing about the upload (not its filename) is sent besides its bytes. It reads only the reply's status line and headers, at most 16 KiB, within the `timeout` budget for the whole exchange. A threat header is `X-Infection-Found` (its `Threat=` value names the threat), `X-Virus-ID` or `X-Violations-Found`, matched case-insensitively.

| ICAP reply | Scanner returns |
|---|---|
| `ICAP/1.0 204` and no threat header | an empty list (clean) |
| `ICAP/1.0 200` with a threat header | the threat names |
| `200` with no threat header, `204` with one, any other status, a status line that is not `ICAP/1.0` plus a 3-digit code, a malformed header, headers that do not end within 16 KiB, no reply, or a timeout | raises (so `malware_scan_failed`) |

**HTTP.** `url` is `https://host[:port]/path`, or plain `http://` to `localhost`, `127.0.0.1` or `[::1]` only; no credentials, fragment, whitespace or control characters. HTTPS checks the certificate and host name (below). The engine POSTs the bytes once, either raw (`application/octet-stream`) or as `multipart/form-data` with one field (`http.file_field`, default `file`) whose filename is always `upload`; the upload's real filename is never sent. The `http` mapping says how to read the JSON reply: `verdict_field` and the optional `signatures_field` are dotted paths into it; `clean_values` and `detected_values` are non-empty, disjoint lists of strings, integers or booleans, and a verdict matches a value only when both type and value are equal (`false` is not `0`). The API key is never written in a policy: `api_key_env` names an environment variable read when the engine is built, and an unset or empty variable stops start-up. It is sent as `<api_key_header>: <api_key_prefix><key>` (default `Authorization: Bearer <key>`); `api_key_header` and `api_key_prefix` need `api_key_env`.

| HTTP reply | Scanner returns |
|---|---|
| 200, JSON, verdict in `clean_values`, and `signatures_field` absent or empty | an empty list (clean) |
| 200, JSON, verdict in `detected_values` | the names at `signatures_field` (a string or a list of strings), or one name made from the verdict when there are none |
| any other status (redirects are not followed), a body that is not JSON or is over 1 MiB, a missing verdict, a verdict in neither list, a clean verdict with names, no reply, a certificate that does not verify, or a timeout | raises (so `malware_scan_failed`) |

**Command.** The `command` mapping runs a program on the host, so a policy alone never starts one: the implementation also requires the environment variable `UPLOAD_SENTINEL_ALLOW_COMMAND` to be exactly `1` when it builds the engine, and stops start-up otherwise. Whoever controls the environment (the operator) opts in; whoever can write a policy cannot. `argv` is a non-empty list of non-empty strings, run without a shell; its first item is looked up on `PATH` once, at start-up, and a program that is not found or not executable stops start-up. `input` is `stdin` (default: the bytes go to standard input and nothing is written to disk) or `file`, the one exception to the no-disk rule: the bytes go to a private temporary file (owner-only, random name, never the upload's filename) whose path replaces the single `{file}` in `argv`, and the file is deleted after every scan whatever the outcome. `clean_exit_codes` (default `[0]`) and `detected_exit_codes` (default `[1]`) are non-empty, disjoint lists of integers 0 to 255. `signature_pattern` is an optional regular expression with exactly one group, matched against each line of standard output to name what was found; output is read as it arrives and only its first 1 MiB is kept and searched. Standard error is discarded, and the `timeout` covers the whole run. The program sees only `PATH`, `HOME`, locale (`LANG`, `LC_ALL`, `LC_CTYPE`) and temporary-directory variables (plus the Windows system ones) from the environment, and any names listed in `pass_env` (environment variable names); never the service's API keys or passwords unless named there. Where the platform has process groups, the program runs in its own and the whole group is killed when the run ends or times out, so a helper it started cannot outlive the scan.

| Program result | Scanner returns |
|---|---|
| exit code in `clean_exit_codes` and no line matches `signature_pattern` | an empty list (clean) |
| exit code in `detected_exit_codes` | the names `signature_pattern` captures, or `exit code N` when it captures none |
| any other exit code, a signal, a clean exit whose output names a signature, a program that does not start, or a timeout | raises (so `malware_scan_failed`) |

**TLS.** `icaps://` and `https://` always check the server's certificate and host name against the system CAs, with TLS 1.2 or newer; a certificate that does not verify, a host name it does not cover, or a server that does not speak TLS fails the scan (so `malware_scan_failed`), never falls back to plain text. The optional `tls` mapping, valid only with `engine: icap` or `engine: http` and only with an `icaps://` or `https://` url (a plain url would ignore it), holds `ca_file`, a PEM file of extra CAs to trust, and, for servers that demand one (mutual TLS), a client certificate: `cert_file` (PEM, which may hold the key too), `key_file`, and `key_password_env`, naming the environment variable that holds an encrypted key's password (the password is never written in a policy). `key_file` and `key_password_env` need `cert_file`. Relative files are resolved like `rules_path`. A file that cannot be loaded, an encrypted key without its password, a key that does not match the certificate, or an unset or empty password variable stops start-up; an implementation never prompts for a password. A server that refuses the client certificate fails the scan.

**Scanner plugins.** Any other `engine` value names a scanner plugin: lowercase letters, digits, `_` and `-`, starting with a letter, at most 64 characters, so a policy can never name an import path. In Python a plugin is a factory (a class or other callable) registered by an installed package under the entry-point group `upload_sentinel.scanners`; other ports may lack plugins and then reject every such name. A plugin engine takes the optional `timeout` above and an optional `options` mapping (keys are identifiers other than `timeout`; values are strings, finite numbers or booleans), and rejects `address`, `rules_path`, `url`, `http`, `command` and `tls`; the built-in engines reject `options`. The factory is called with the options as keyword arguments, plus `timeout` when it is given. Loading a plugin runs code from the package that provides it, which is trusted like any other installed dependency.

When it is checked:

| Problem | Rejected |
|---|---|
| Malformed section, or a name no installed plugin registers (the error lists the installed names) | when the policy is parsed |
| An installed plugin registers `clamd`, `yara`, `icap`, `http` or `command` (whatever engine the policy names) | when the engine is built |
| More than one installed plugin registers the name | when the engine is built |
| The factory raises, or returns an object without a callable `scan` | when the engine is built |
| The plugin fails while scanning | per upload, `malware_scan_failed` (table above) |

A plugin never replaces a built-in engine: a package that registers a built-in name stops start-up instead of being ignored, so the conflict is seen and fixed. The schema accepts any well-formed plugin name, because it cannot know what is installed.

Because the result depends on an external engine, this group has no conformance vectors. Ports test the table above with a fake scanner, and the policy keys through `policy.schema.json`.

## 5. Conformance vectors

`spec/vectors/<suite>.json`:

```json
{"suite": "extensions", "cases": [{
  "id": "extensions/php",
  "description": "...",
  "policy": { "version": "1", "rules": { ... } },
  "input": {
    "filename": "shell.php",
    "content_type": null,
    "declared_size": 5000,
    "data": [ {"text": "utf-8 text"}, {"hex": "89504e47"}, {"repeat": {"hex": "00", "count": 32}}, {"file": "files/x.zip"} ]
  },
  "expect": { "passed": false, "findings": [ {"check": "...", "passed": false, "severity": "critical"} ] }
}]}
```

`data` is the concatenation of its parts; `declared_size` (optional) sets `size` (so
`declared_size > len(data)` is a truncated input). A runner builds the policy, runs the pipeline,
and compares `passed` and the ordered finding list. `files/` holds binary inputs (zips) so ports
need no zip writer.

The Python reference generates expectations (`scripts/gen_vectors.py`). **Review the diff of any
regeneration by eye** — the corpus is only as right as that review.

## 6. Known limitations

These are limits of scope: what this specification does not set out to do.

- Only ZIP-based archives are opened (to `max_archive_depth`); every other archive format is rejected with `content_not_inspected`. Of ZIP entries, only stored and deflate are read; encrypted entries and other compression methods are rejected.
- Inside an archive, a file whose extension has no signature is not type-checked, and nothing inside a file is scanned beyond what §4.6 lists.
- ZIP parsers disagree on malformed input. Rule for ports: if you cannot parse it cleanly, fail closed (`archive_integrity`).
- `archive_entry_count` with the default limit has no vector (a 10,001-entry zip is large); the vectors check it with a lowered limit.
- Image rewriting needs an imaging library and is optional; it is outside the vectors.
- Magic bytes, content scans and MIME maps are best-effort defence in depth, not malware detection. The optional malware check (§4.7) delegates to an engine the integrator chooses and inherits that engine's blind spots.
