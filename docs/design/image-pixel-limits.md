# Design: image pixel limits (ASVS 5.2.6)

**Status:** implemented for v0.3.0. The normative text now lives in `spec/SPEC.md` §4.6; this file records the decisions and reasoning.
**Decided by the maintainer:** on by default, limit **50,000,000 pixels** (50 MP).

Section 10's open point on byte offsets was settled while building: the reader matched 132 files written by Pillow across every format.

**Out of date in places:** section 4 is the original proposal. Later fixes made the header rules stricter (a second PNG `IHDR`, JPEG markers and a frame header after the first scan, WebP bitstreams and animation frames, TIFF SubIFDs, tiles and IFD bounds), so read `spec/SPEC.md` §4.6, not section 4, for the current rules.

## 1. Problem

No check limits an image's pixel count. An **87-byte** PNG whose header declares 60,000 × 60,000 (3.6 gigapixels) passes every check. Upload Sentinel does not decode images by default, so it is not hurt itself; the application's image library is, the first time it decodes the file (thumbnails, resizing). This is the "pixel flood" of ASVS 5.0 requirement 5.2.6 (level 3): *reject images whose pixel dimensions exceed the maximum allowed.*

With `rewrite_images` on, Pillow's own guard refuses images over about 179 MP, but between about 89 and 179 MP it only warns and decodes the whole image in memory.

## 2. Decisions

| Question | Decision |
|---|---|
| On by default? | **Yes.** Part of the content checks (`content.check`, on by default). |
| Default limit | **50,000,000 pixels** (width × height). Above phone cameras (about 12–48 MP), below where Pillow starts warning (about 89 MP). |
| How to raise or lower it | Policy `content.max_image_pixels`; Python `UploadSentinel(max_image_pixels=...)` and `ContentValidator(max_image_pixels=...)`. |
| How to turn it off | Only by turning content checks off. There is no "unlimited" value; set a large number if you must. |
| How the size is found | From the file **header**, without decoding: pure byte parsing, so every port can do it the same way. |
| Header cannot be read | **Fail closed** (high), like an unreadable SVG. |
| Severity | `image_dimensions`, **high**: a pixel flood is a denial of service, not code execution (so not critical), and it must fail the upload. |
| Formats | Every extension in `image_extensions`: `.png .jpg .jpeg .gif .bmp .webp .tiff .tif`. SVG is vector and is not covered. |

## 3. Data, policy and schema

- `spec/data/rules.json`, `limits`: add `"default_max_image_pixels": 50000000`.
- Policy: `rules.content.max_image_pixels`, an integer from 1 to 2^63 − 1 (`true`/`false` are not integers). Default from the data.
- `spec/policy.schema.json`, `content.properties`: `"max_image_pixels": {"type": "integer", "minimum": 1, "maximum": 9223372036854775807, "default": 50000000}`.
- `policy.py`: parse and round-trip it (`to_dict`), reject 0, negatives, bools, floats and strings; `tests/test_policy_schema.py` gets matching valid and invalid cases.
- SPEC §3 defaults table: add `content.max_image_pixels | 50000000`.

## 4. Proposed SPEC.md text (§4.6 Content, the **Image** block)

Insert after the `image_embedded_content` step and before `image_rewrite`:

> **Image dimensions.** For `ext` in `image_extensions`, read the width `w` and height `h` from the header as described below, never by decoding pixel data. All integers are unsigned unless stated; "u16le" is a 16-bit little-endian integer at the given byte offset, and so on. Any read past the end of `data`, any value that does not match, or a width or height of 0 makes the header **unreadable**.
>
> - **Unreadable:** one `image_dimensions` failed (high), "image dimensions could not be read".
> - **`w × h > max_image_pixels`** (computed without overflow; both fit in 32 bits, so the product fits in 64): one `image_dimensions` failed (high), naming `w`, `h` and the limit.
> - **Otherwise:** one `image_dimensions` passed (info).
>
> When `image_dimensions` failed, `image_rewrite` is not attempted (no finding for it), so an over-limit image is never decoded.
>
> **PNG** (`.png`). Bytes 0–7 are `89 50 4E 47 0D 0A 1A 0A`; the chunk at 8 has length u32be(8) = 13 and type bytes 12–15 = `IHDR`; `w` = u32be(16), `h` = u32be(20).
>
> **GIF** (`.gif`). Bytes 0–5 are `GIF87a` or `GIF89a`. Screen width u16le(6), height u16le(8), flags byte 10; if `flags & 0x80`, a global colour table of `3 × 2^((flags & 7) + 1)` bytes follows the 7-byte screen descriptor (which starts at 6). Then walk the blocks: `0x21` (extension): a label byte, then sub-blocks (a size byte `n`, then `n` bytes) until a size of 0; `0x2C` (image): left u16le, top u16le, frame width u16le, frame height u16le, flags byte; if `flags & 0x80`, a local colour table as above; then one byte (LZW minimum code size), then sub-blocks until a size of 0; `0x3B`: end. Any other byte, or the data ending before `0x3B`, is unreadable. `w` = the larger of the screen width and every frame's `left + width`; `h` likewise with `top + height` (a frame outside the screen still makes some decoders grow the canvas). At most 100,000 blocks are read; more is unreadable.
>
> **JPEG** (`.jpg`, `.jpeg`). Bytes 0–1 are `FF D8`; position `p` = 2. Repeat: byte `p` must be `FF`; skip further `FF` fill bytes; the next byte is the marker `M`. `D0`–`D7` and `01` have no length: continue after `M`. `D9` (end of image) or `DA` (start of scan) before a frame header is unreadable. Otherwise a length `L` = u16be right after `M` (counting itself, `L ≥ 2`). If `M` is a frame header (`C0`–`C3`, `C5`–`C7`, `C9`–`CB`, `CD`–`CF`): the byte after `L` is the precision, then `h` = u16be and `w` = u16be; stop. Else skip the segment (`L` bytes after `M`) and repeat. `h = 0` (height defined later by a DNL marker) is unreadable. At most 10,000 segments are read.
>
> **BMP** (`.bmp`). Bytes 0–1 are `BM`; the DIB header size `s` = u32le(14). If `s` = 12: `w` = u16le(18), `h` = u16le(20). If `s` ≥ 40: `w` = s32le(18), which must be > 0, and `h` = the absolute value of s32le(22) (negative means top-down). Any other `s` is unreadable.
>
> **WebP** (`.webp`). Bytes 0–3 `RIFF`, 8–11 `WEBP`; the first chunk type is bytes 12–15, its data starts at 20.
> - `VP8X`: `w` = u24le(24) + 1, `h` = u24le(27) + 1.
> - `VP8 ` (lossy): bytes 23–25 are `9D 01 2A`; `w` = u16le(26) & 0x3FFF, `h` = u16le(28) & 0x3FFF.
> - `VP8L` (lossless): byte 20 is `2F`; with `b` = u32le(21), `w` = (b & 0x3FFF) + 1, `h` = ((b >> 14) & 0x3FFF) + 1.
> - Any other first chunk is unreadable.
>
> **TIFF** (`.tif`, `.tiff`). Bytes 0–3 are `49 49 2A 00` (little-endian, "II") or `4D 4D 00 2A` (big-endian, "MM"); BigTIFF (`2B`) is unreadable. The first IFD offset is u32(4). For each IFD: an entry count `n` = u16, then `n` 12-byte entries (tag u16, type u16, count u32, value u32 or offset), then the next IFD offset u32 (0 ends the chain). In each IFD, tag 256 (ImageWidth) and tag 257 (ImageLength) must be present with count 1 and type 3 (SHORT, the value in the first 2 bytes of the value field) or 4 (LONG). `w` and `h` are taken from the IFD with the **largest** `width × height` (any page may be decoded). An offset already visited, an IFD past the end, or more than 1,000 IFDs is unreadable.

## 5. Rewriting

`rewrite_images` only runs when `image_dimensions` passed. As a second guard that does not touch Pillow's global `Image.MAX_IMAGE_PIXELS` (shared by every thread), `rewrite_image` checks `img.size` right after `Image.open` (which reads only the header) and before `img.load()`, and raises when the product is over the limit, so the finding is `image_rewrite` failed (high). `rewrite_image(data, max_pixels=...)` gains that parameter, defaulting to the data default.

## 6. Tests to write first (hostile input, each must fail on today's code)

- The 87-byte 60,000 × 60,000 PNG fails `image_dimensions` (high).
- For **each format**: exactly at the limit passes; one pixel over fails. Build headers by hand (no Pillow needed) with a small `max_image_pixels` (for example 100) so files stay tiny.
- Unreadable headers fail (high): PNG with a non-IHDR first chunk, JPEG with `SOS` before any `SOF`, JPEG with height 0 (DNL), GIF ending before its trailer, GIF with an unknown block byte, BMP with a DIB size of 20, BMP with width 0, WebP with an unknown first chunk, VP8 without its start code, TIFF IFD loop, BigTIFF, TIFF missing tag 257, any format cut off mid-header.
- GIF frame outside the screen: a 10 × 10 screen with a frame at left 60,000 fails.
- TIFF: a small first page and a huge second page fails.
- BMP: a negative (top-down) height is measured by its absolute value.
- A real photo-sized image (e.g. 8000 × 6000 = 48 MP) passes at the default.
- Rewriting: an over-limit header never reaches `img.load()` (patch `load` to raise and assert it is not called).
- Policy: 0, −1, `true`, `1.5`, `"50MP"` rejected; a valid value round-trips; schema and parser agree.

## 7. Conformance vectors

- **Existing cases change:** every case with an image extension and content checks on gets one new `image_dimensions` finding (passed, or failed for the broken-header cases). Measure the diff first; it adds about 5 JSON lines per affected case. Review it with `/review-vectors`; a case that moves from fail to pass is a red flag.
- **New cases:** one over-limit and one at-limit per format (using a small `max_image_pixels` in the case's policy), plus the unreadable cases above that matter for ports. Each case is about 57 lines, so split them into `test/` pull requests of about 6 cases.

## 8. Pull request plan (each under about 300 lines; split per `/split-pr`)

1. **feat: header reader.** A pure function, for example `validators/image_header.py: image_size(ext, data) -> tuple[int, int] | None`, with its unit tests per format. Not wired in yet, so no behaviour change.
2. **feat: the check.** `rules.json` default, `ContentValidator` wiring, policy key, schema, SPEC §3 and §4.6 text from section 4 above, `rewrite_image` guard, regenerated existing vectors (measure first; ask for a size exception if the regenerated vectors push it past 500 lines, as for the extension default), CHANGELOG (**Breaking**: images over 50 MP fail), README Limitations, `docs/asvs-mapping.md` row 5.2.6 (Not covered → Supported, with its tests).
3. **test: vectors**, in groups of about 6 cases.

## 9. Documentation changes when it ships

- README: the coverage table's File Content Validation row mentions the pixel limit; Limitations says the size comes from the header and that `content.max_image_pixels` changes it.
- `docs/asvs-mapping.md` 5.2.6: *Supported*, "headers read without decoding; unreadable headers fail; default 50 MP", tests listed. Remove it from "Gaps worth closing".
- CHANGELOG under Unreleased, **Breaking**: "Images over 50 megapixels, or whose header cannot be read, now fail `image_dimensions` (high). Raise `content.max_image_pixels` to accept larger images."

## 10. Open points for the builder

- GIF with no frames at all (only a screen descriptor and trailer): measured by the screen. Confirm that this matches what Pillow decodes.
- JPEG with several frame headers (rare): the spec above takes the first. Check whether multi-scan or hierarchical JPEGs need the maximum instead.
- Byte offsets above follow the PNG, GIF89a, JPEG (ITU T.81), BMP, WebP container and TIFF 6.0 layouts. Verify each against a real file from a common tool (Pillow, ImageMagick, a phone camera) while writing the tests.
