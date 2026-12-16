"""Mutation fuzzer for UploadSentinel: looks for crashes, slow inputs and memory spikes.

    python scripts/fuzz.py --seed 7 --minutes 20       # what the nightly workflow runs
    python scripts/fuzz.py --seed 7 --replay 1234      # rebuild input 1234 locally and rerun it

Seed files are built at run time by the small builders below; no binary seeds are committed.
Input ``i`` depends only on ``--seed`` and ``i``, so any input can be rebuilt on its own.

Every input runs through several configurations (defaults, an extension allowlist, and every
option on). A problem is an unhandled exception, an input slower than ``--timeout`` seconds,
or (measured with tracemalloc on every ``--mem-every``-th input) a Python memory peak above
``--mem-ratio`` times the input size plus ``--mem-floor-mb``.

The repository and its workflow logs are public, so a report never contains the input, its
filename or an exception message: only the seed, the iteration, the configuration, the kind
of problem and the command that rebuilds the input. The exit status is 1 if anything was found.
"""

from __future__ import annotations

import argparse
import faulthandler
import gzip
import io
import logging
import lzma
import random
import signal
import struct
import sys
import tarfile
import threading
import time
import traceback
import tracemalloc
import warnings
import zipfile
import zlib
from pathlib import Path
from typing import TYPE_CHECKING

from upload_sentinel import UploadSentinel

if TYPE_CHECKING:
    from collections.abc import Callable

EXTS = [".zip", ".docx", ".xlsx", ".odt", ".pdf", ".svg", ".csv", ".png", ".jpg", ".gif", ".bmp",
        ".tif", ".webp", ".rtf", ".doc", ".tar", ".gz", ".xz", ".txt", ".html", ".bin"]  # fmt: skip
NAMES = ["", ".php", ".png.php", ".", " ", "::$DATA"]
TYPES = [None, None, "application/octet-stream", "image/png", "application/pdf", "text/plain"]


# ---- seed builders (stdlib only, fixed timestamps, so the bytes are reproducible) ----


def zip_of(files: dict[str, bytes], stored: bool = False) -> bytes:
    buf = io.BytesIO()
    method = zipfile.ZIP_STORED if stored else zipfile.ZIP_DEFLATED
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in files.items():
            zf.writestr(zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0)), data, compress_type=method)
    return buf.getvalue()


def pdf_of(*objs: bytes) -> bytes:
    body = b"".join(b"%d 0 obj\n%s\nendobj\n" % (i + 1, o) for i, o in enumerate(objs))
    return b"%PDF-1.7\n" + body + b"trailer\n<</Root 1 0 R>>\n%%EOF\n"


def png_of(w: int, h: int) -> bytes:
    def chunk(kind: bytes, data: bytes) -> bytes:
        return (
            struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
        )

    rows = zlib.compress(b"".join(b"\0" + b"\x10\x20\x30" * w for _ in range(h)))
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", rows) + chunk(b"IEND", b"")


def tar_of(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def build_seeds() -> list[tuple[str, bytes]]:
    objstm = zlib.compress(b"3 0 <</S/JavaScript/JS(x)>>")
    stream = b"<</Type/ObjStm/N 1/First 4/Filter/FlateDecode/Length %d>>\nstream\n%s\nendstream"
    pdf = pdf_of(b"<</Type/Catalog/OpenAction 3 0 R>>", stream % (len(objstm), objstm), b"<</#4A>>")
    rels = b"<Relationships><Relationship Type='x/oleObject' TargetMode='External' Target='y'/>"
    docx = zip_of({"[Content_Types].xml": b"<Types/>", "word/_rels/document.xml.rels": rels,
                   "word/document.xml": b"<w:p><w:instrText> DDE x </w:instrText></w:p>" * 20,
                   "word/vbaProject.bin": b"\xd0\xcf\x11\xe0"})  # fmt: skip
    odt = zip_of({"mimetype": b"application/vnd.oasis.opendocument.text",
                  "content.xml": b"<office:document-content/>", "Basic/x.xml": b"x"}, True)  # fmt: skip
    xlsx = zip_of({"[Content_Types].xml": b"<Types/>",
                   "xl/worksheets/sheet1.xml": b'<c><f>WEBSERVICE("x")</f></c>'})  # fmt: skip
    svg = (b"<?xml version='1.0' encoding='utf-8'?><svg xmlns='http://www.w3.org/2000/svg'"
           b" xmlns:xlink='http://www.w3.org/1999/xlink'><a xlink:href='&#x6a;avascript:x'"
           b" onclick='x'>t</a><animate attributeName='href' to='x'/><script>x</script></svg>")  # fmt: skip
    seeds = {
        "a.zip": zip_of({"a.txt": b"hi", "d/b.php": b"<?php", "in.zip": zip_of({"../c": b"x"})}),
        "n.zip": zip_of({"x.docx": docx, "y.pdf": pdf, "z.zip": zip_of({"w.zip": zip_of({})})}),
        "a.docx": docx, "a.xlsx": xlsx, "a.odt": odt, "a.pdf": pdf, "a.svg": svg,
        "a.csv": b"a,b\n=1+1,@x\n-2,+3\n\"=cmd|' /c x'!A1\",y\n",
        "a.png": png_of(2, 2),
        "a.gif": bytes.fromhex("47494638396102000200800000000000ffffff21f90401000000002c00000000"
                               "020002000002024401003b"),
        "a.jpg": bytes.fromhex("ffd8ffe000104a46494600010100000100010000ffc000110800020002"
                               "03012200021101031101ffd9"),
        "a.bmp": b"BM" + struct.pack("<IHHIIiiHHIIiiII", 70, 0, 0, 54, 40, 2, 2, 1, 24, 0, 16,
                                     0, 0, 0, 0) + b"\0" * 16,
        "a.tif": b"II*\0\x08\0\0\0\x03\0" + struct.pack("<HHIIHHIIHHII", 256, 4, 1, 2, 257, 4,
                                                   1, 2, 273, 4, 1, 50) + b"\0" * 16,
        "a.webp": b"RIFF\x16\0\0\0WEBPVP8X\x0a\0\0\0\0\0\0\0\x01\0\0\x01\0\0",
        "a.rtf": b"{\\rtf1 hello {\\object\\objemb x}}",
        "a.doc": b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 504,
        "a.tar": tar_of({"ok.txt": b"hi", "../x": b"hi"}),
        "a.gz": gzip.compress(b"hello " * 50, mtime=0),
        "a.xz": lzma.compress(b"hi" * 50),
        "a.txt": b"hello <?php ?> world\r\n",
        "a.html": b"<html><body onload=x><script>x</script></body></html>",
    }  # fmt: skip
    return list(seeds.items())


SEEDS = build_seeds()


def mutate(rng: random.Random, data: bytes) -> bytes:
    d = bytearray(data)
    for _ in range(rng.randint(1, 6)):
        if not d:
            d += b"\0"
        i, op = rng.randrange(len(d)), rng.randrange(8)
        if op == 0:
            d[i] ^= 1 << rng.randrange(8)
        elif op == 1:
            d[i] = rng.choice(b"\x00\xff\x7f\x80<>/#&\n")
        elif op == 2:
            d[i:i] = rng.randbytes(rng.randint(1, 8))
        elif op == 3:
            del d[i : i + rng.randint(1, 16)]
        elif op == 4:
            j = rng.randrange(len(d))
            d[i:i] = d[j : j + rng.randint(1, 64)] * rng.randint(1, 50)
        elif op == 5:
            del d[i:]
        elif op == 6:
            other = rng.choice(SEEDS)[1]
            d[i:i] = other[: rng.randint(1, len(other))]
        else:
            n = rng.choice([0, 1, 0xFFFF, 0xFFFFFFFF, 0x7FFFFFFF, len(d), 65536])
            d[i : i + 4] = struct.pack("<I", n)
    return bytes(d)


def generate(seed: int, iteration: int) -> tuple[str, bytes, str | None]:
    """Input ``iteration`` of run ``seed``: (filename, bytes, content type)."""
    rng = random.Random(f"{seed}:{iteration}")  # noqa: S311 - reproducible on purpose
    name, data = rng.choice(SEEDS)
    data = mutate(rng, data)
    if rng.random() < 0.3:
        name = "x" + rng.choice(EXTS)
    if rng.random() < 0.1:
        name += rng.choice(NAMES)
    return name, data, rng.choice(TYPES)


def build_configs() -> dict[str, UploadSentinel]:
    every = {"allowed_extensions": EXTS, "block_active_content": True}
    every |= {"block_csv_formulas": True, "require_signature": True}
    try:
        all_on = UploadSentinel(**every, rewrite_images=True)
    except (ImportError, RuntimeError, ValueError):
        print("note: rewrite_images unavailable (Pillow not installed)", flush=True)
        all_on = UploadSentinel(**every)
    return {
        "default": UploadSentinel(),
        "allowlist": UploadSentinel(allowed_extensions=EXTS),
        "all-on": all_on,
    }


class Slow(BaseException):
    """Raised by the alarm; a BaseException so `except Exception` in a validator keeps out."""


def check_one(
    sentinel: UploadSentinel,
    inp: tuple[str, bytes, str | None],
    timeout: float,
    mem_limit: int | None,
) -> str | None:
    """Run one input; return the kind of problem (no message, no data) or None."""
    name, data, ctype = inp
    use_alarm = hasattr(signal, "SIGALRM") and threading.current_thread() is threading.main_thread()
    if use_alarm:
        signal.setitimer(signal.ITIMER_REAL, timeout)
    if mem_limit is not None:
        tracemalloc.start()
    start = time.perf_counter()
    try:
        sentinel.validate_bytes(data, name, ctype)
    except Slow:
        return "slow"
    except Exception as exc:
        return f"exception {type(exc).__name__}"
    finally:
        if use_alarm:
            signal.setitimer(signal.ITIMER_REAL, 0)
        peak = tracemalloc.get_traced_memory()[1] if mem_limit is not None else 0
        tracemalloc.stop()
    if time.perf_counter() - start > timeout:
        return "slow"
    if mem_limit is not None and peak > mem_limit:
        return "memory"
    return None


def run(args: argparse.Namespace, configs: dict[str, UploadSentinel]) -> int:
    end = time.monotonic() + args.minutes * 60
    seen: set[tuple[str, str]] = set()
    i = 0
    while time.monotonic() < end and (args.iterations is None or i < args.iterations):
        inp = generate(args.seed, i)
        mem = None
        if args.mem_every and i % args.mem_every == 0:
            mem = int(args.mem_ratio * len(inp[1])) + args.mem_floor_mb * 2**20
        for cname, sentinel in configs.items():
            problem = check_one(sentinel, inp, args.timeout, mem)
            if problem and (cname, problem) not in seen:
                seen.add((cname, problem))
                print(
                    f"PROBLEM seed={args.seed} iteration={i} config={cname} kind={problem}\n"
                    f"  reproduce locally: python scripts/fuzz.py --seed {args.seed} "
                    f"--replay {i}",
                    flush=True,
                )
        i += 1
        if i % 100_000 == 0:  # if the process dies in native code, this bounds the iteration
            print(f"seed {args.seed}: {i} inputs done", flush=True)
    print(
        f"seed {args.seed}: {i} inputs x {len(configs)} configs, {len(seen)} problems", flush=True
    )
    return 1 if seen else 0


def replay(args: argparse.Namespace, configs: dict[str, UploadSentinel]) -> int:
    name, data, ctype = generate(args.seed, args.replay)
    out = Path(args.out or f"fuzz-{args.seed}-{args.replay}.bin")
    out.write_bytes(data)
    print(f"wrote {len(data)} bytes to {out}; filename={name!r} content_type={ctype!r}")
    for cname, sentinel in configs.items():
        start = time.perf_counter()
        try:
            passed = sentinel.validate_bytes(data, name, ctype).passed
            print(f"{cname}: passed={passed} in {time.perf_counter() - start:.3f}s")
        except Exception:
            print(f"{cname}: raised after {time.perf_counter() - start:.3f}s")
            traceback.print_exc()
    return 0


def main(
    argv: list[str] | None = None,
    make_configs: Callable[[], dict[str, UploadSentinel]] = build_configs,
) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--seed", type=int, default=0)
    p.add_argument("--minutes", type=float, default=1.0)
    p.add_argument("--iterations", type=int, default=None, help="stop after this many inputs")
    p.add_argument("--timeout", type=float, default=2.0, help="seconds per input and config")
    p.add_argument("--mem-every", type=int, default=50, help="0 turns memory checks off")
    p.add_argument("--mem-ratio", type=float, default=100.0)
    p.add_argument("--mem-floor-mb", type=int, default=64)
    p.add_argument("--replay", type=int, default=None, metavar="ITER")
    p.add_argument("--out", default=None, help="where --replay writes the input")
    args = p.parse_args(argv)

    def on_alarm(*_: object) -> None:
        raise Slow

    old = signal.signal(signal.SIGALRM, on_alarm) if hasattr(signal, "SIGALRM") else None
    logging.disable(logging.CRITICAL)  # log and warning text could quote the input
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            configs = make_configs()
            return replay(args, configs) if args.replay is not None else run(args, configs)
    finally:
        logging.disable(logging.NOTSET)
        if old is not None:
            signal.signal(signal.SIGALRM, old)


if __name__ == "__main__":
    faulthandler.enable()  # a native crash prints the Python stack (code locations only)
    sys.exit(main())
