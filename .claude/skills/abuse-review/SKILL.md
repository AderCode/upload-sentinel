---
name: abuse-review
description: Try to exploit a change before it is merged in upload-sentinel - make it slower, bigger, crash or pass something it should not - and write up the result for the PR's "Abuse review" section. Use on every pull request, your own or one you are reviewing, and whenever a change touches a validator, scanner, cache, the server or performance.
---

# Abuse review

Every change is reviewed as an attacker would use it, before it is merged. Speed-ups and fixes are the riskiest: in one afternoon, a memory fix turned into a CPU attack, a faster decoder into a crash, and a cache into a memory sink. Answer each question below for the changed code, **with a measurement or a test, not a guess**. Work in a scratch directory; keep proofs of concept out of the repository and out of public text.

## 1. Can a file get through?

- Does any input now pass that failed before? Regenerate the vectors and read `python scripts/review_vectors.py`; anything under "Needs a reason" is a possible bypass.
- Does a new parse path **fail closed** on malformed, truncated, oversized or oddly encoded input? Find the `except` blocks and the early `return`s and check each gives a failing finding.
- Do other readers see the same thing? Archive names (stored vs extra fields), ZIP end records, PDF layouts: compare against a real reader (`zipfile`, `unzip`, `pikepdf`, `pypdf`) on the hostile input.
- If you replaced an implementation, compare old and new on many random inputs (see `tests/test_svg_scan_time.py` for the pattern) and keep that comparison as a test.

## 2. Can it be made slow?

- **Time it at two sizes.** Build the worst input for the change, run it at N and 2N bytes (up to the default limits: 10 MB upload, 100 MB unpacked). Twice the time is fine; four times the time is quadratic, and a bug.
- Regular expressions: a lazy `.*?` or `[^>]*` that can fail and be retried from the next position, or two adjacent quantifiers over overlapping characters, is quadratic. Try a short unit repeated 100,000 times with the closing part missing.
- **Work per candidate:** any loop over matches, records or entries that rereads, re-inflates or re-parses something big each time. Count how many candidates an attacker can fit in the input (a 64 KB window holds about 3,000 ZIP end records) and multiply.
- Decompression, decoding and "try to parse it" steps: are they capped by the existing budgets, and run once?

## 3. Can it be made big?

- Measure peak memory with `tracemalloc` on the worst input. More than about 10 times the input size needs a reason.
- Tables, sets, memos and caches keyed by attacker data grow with the number of **distinct** values: test a file of millions of different ones, not only one repeated.
- Anything kept between requests (caches, memos at module level) needs a bound in entries **and** bytes.
- Finding messages quote names: a long file or entry name multiplies into every message that quotes it.

## 4. Can it be made to crash?

- Conversions with limits: `int()` on more than 4,300 digits raises; `bytes([n])` needs 0 to 255; `.decode()` without an error handler raises.
- Unexpected types or shapes from parsers and scanners; exceptions in threads; recursion depth on nested input.
- A crash is not a pass, but it is not a result either: the library must return a finding.

## 5. What does it reveal or share?

- Timing that depends on secret or other users' data (a cache hit, an early exit on a key compare).
- Threads, processes or global state shared between requests: locks, copies handed out, no request seeing another's data.
- Logs and error messages: no file content, keys or full paths of the server.

## Write it up

In the pull request's **Abuse review** section, list what you tried and what you measured, for example: "Worst case: 2,900 end records in a 12 MB entry, 0.15 s; at twice the records, 0.3 s. Peak memory on 1M distinct refs: 141 MB, same as before." If you found something, fix it in the same pull request and add a test that fails without the fix. If it affects a released version, stop: describe it only in a draft security advisory (see `SECURITY.md` and CONTRIBUTING.md, Writing about limits in public), and keep the public text to what the change does.
