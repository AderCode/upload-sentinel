# Multi-language plan

Goal: ship Upload Sentinel natively for other ecosystems (Java first, then JavaScript, then others) and publish each to its package registry (PyPI, Maven Central, npm, ...).

**Order: Python (reference) → Java → JavaScript/TypeScript → later by demand (Go, C#/.NET, PHP, Rust, Ruby).**

The main risk of several implementations of a security tool is drift: one port silently allows what another rejects. So the spec and a shared conformance corpus come first, and every port must pass the corpus in its own CI.

## Target layout (monorepo)

```
spec/
  policy.schema.json   # JSON Schema for policy files
  data/                # signatures, dangerous extensions, ext->MIME, reserved names
  vectors/             # conformance cases: input + expected (check, passed, severity)
python/  java/  js/    # one package each, each with a conformance runner
```

- One PR can change the spec and every port together.
- Releases are tagged per package (`py-v0.2.0`, `java-v0.1.0`, `js-v0.1.0`) with path-filtered CI.
- The spec is versioned separately; each port declares which spec version it implements.
- Conformance compares `(check, passed, severity)`, not message text.

## Phase 0 — make Python a clean reference

_Status: done on branch `feat/phase0-spec` (spec in `spec/`, corpus in `spec/vectors/`)._

1. **Bytes in, not paths in.** Validators take `(filename, bytes/stream, content_type)`. Ports never touch disk.
2. **Extract data tables** (signatures, dangerous extensions, MIME map, reserved names) into `spec/data/`.
3. **Pin down behaviour that differs across languages:**
   - what counts as an extension (Python `pathlib.suffix` rules: `.bashrc`, `a.`, ...)
   - filename length in bytes vs characters (currently inconsistent)
   - case folding (Java must use `Locale.ROOT`)
   - size parsing and truncation
   - malformed archives: **fail closed**
4. **Build the vector corpus** from existing tests plus attack cases (double extensions, null bytes, zip bombs, Zip Slip, polyglots, malformed zips). Hand-review it: anything Python gets wrong would otherwise become the expected answer.
5. Publish the policy JSON Schema and validate against it in Python.

## Phase 1 — restructure and publish Python

Move code into `python/`, add path-filtered CI, publish to TestPyPI then PyPI with trusted publishing (GitHub OIDC).

## Phase 2 — Java port (first)

- Java 17 baseline; a YAML library for policies; `java.util.zip` for archives.
- Library-first: validators, sanitizers, policy loader, core engine. No HTTP service (use the Docker image).
- Publish to Maven Central as `io.github.adercode:upload-sentinel` via the Sonatype Central Portal, GPG-signed.
- Later: Spring Boot starter / `MultipartFile` adapter, optional Tika-backed type detection.

## Phase 3 — JavaScript/TypeScript port

- TypeScript, ESM + CJS, Node 18+, minimal dependencies.
- Publish to npm (`upload-sentinel`, or `@adercode/upload-sentinel`) with provenance via GitHub OIDC.
- Later: Express/multer and Fastify adapters; optional image rewrite via `sharp`.

## Later

Go (publish by git tag), C#/NuGet, PHP/Packagist, Rust, Ruby — by demand.

## Prerequisites (need the repo owner)

- PyPI, npm and Sonatype accounts with 2FA; `io.github.adercode` namespace verified through GitHub; a GPG key for Maven.
- Confirm package names are available on PyPI and npm.
- Make the repository public before publishing.
- Add `SECURITY.md`, a changelog, and a README matrix of controls supported per language.

## Risks

- **Parser differences, especially zip handling.** The corpus must include malformed archives; rule is fail closed.
- **Maintenance multiplies per port.** Stop at Java and JS until there is demand.
- **False confidence.** This is one layer of defense in depth, not antivirus; READMEs must say so.

## Rough effort

Phase 0: 2–3 days · publishing setup: 1–2 days · Java port: 4–5 days · JS port: 3–4 days.
