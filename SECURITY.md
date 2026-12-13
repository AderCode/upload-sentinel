# Security policy

Upload Sentinel exists to stop malicious uploads, so a flaw in it is a security issue by definition. Thank you for taking the time to report one responsibly.

## Reporting a vulnerability

**Please do not open a public issue, pull request or discussion for a vulnerability.**

Report it privately using GitHub's **Security → Report a vulnerability** form on this repository. Include, where you can:

- the filename, content type and bytes (or a minimal reproducer) that trigger it;
- the policy or options in use;
- what you expected the result to be, and what you got;
- the version or commit you tested.

We will acknowledge your report, keep you updated while we investigate, and credit you in the fix unless you prefer to stay anonymous. Please give us a reasonable chance to release a fix before you disclose publicly.

Each confirmed issue is tracked as a draft security advisory, private to the maintainers and the reporter. Nothing that describes it goes into a public issue, pull request title, branch name, commit message or document before the fix is released. The advisory is published with the release that fixes it, naming the affected versions.

## What counts as a vulnerability

In scope:

- **A validation bypass**: an upload that a correctly configured policy should reject but that passes (for example a disguised extension, a polyglot, a malicious archive or SVG, a filename that escapes a check).
- A way to make a check **fail open**: an input that causes a crash, a silent skip or a "not inspected" result that still passes.
- **A crafted input that is unexpectedly slow or memory-hungry** within the documented default limits (for example a file of a few megabytes that takes minutes or gigabytes to check), or that makes validation raise an error instead of returning a result.
- Flaws in the HTTP service: authentication bypass, request-size limit bypass, or anything that leads to memory disclosure, file access or code execution on the host.
- Any path where untrusted filenames or file contents are written to disk, executed or interpreted unsafely by this library.

Not in scope:

- A file that is malicious but not covered by any documented control (the library implements the [OWASP File Upload Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html); it is not an antivirus engine). Feature requests for new checks are welcome as ordinary issues.
- Behaviour that follows from a permissive policy you wrote yourself (for example allowing `.html` uploads).
- Denial of service through very large inputs when you have raised or removed the size limits the documentation tells you to keep.
- Vulnerabilities in third-party dependencies that have an upstream fix; please report those upstream.

## Defence in depth

Upload Sentinel is one layer. Even with it:

- **Store** uploads outside the web root, under storage names you generate.
- **Serve** them from a separate origin, with an explicit `Content-Type`, `X-Content-Type-Options: nosniff` and `Content-Disposition: attachment` (`upload_sentinel.sanitizers.content_disposition` builds a safe value). A browser may sniff a file served without a Content-Type and render it as HTML.
- **Scan** with an antivirus engine where your risk calls for it.
- **Read the README's [Limitations](README.md#limitations)** for what each check does not cover.

## Supported versions

The project is pre-1.0. Only the latest commit on `main` and the most recent release receive security fixes.
