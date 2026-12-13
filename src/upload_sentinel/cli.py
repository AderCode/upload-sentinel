"""CLI for Upload Sentinel — validate files against OWASP File Upload Cheat Sheet."""

from __future__ import annotations

import sys
from typing import Any

import click

from upload_sentinel import _spec
from upload_sentinel.core import UploadSentinel
from upload_sentinel.models import ValidationResult, ValidationSeverity
from upload_sentinel.policy import Policy, normalize_extensions
from upload_sentinel.validators.file_size import parse_size_setting

try:
    from rich.console import Console
    from rich.markup import escape
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text

    HAS_RICH = True
    console: Any = Console()  # None when rich is not installed
except ImportError:
    HAS_RICH = False
    console = None

SEVERITY_ICONS = {
    ValidationSeverity.CRITICAL: "✗",
    ValidationSeverity.HIGH: "✗",
    ValidationSeverity.MEDIUM: "⚠",
    ValidationSeverity.LOW: "ℹ",
    ValidationSeverity.INFO: "✓",
}


_HIDDEN = [tuple(r) for r in _spec.rules()["dangerous_filename_control_ranges"]]


def _term(text: str) -> str:
    """Make untrusted text (file names, archive entries) safe to print to a terminal: control
    characters, including the escape that starts terminal sequences, and invisible characters
    that reorder or hide text are shown as \\xNN or \\uNNNN."""
    return "".join(
        (f"\\x{ord(c):02x}" if ord(c) <= 0xFF else f"\\u{ord(c):04x}")
        if any(lo <= ord(c) <= hi for lo, hi in _HIDDEN)
        else c
        for c in text
    )


def _render_result(result: ValidationResult, verbose: bool = False) -> None:
    """Render a validation result to the terminal."""

    if HAS_RICH:
        _render_result_rich(result, verbose)
    else:
        _render_result_plain(result, verbose)


def _render_result_plain(result: ValidationResult, verbose: bool = False) -> None:
    """Plain text output (no rich dependency)."""
    status_text = "PASS" if result.passed else "FAIL"
    click.echo()
    click.echo(f"{'=' * 70}")
    click.echo("  Upload Sentinel — OWASP File Upload Cheat Sheet Compliance")
    click.echo(
        f"  {_term(result.filename)}  •  {result.file_size:,} bytes  •  {status_text}  •  "
        f"{len(result.failed_checks)} failed"
    )
    click.echo(f"{'=' * 70}")

    for finding in result.findings:
        if not verbose and finding.passed and finding.severity == ValidationSeverity.INFO:
            continue
        icon = SEVERITY_ICONS[finding.severity]
        click.echo(
            f"  {icon} [{finding.severity.value.upper():8s}] {finding.check}: "
            f"{_term(finding.message)}"
        )
        if verbose and finding.details:
            click.echo(f"             {_term(finding.details)}")

    failed = result.failed_checks
    if failed:
        click.echo()
        click.echo(f"  {len(failed)} check(s) failed:")
        for f in failed:
            click.echo(f"    • [{f.severity.value.upper()}] {_term(f.message)}")
    click.echo()


def _render_result_rich(result: ValidationResult, verbose: bool = False) -> None:
    """Rich formatted output."""
    severity_colors = {
        ValidationSeverity.CRITICAL: "red bold",
        ValidationSeverity.HIGH: "red",
        ValidationSeverity.MEDIUM: "yellow",
        ValidationSeverity.LOW: "blue",
        ValidationSeverity.INFO: "green",
    }

    status_color = "green" if result.passed else "red"
    status_text = "PASS" if result.passed else "FAIL"

    console.print()
    console.print(
        Panel(
            f"[bold]{escape(_term(result.filename))}[/bold]  •  {result.file_size:,} bytes  •  "
            f"[{status_color} bold]{status_text}[/{status_color} bold]  •  "
            f"{len(result.failed_checks)} failed",
            title="[bold]Upload Sentinel[/bold]",
            subtitle="OWASP File Upload Cheat Sheet Compliance",
        )
    )

    table = Table(show_header=True, header_style="bold")
    table.add_column("", width=3, justify="center")
    table.add_column("Check", style="bold", min_width=25)
    table.add_column("Severity", min_width=10)
    table.add_column("Result", min_width=40)
    table.add_column("OWASP Reference", min_width=20)

    for finding in result.findings:
        if not verbose and finding.passed and finding.severity == ValidationSeverity.INFO:
            continue

        icon = SEVERITY_ICONS[finding.severity]
        severity_style = severity_colors[finding.severity]
        icon_style = "green" if finding.passed else severity_style

        table.add_row(
            Text(icon, style=icon_style),
            finding.check,
            Text(finding.severity.value.upper(), style=severity_style),
            Text(_term(finding.message)),
            finding.owasp_reference,
        )

        if verbose and finding.details:
            table.add_row("", "", "", Text(_term(finding.details), style="dim"), "")

    console.print(table)

    failed = result.failed_checks
    if failed:
        console.print()
        console.print(f"[red bold]{len(failed)} check(s) failed:[/red bold]")
        for f in failed:
            console.print(
                f"  [{severity_colors[f.severity]}]• [{f.severity.value.upper()}] "
                f"{escape(_term(f.message))}[/]"
            )
    console.print()


def _extensions(value: str) -> list[str]:
    """A comma-separated --extensions value as a list; an empty or unmatchable entry is a usage
    error, never an empty list that would turn the allowlist off."""
    entries = [e.strip() for e in value.split(",")]
    if "" in entries:
        raise click.BadParameter("empty extension in the list", param_hint="--extensions")
    try:
        return normalize_extensions("invalid entry", entries)
    except ValueError as e:
        raise click.BadParameter(_term(str(e)), param_hint="--extensions") from e


def _from_policy(path: str) -> UploadSentinel:
    """Load a policy; a bad policy or engine is a clean error, not a traceback."""
    try:
        return UploadSentinel.from_policy(path)
    except (ValueError, ImportError, OSError) as e:
        # The message can quote text from the policy file: never print it raw.
        raise click.ClickException(_term(f"Cannot use this policy: {e}")) from e


def _check_size(value: str) -> None:
    """Refuse a --max-size the library would refuse, as a usage error rather than a traceback."""
    try:
        parse_size_setting(value, "--max-size")
    except ValueError as e:
        raise click.UsageError(_term(str(e))) from e


@click.group()
@click.version_option(package_name="upload-sentinel")
def main() -> None:
    """Upload Sentinel — Validate file uploads against the OWASP File Upload Cheat Sheet."""
    pass


@main.command()
@click.argument("files", nargs=-1, required=True, type=click.Path(exists=True))
@click.option(
    "-p",
    "--policy",
    type=click.Path(exists=True),
    help="Path to a YAML policy file.",
)
@click.option(
    "-e",
    "--extensions",
    help="Comma-separated list of allowed extensions (e.g., .pdf,.png,.jpg).",
)
@click.option(
    "-s",
    "--max-size",
    default="10MB",
    show_default=True,
    help="Maximum file size (e.g., 10MB, 500KB). Cannot be combined with --policy.",
)
@click.option(
    "--content-type",
    help="The Content-Type the client sent. Checked only against a policy's "
    "content_types.allowed (-p); without one it is not checked.",
)
@click.option(
    "-v",
    "--verbose",
    is_flag=True,
    help="Show all checks including passed ones with details.",
)
@click.option(
    "--json",
    "json_output",
    is_flag=True,
    help="Output results as JSON.",
)
@click.option(
    "--no-content",
    is_flag=True,
    help=(
        "Skip deep content checks (archives, SVG, image polyglots). "
        "Cannot be combined with --policy."
    ),
)
@click.option(
    "--strict",
    is_flag=True,
    help="Fail on any failed check, including LOW and MEDIUM ones.",
)
def scan(
    files: tuple[str, ...],
    policy: str | None,
    extensions: str | None,
    max_size: str,
    content_type: str | None,
    verbose: bool,
    json_output: bool,
    no_content: bool,
    strict: bool,
) -> None:
    """Scan file(s) against OWASP File Upload Cheat Sheet controls."""
    # Build sentinel from policy or CLI args
    ctx = click.get_current_context()
    given = [
        f"--{name.replace('_', '-')}"
        for name in ("extensions", "max_size", "no_content")
        if ctx.get_parameter_source(name) == click.core.ParameterSource.COMMANDLINE
    ]
    if policy and given:
        raise click.UsageError(
            f"{', '.join(given)} cannot be combined with --policy; set it in the policy instead"
        )
    if policy:
        sentinel = _from_policy(policy)
    else:
        _check_size(max_size)
        allowed_ext = None if extensions is None else _extensions(extensions)
        sentinel = UploadSentinel(
            allowed_extensions=allowed_ext,
            max_file_size=max_size,
            check_magic_bytes=True,
            check_filename=True,
            check_content=not no_content,
        )

    all_passed = True
    results = []
    errors: list[dict[str, Any]] = []

    for file_path in files:
        try:
            result = sentinel.validate(file_path, content_type=content_type)
            results.append(result)

            if (strict and result.failed_checks) or not result.passed:
                all_passed = False

            if not json_output:
                _render_result(result, verbose=verbose)

        except FileNotFoundError as e:
            # Names and messages can hold escape sequences: never print them raw.
            click.echo(f"Error: {_term(str(e))}", err=True)
            errors.append({"filename": file_path, "passed": False, "error": str(e)})
            all_passed = False
        except Exception as e:
            click.echo(f"Error validating {_term(file_path)}: {_term(str(e))}", err=True)
            errors.append({"filename": file_path, "passed": False, "error": str(e)})
            all_passed = False

    if json_output:
        import json

        output = [r.to_dict(strict=strict) for r in results] + errors
        click.echo(json.dumps(output, indent=2))

    sys.exit(0 if all_passed else 1)


@main.command()
@click.option(
    "-o",
    "--output",
    type=click.Path(),
    default="upload-sentinel.yaml",
    help="Output path for the policy file.",
)
@click.option(
    "-e",
    "--extensions",
    help="Comma-separated list of allowed extensions.",
    prompt="Allowed extensions (comma-separated, e.g., .pdf,.png,.jpg)",
)
@click.option(
    "-s",
    "--max-size",
    help="Maximum file size.",
    prompt="Maximum file size (e.g., 10MB)",
)
@click.option("--force", is_flag=True, help="Overwrite the output file if it already exists.")
def init(output: str, extensions: str, max_size: str, force: bool) -> None:
    """Generate a starter policy file."""
    _check_size(max_size)
    allowed_ext = _extensions(extensions)

    policy = Policy(
        allowed_extensions=allowed_ext,
        max_file_size=max_size,
        check_magic_bytes=True,
        check_filename=True,
        check_content=True,
        max_filename_length=200,
        check_double_extensions=True,
        check_null_bytes=True,
    )

    text = policy.to_yaml()
    try:
        Policy.from_yaml(text)  # never write a policy that scan -p would refuse
    except ValueError as e:
        raise click.UsageError(_term(str(e))) from e
    try:
        # "x" fails if the path exists, even as a dangling link: nothing is overwritten unasked.
        with open(output, "w" if force else "x", encoding="utf-8") as f:
            f.write(text)
    except FileExistsError as e:
        raise click.UsageError(
            _term(f"{output} already exists; pass --force to overwrite it")
        ) from e
    except OSError as e:
        raise click.ClickException(_term(f"Cannot write {output}: {e}")) from e
    click.echo(f"✓ Policy written to {_term(output)}")
    click.echo(f"  Run: upload-sentinel scan -p {_term(output)} <file>")


@main.command()
@click.option(
    "-p",
    "--policy",
    type=click.Path(exists=True),
    help="Path to a policy file to audit.",
)
def audit(policy: str | None) -> None:
    """Show which OWASP controls are configured in your policy."""
    owasp_controls = [
        ("Extension Validation", "Allowlist of permitted file extensions"),
        ("Content-Type Validation", "Validate Content-Type headers (usability, not security)"),
        ("File Signature Validation", "Check magic bytes match expected file type"),
        ("Filename Safety", "Check user-provided filenames (and replace them in your app)"),
        ("File Content Validation", "Deep content analysis (embedded scripts, polyglots)"),
        ("Upload and Download Limits", "Maximum file size enforcement"),
        ("Antivirus / Sandbox", "ClamAV, YARA, ICAP, HTTP, a command or a plugin (rules.malware)"),
        ("File Storage Location", "Store outside webroot / separate host (architectural)"),
        ("User Permissions", "Authenticate and authorize uploaders (architectural)"),
        ("Filesystem Permissions", "Least-privilege file permissions (architectural)"),
    ]

    try:
        p = Policy.load(policy) if policy else Policy()
    except (ValueError, OSError) as e:
        raise click.ClickException(_term(f"Cannot use this policy: {e}")) from e

    checks = {
        "Extension Validation": True,  # without an allowlist, the built-in blocklist applies
        "Content-Type Validation": bool(p.allowed_content_types),
        "File Signature Validation": p.check_magic_bytes,
        "Filename Safety": p.check_filename,
        "File Content Validation": p.check_content,
        "Upload and Download Limits": p.max_file_size is not None,
        "Antivirus / Sandbox": p.malware_engine is not None,
        "File Storage Location": None,  # Architectural
        "User Permissions": None,  # Architectural
        "Filesystem Permissions": None,  # Architectural
    }

    click.echo()
    click.echo("OWASP File Upload Cheat Sheet — Control Coverage")
    click.echo("=" * 70)

    for control, _desc in owasp_controls:
        status = checks[control]
        if status is None:
            icon = "—"
            status_label = "Architectural"
        elif status:
            icon = "✓"
            status_label = "Configured"
        else:
            icon = "✗"
            status_label = "Not configured"

        click.echo(f"  {icon} {control:35s} {status_label}")

    click.echo()
    click.echo(
        "  Architectural controls (Storage, Permissions) must be implemented\n"
        "  in your application infrastructure."
    )
    click.echo()


@main.command()
@click.option(
    "-p",
    "--policy",
    envvar="UPLOAD_SENTINEL_POLICY",
    required=True,
    type=click.Path(exists=True, dir_okay=False),
    help="YAML policy file (or set UPLOAD_SENTINEL_POLICY). Required: a server must not run "
    "with implicit rules.",
)
@click.option("--host", default="127.0.0.1", show_default=True, help="Interface to bind.")
@click.option("--port", default=8080, show_default=True, type=int, help="Port to listen on.")
@click.option(
    "--api-key-env",
    default="UPLOAD_SENTINEL_API_KEY",
    show_default=True,
    help="Name of the environment variable holding the API key. If it is set, every "
    "/v1/validate request must send it as 'Authorization: Bearer <key>' or 'X-API-Key'.",
)
@click.option(
    "--workers",
    envvar="UPLOAD_SENTINEL_WORKERS",
    default=1,
    show_default=True,
    type=click.IntRange(1, 64),
    help="Worker processes (or set UPLOAD_SENTINEL_WORKERS). Checks run one at a time per "
    "process, so use about one per CPU core for many uploads at once.",
)
@click.option(
    "--cache-size",
    envvar="UPLOAD_SENTINEL_CACHE_SIZE",
    default=0,
    show_default=True,
    type=click.IntRange(0, 10_000_000),
    help="Remember the checks' findings for this many recent uploads (or set "
    "UPLOAD_SENTINEL_CACHE_SIZE), so an identical upload is not checked again; the malware "
    "scan still runs. 0 turns it off. Per worker process.",
)
@click.option(
    "--allow-unauthenticated",
    is_flag=True,
    help="Listen on a non-loopback address without an API key (only when something in front "
    "of the service already controls who can reach it).",
)
def serve(
    policy: str,
    host: str,
    port: int,
    api_key_env: str,
    workers: int,
    cache_size: int,
    allow_unauthenticated: bool,
) -> None:
    """Run an HTTP validation service (requires: pip install upload-sentinel[serve])."""
    import os

    loopback = host in ("127.0.0.1", "localhost", "::1")
    if not os.environ.get(api_key_env) and not loopback and not allow_unauthenticated:
        raise click.ClickException(
            f"Refusing to listen on {host} with no API key: anyone who can reach it could use "
            f"it. Set {api_key_env}, listen on 127.0.0.1, or pass --allow-unauthenticated if "
            "something in front of it (a private network, a proxy) already controls access."
        )

    try:
        import uvicorn

        from upload_sentinel.server import (
            SERVE_CACHE_ENV,
            SERVE_KEY_ENV_ENV,
            SERVE_POLICY_ENV,
            create_app,
        )
    except ImportError as e:
        raise click.ClickException(
            "The server needs extra dependencies. Install with: "
            "pip install 'upload-sentinel[serve]'"
        ) from e

    try:
        app = create_app(policy, api_key=os.environ.get(api_key_env) or None, cache_size=cache_size)
    except (ValueError, ImportError, OSError) as e:
        raise click.ClickException(_term(f"Cannot start with this policy: {e}")) from e
    if not os.environ.get(api_key_env) and not loopback:
        click.echo(
            f"Warning: listening on {host} with no API key ({api_key_env} is unset), as allowed "
            "by --allow-unauthenticated.",
            err=True,
        )
    if workers == 1:
        uvicorn.run(app, host=host, port=port, log_level="info")
        return
    # Worker processes build their own app: hand them the policy and key by environment.
    from pathlib import Path

    os.environ[SERVE_POLICY_ENV] = str(Path(policy).resolve())
    os.environ[SERVE_KEY_ENV_ENV] = api_key_env
    os.environ[SERVE_CACHE_ENV] = str(cache_size)
    uvicorn.run(
        "upload_sentinel.server:app_from_environment",
        factory=True,
        host=host,
        port=port,
        workers=workers,
        log_level="info",
    )


if __name__ == "__main__":
    main()
