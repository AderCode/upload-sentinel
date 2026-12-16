#!/usr/bin/env python3
"""Claude Code hooks that enforce this repository's workflow rules.

Wired up in ``.claude/settings.json``:

* ``pre-bash``  (PreToolUse, Bash): blocks commands that break CONTRIBUTING.md
  (commits or pushes on ``main``, force pushes, ``--no-verify``, badly named branches,
  rebasing a pushed branch, oversized pull requests) and runs the quick checks
  before ``git commit``.
* ``post-edit`` (PostToolUse, Edit/Write): lints edited Python, re-syncs edited
  ``spec/data`` files and reminds about the spec when behaviour files change.

Blocking is done with exit code 2 and a message on stderr, which Claude Code feeds
back to the model. Standard library only, so it runs anywhere Python 3.11+ does.
A hook that cannot run its tool (for example ruff is not installed) says so and
lets the action continue rather than blocking all work.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable

PROTECTED = {"main", "master"}
HEREDOC_RE = re.compile(r"<<-?\s*(['\"]?)(\w+)\1[^\n]*\n.*?\n[ \t]*\2[ \t]*(?=\n|$)", re.S)
BRANCH_RE = re.compile(r"^(feat|fix|docs|test|refactor|chore)/[a-z0-9][a-z0-9._-]*$")
# Long-lived branches that carry patch releases for an older version, e.g. release/0.1.x. They are
# only ever changed through pull requests, like main, but are created by a maintainer.
RELEASE_RE = re.compile(r"^release/[0-9]+\.[0-9]+\.x$")


def _is_release_branch(name: str) -> bool:
    return bool(RELEASE_RE.match(name))


# Not counted toward the pull request size limit (CONTRIBUTING.md > What counts): files a
# script writes. Vector JSON is reviewed through scripts/review_vectors.py's summary instead,
# and the cases themselves, in scripts/gen_vectors.py, do count.
GENERATED_PREFIXES = ("src/upload_sentinel/_data/", "spec/vectors/")
VECTORS_PREFIX = "spec/vectors/"
PR_WARN_LINES = 300
PR_BLOCK_LINES = 500
REGEN_HINT_PATHS = ("src/upload_sentinel/validators/", "src/upload_sentinel/policy.py")


@dataclass
class Context:
    """What the pure decision logic needs to know about the repository."""

    branch: str
    branch_pushed: Callable[[], bool] = lambda: False
    diff_lines: Callable[[], int] = lambda: 0
    vectors_changed: Callable[[], bool] = lambda: False
    git_alias: Callable[[str], str | None] = lambda name: None


@dataclass
class Decision:
    block: str | None = None
    notes: list[str] = field(default_factory=list)
    run_checks: bool = False


# --------------------------------------------------------------------------- parsing


# Separators and redirections the shell lexer splits out of a command line.
_PUNCT = ";&|()<>\n"
_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
# Commands that run the rest of their arguments as another command.
_WRAPPERS = {"command", "builtin", "exec", "nohup", "sudo", "time", "stdbuf", "nice", "timeout"}
_WRAPPER_VALUE_OPTS = {"-n", "-u", "-g", "-s", "-k", "-i", "-o", "-e", "-C", "-S"}
_SHELLS = {"sh", "bash", "zsh", "dash", "ksh"}


@dataclass
class Simple:
    """One simple command: its words and the ``VAR=value`` assignments in front of it."""

    tokens: list[str]
    env: dict[str, str] = field(default_factory=dict)


def _lex(part: str) -> list[str]:
    lex = shlex.shlex(part, posix=True, punctuation_chars=_PUNCT)
    lex.whitespace = " \t\r"
    lex.whitespace_split = True
    return list(lex)


def _unwrap(tokens: list[str]) -> tuple[list[str], dict[str, str]]:
    """Strip assignments and wrappers (``env``, ``command``, ``timeout 5`` ...) off a command."""
    env: dict[str, str] = {}
    while tokens:
        word = tokens[0]
        if _ASSIGN_RE.match(word):
            key, value = word.split("=", 1)
            env[key] = value
            tokens = tokens[1:]
            continue
        base = os.path.basename(word)
        if base != "env" and base not in _WRAPPERS:
            break
        tokens = tokens[1:]
        while tokens and tokens[0].startswith("-") and tokens[0] != "-":
            tokens = tokens[2:] if tokens[0] in _WRAPPER_VALUE_OPTS else tokens[1:]
        if base == "timeout" and tokens:
            tokens = tokens[1:]  # the duration
    return tokens, env


def _pieces(command: str) -> list[list[str]]:
    """Token lists between shell separators; redirections and their targets are dropped."""
    try:
        words = _lex(command)
    except ValueError:  # unbalanced quotes: fall back to a rough split
        words = []
        for part in re.split(r"&&|\|\||;|\||\n", command):
            words += part.replace('"', " ").replace("'", " ").split() + [";"]
    pieces: list[list[str]] = [[]]
    skip = False
    for word in words:
        if skip:
            skip = False
        elif word and all(c in "<>&" for c in word) and ("<" in word or ">" in word):
            skip = True  # the redirection target
            if pieces[-1] and pieces[-1][-1].isdigit():
                pieces[-1].pop()  # 2>&1: the descriptor number
        elif word and all(c in _PUNCT for c in word):
            pieces.append([])
        else:
            pieces[-1].append(word)
    return [p for p in pieces if p]


def simple_commands(command: str, depth: int = 0) -> list[Simple]:
    """Split a shell command line into simple commands, following ``sh -c '...'``."""
    out: list[Simple] = []
    command = HEREDOC_RE.sub("\n", command)  # heredoc bodies are data, not commands
    for piece in _pieces(command):
        tokens, env = _unwrap(piece)
        if not tokens:
            continue
        if depth < 3 and os.path.basename(tokens[0]) in _SHELLS and "-c" in tokens[1:-1]:
            for inner in simple_commands(tokens[tokens.index("-c") + 1], depth + 1):
                out.append(Simple(inner.tokens, {**env, **inner.env}))
            continue
        out.append(Simple(tokens, env))
    return out


def split_commands(command: str) -> list[list[str]]:
    """Split a shell command line into simple commands, each as a token list."""
    return [s.tokens for s in simple_commands(command)]


_GIT_VALUE_OPTS = ("-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env")


def git_parts(tokens: list[str]) -> tuple[dict[str, str], str, list[str]] | None:
    """Return (inline ``-c`` config, subcommand, args) for ``git [opts] <sub> ...`` or None."""
    if not tokens or os.path.basename(tokens[0]) != "git":
        return None
    config: dict[str, str] = {}
    i = 1
    while i < len(tokens) and tokens[i].startswith("-"):
        if tokens[i] == "-c" and i + 1 < len(tokens):
            key, _, value = tokens[i + 1].partition("=")
            config[key.lower()] = value
        i += 2 if tokens[i] in _GIT_VALUE_OPTS else 1
    if i >= len(tokens):
        return None
    return config, tokens[i], tokens[i + 1 :]


def git_subcommand(tokens: list[str]) -> tuple[str, list[str]] | None:
    """Return (subcommand, args) for ``git [opts] <sub> ...`` or None."""
    parts = git_parts(tokens)
    return None if parts is None else (parts[1], parts[2])


def _short_flags(args: list[str]) -> str:
    return "".join(a[1:] for a in args if a.startswith("-") and not a.startswith("--"))


# --------------------------------------------------------------------------- decisions


def _check_push(args: list[str], ctx: Context) -> str | None:
    if any(a in ("--all", "--mirror") for a in args):
        return "git push --all/--mirror is not allowed; push the current branch by name."
    if (
        any(a == "--force" or a.startswith("--force-with-lease") for a in args)
        or "f" in _short_flags(args)
        or any(not a.startswith("-") and a.startswith("+") for a in args)
    ):
        return (
            "Force-pushing is not allowed (CONTRIBUTING.md > Branching and workflow). "
            "Merge main into the branch instead of rewriting pushed history."
        )
    positional = [a for a in args if not a.startswith("-")]
    refspecs = positional[1:]  # first positional is the remote
    targets: list[str] = []
    for spec in refspecs:
        dst = spec.split(":", 1)[1] if ":" in spec else spec
        dst = dst.removeprefix("refs/heads/")
        targets.append(ctx.branch if dst in ("HEAD", "") else dst)
    if not refspecs:
        targets.append(ctx.branch)
    if any(t in PROTECTED for t in targets):
        return (
            "Pushing to main is not allowed. Push a feature branch and open a pull request "
            "(CONTRIBUTING.md > Branching and workflow)."
        )
    return None


# Subcommands the guard reads; git never lets an alias shadow a built-in command.
_GUARDED = {"push", "commit", "switch", "checkout", "rebase"}


def _expand_alias(
    sub: str, args: list[str], config: dict[str, str], ctx: Context
) -> tuple[str, list[str], str | None]:
    """Resolve git aliases; returns (sub, args, problem)."""
    for _ in range(5):
        if sub in _GUARDED:
            break
        expansion = config.get(f"alias.{sub.lower()}") or ctx.git_alias(sub)
        if not expansion:
            break
        if expansion.startswith("!"):
            if re.search(r"\b(push|commit)\b", expansion):
                return (
                    sub,
                    args,
                    (
                        f"git alias '{sub}' runs a shell command that pushes or commits, which the "
                        "guard cannot check. Run `git push` / `git commit` directly."
                    ),
                )
            break
        try:
            words = shlex.split(expansion)
        except ValueError:
            words = expansion.split()
        if not words:
            break
        sub, args = words[0], words[1:] + args
    return sub, args, None


def _check_branch_creation(sub: str, args: list[str]) -> str | None:
    name: str | None = None
    if sub == "switch":
        for i, a in enumerate(args):
            if a in ("-c", "-C", "--create", "--force-create") and i + 1 < len(args):
                name = args[i + 1]
    elif sub == "checkout":
        for i, a in enumerate(args):
            if a in ("-b", "-B") and i + 1 < len(args):
                name = args[i + 1]
    if name and not (BRANCH_RE.match(name) or RELEASE_RE.match(name)):
        return (
            f"Branch name '{name}' does not follow the convention. Use "
            "feat/, fix/, docs/, test/, refactor/ or chore/ followed by a lowercase "
            "kebab-case description, e.g. fix/trailing-dot-extension (or release/X.Y.x "
            "for a patch branch of an older release)."
        )
    return None


def _switch_target(args: list[str]) -> str | None:
    """The branch a ``switch``/``checkout`` moves to, or None (e.g. restoring files)."""
    if "--" in args:
        return None
    for i, a in enumerate(args):
        if a in ("-c", "-C", "-b", "-B", "--create", "--force-create") and i + 1 < len(args):
            return args[i + 1]
    positional = [a for a in args if not a.startswith("-")]
    return positional[0] if positional else None


def _check_pr_create(ctx: Context) -> tuple[str | None, list[str]]:
    if ctx.branch in PROTECTED or _is_release_branch(ctx.branch):
        return "Open pull requests from a feature branch, not from main or a release branch.", []
    if not BRANCH_RE.match(ctx.branch):
        return (
            f"Current branch '{ctx.branch}' does not follow the naming convention "
            "(feat|fix|docs|test|refactor|chore)/kebab-case. Rename it with `git branch -m`.",
            [],
        )
    lines = ctx.diff_lines()
    if lines > PR_BLOCK_LINES:
        return (
            f"This branch changes {lines} lines against main (limit {PR_BLOCK_LINES}; "
            "generated _data and spec/vectors are not counted). Pull requests must be small "
            "enough for a human to review. Split it into stacked pull requests (see the "
            "/split-pr skill and CONTRIBUTING.md > Keep pull requests small), or ask the "
            "maintainer to open it.",
            [],
        )
    notes = []
    if lines > PR_WARN_LINES:
        notes.append(
            f"This branch changes {lines} lines against main; the target is about "
            f"{PR_WARN_LINES} or fewer. Consider splitting it before opening the pull request."
        )
    if ctx.vectors_changed():
        notes.append(
            "spec/vectors/ changed: paste the output of `python scripts/review_vectors.py` into "
            "the description, and explain every case that moved toward passing."
        )
    return None, notes


def decide_bash(command: str, ctx: Context) -> Decision:
    """Decide what to do with a Bash command. Pure: all repository state is in ``ctx``."""
    decision = Decision()
    for tokens in split_commands(command):
        parts = git_parts(tokens)
        if parts:
            config, sub, args = parts
            sub, args, decision.block = _expand_alias(sub, args, config, ctx)
            if decision.block:
                return decision
            if "--no-verify" in args or (sub == "commit" and "n" in _short_flags(args)):
                decision.block = (
                    "Do not bypass git hooks or checks (--no-verify / -n). "
                    "Fix the failing check instead."
                )
            elif sub == "push":
                decision.block = _check_push(args, ctx)
            elif sub == "commit":
                if ctx.branch in PROTECTED or _is_release_branch(ctx.branch):
                    decision.block = (
                        f"You are on '{ctx.branch}'. Do not commit to main or a release "
                        "branch; create a branch first, e.g. `git switch -c fix/short-description`."
                    )
                else:
                    decision.run_checks = True
            elif sub in ("switch", "checkout"):
                decision.block = _check_branch_creation(sub, args)
                target = _switch_target(args)
                if target:  # later commands in this chain run on the new branch
                    ctx = replace(ctx, branch=target)
            elif sub == "rebase" and ctx.branch_pushed():
                decision.block = (
                    "Do not rebase a branch that has been pushed; merge main into it instead "
                    "(CONTRIBUTING.md > Branching and workflow)."
                )
        elif len(tokens) >= 3 and tokens[0] == "gh" and tokens[1] == "pr" and tokens[2] == "create":
            decision.block, notes = _check_pr_create(ctx)
            decision.notes += notes
        if decision.block:
            return decision
    return decision


def detect_workdir(command: str, root: str) -> str:
    """The directory a command runs git in: its first ``cd <dir>`` or ``git -C <dir>``.

    Lets the guard judge commands run in a git worktree by that worktree's branch, not by the
    branch checked out in the main working copy. Only the project itself or one of its own
    registered worktrees is accepted: the hook runs checks there before the user is asked to
    approve the command, so it must never run code from an arbitrary directory.
    """
    known = {os.path.realpath(root)}
    for line in _git(root, "worktree", "list", "--porcelain").splitlines():
        if line.startswith("worktree "):
            known.add(os.path.realpath(line.removeprefix("worktree ")))
    command = HEREDOC_RE.sub("\n", command)
    for tokens in split_commands(command):
        target = None
        if tokens[0] == "cd" and len(tokens) > 1:
            target = tokens[1]
        elif os.path.basename(tokens[0]) == "git" and "-C" in tokens[1:-1]:
            target = tokens[tokens.index("-C") + 1]
        if target:
            path = os.path.normpath(os.path.join(root, os.path.expanduser(target)))
            if os.path.realpath(path) in known:
                return path
    return root


def relevant_for_edit(path: str, root: str) -> list[str]:
    """Return the follow-up actions for an edited file: lint, sync, regen, spec."""
    rel = os.path.relpath(path, root) if os.path.isabs(path) else path
    rel = rel.replace(os.sep, "/")
    actions: list[str] = []
    if rel.endswith(".py") and rel.split("/")[0] in ("src", "tests", "scripts"):
        actions.append("lint")
    if rel.startswith("spec/data/") and rel.endswith(".json"):
        actions.append("sync")
    if rel.startswith(REGEN_HINT_PATHS):
        actions.append("spec-reminder")
    if rel in ("scripts/gen_vectors.py", "spec/SPEC.md"):
        actions.append("regen-reminder")
    return actions


# --------------------------------------------------------------------------- environment


def _run(cmd: list[str], cwd: str, timeout: int = 100) -> tuple[int, str]:
    try:
        p = subprocess.run(  # noqa: S603
            cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout, check=False
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 127, str(exc)
    return p.returncode, (p.stdout + p.stderr).strip()


def _git(root: str, *args: str) -> str:
    code, out = _run(["git", *args], root, timeout=20)
    return out if code == 0 else ""


def find_python(root: str) -> str:
    venv = Path(root) / ".venv" / "bin" / "python"
    return str(venv) if venv.exists() else (shutil.which("python3") or sys.executable)


def _tool(root: str, module: str) -> list[str] | None:
    exe = shutil.which(module)
    if exe:
        return [exe]
    py = find_python(root)
    code, _ = _run([py, "-m", module, "--version"], root, timeout=20)
    return [py, "-m", module] if code == 0 else None


def real_context(root: str) -> Context:
    branch = _git(root, "branch", "--show-current")

    def pushed() -> bool:
        return bool(_git(root, "rev-parse", "--verify", "--quiet", f"refs/remotes/origin/{branch}"))

    def numstat() -> str:
        base = (
            "origin/main"
            if _git(root, "rev-parse", "--verify", "--quiet", "origin/main")
            else "main"
        )
        return _git(root, "diff", "--numstat", f"{base}...HEAD")

    return Context(
        branch=branch,
        branch_pushed=pushed,
        diff_lines=lambda: review_lines(numstat()),
        vectors_changed=lambda: vectors_changed(numstat()),
        git_alias=lambda name: _git(root, "config", "--get", f"alias.{name}") or None,
    )


def _numstat_rows(numstat: str) -> list[tuple[str, str, str]]:
    rows = []
    for row in numstat.splitlines():
        added, deleted, path = (row.split("\t", 2) + ["", "", ""])[:3]
        rows.append((added, deleted, path))
    return rows


def review_lines(numstat: str) -> int:
    """Changed lines a reviewer reads, from ``git diff --numstat``: generated files and vector
    JSON are left out, as are binary files."""
    total = 0
    for added, deleted, path in _numstat_rows(numstat):
        if path.startswith(GENERATED_PREFIXES) or not (added.isdigit() and deleted.isdigit()):
            continue
        total += int(added) + int(deleted)
    return total


def vectors_changed(numstat: str) -> bool:
    return any(path.startswith(VECTORS_PREFIX) for _, _, path in _numstat_rows(numstat))


def run_precommit_checks(root: str) -> str | None:
    """Run the quick checks CI runs. Returns a failure report, or None if all passed."""
    failures: list[str] = []
    skipped: list[str] = []
    py = find_python(root)
    steps: list[tuple[str, list[str] | None]] = []
    ruff = _tool(root, "ruff")
    steps.append(("ruff format --check", ruff and [*ruff, "format", "--check", "src/", "tests/"]))
    steps.append(("ruff check", ruff and [*ruff, "check", "src/", "tests/"]))
    steps.append(("spec data sync", [py, "scripts/sync_spec_data.py", "--check"]))
    code, _ = _run([py, "-c", "import pytest, upload_sentinel"], root, timeout=20)
    steps.append(
        (
            "pytest",
            [py, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider"] if code == 0 else None,
        )
    )
    for name, cmd in steps:
        if cmd is None:
            skipped.append(name)
            continue
        rc, out = _run(cmd, root)
        if rc != 0:
            failures.append(f"--- {name} failed ---\n{out[-1500:]}")
    if skipped:
        print(f"[guard] skipped (tool not installed): {', '.join(skipped)}", file=sys.stderr)
    if failures:
        return "Checks failed; fix them before committing:\n\n" + "\n\n".join(failures)
    return None


def post_edit(path: str, root: str) -> tuple[str | None, list[str]]:
    actions = relevant_for_edit(path, root)
    notes: list[str] = []
    problems: list[str] = []
    if "lint" in actions and Path(path).exists():
        ruff = _tool(root, "ruff")
        if ruff:
            for label, cmd in (
                ("ruff check", [*ruff, "check", path]),
                ("ruff format --check", [*ruff, "format", "--check", path]),
            ):
                rc, out = _run(cmd, root, timeout=40)
                if rc != 0:
                    problems.append(f"{label} on {path}:\n{out[-1200:]}")
    if "sync" in actions:
        rc, out = _run([find_python(root), "scripts/sync_spec_data.py"], root, timeout=40)
        if rc != 0:
            problems.append(f"sync_spec_data.py failed:\n{out[-800:]}")
        else:
            notes.append("spec/data changed and was synced into src/upload_sentinel/_data/.")
    if "spec-reminder" in actions:
        notes.append(
            "Behaviour files changed: update spec/SPEC.md and the cases in "
            "scripts/gen_vectors.py (then regenerate and review spec/vectors/), and add a "
            "test that fails without the change."
        )
    if "regen-reminder" in actions:
        notes.append(
            "Run `python scripts/gen_vectors.py --table` and review the spec/vectors/ diff by hand."
        )
    return ("\n\n".join(problems) or None), notes


# --------------------------------------------------------------------------- entry point


def _emit_context(event: str, notes: list[str]) -> None:
    if notes:
        payload = {
            "hookSpecificOutput": {"hookEventName": event, "additionalContext": " ".join(notes)}
        }
        print(json.dumps(payload))


def main(argv: list[str]) -> int:
    mode = argv[1] if len(argv) > 1 else ""
    try:
        data = json.load(sys.stdin)
    except (json.JSONDecodeError, ValueError):
        return 0  # never block on malformed hook input
    if not isinstance(data, dict):
        return 0
    root = os.environ.get("CLAUDE_PROJECT_DIR") or data.get("cwd") or os.getcwd()
    tool_input = data.get("tool_input")
    if not isinstance(tool_input, dict):
        tool_input = {}

    if mode == "pre-bash":
        command = str(tool_input.get("command", ""))
        root = detect_workdir(command, root)
        decision = decide_bash(command, real_context(root))
        if decision.block is None and decision.run_checks:
            decision.block = run_precommit_checks(root)
        if decision.block:
            print(decision.block, file=sys.stderr)
            return 2
        _emit_context("PreToolUse", decision.notes)
    elif mode == "post-edit":
        path = str(tool_input.get("file_path", ""))
        if path:
            problem, notes = post_edit(path, root)
            if problem:
                print(problem, file=sys.stderr)
                return 2
            _emit_context("PostToolUse", notes)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
