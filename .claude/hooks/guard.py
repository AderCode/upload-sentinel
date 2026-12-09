#!/usr/bin/env python3
"""Claude Code hook that enforces this repository's git workflow rules.

Wired up in ``.claude/settings.json`` as a PreToolUse hook on Bash. It blocks commands that
break CONTRIBUTING.md (> Branching and workflow): commits or pushes on ``main``, force
pushes, ``--no-verify``, badly named branches, and rebasing a pushed branch.

Blocking is done with exit code 2 and a message on stderr, which Claude Code feeds back to
the model. Standard library only, so it runs anywhere Python 3.10+ does. Malformed hook input
never blocks anything.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass

PROTECTED = {"main", "master"}
BRANCH_RE = re.compile(r"^(feat|fix|docs|test|refactor|chore)/[a-z0-9][a-z0-9._-]*$")


@dataclass
class Context:
    """What the pure decision logic needs to know about the repository."""

    branch: str
    branch_pushed: Callable[[], bool] = lambda: False


@dataclass
class Decision:
    block: str | None = None


# --------------------------------------------------------------------------- parsing


def split_commands(command: str) -> list[list[str]]:
    """Split a shell command line into simple commands, each as a token list."""
    out: list[list[str]] = []
    for part in re.split(r"&&|\|\||;|\||\n", command):
        try:
            tokens = shlex.split(part)
        except ValueError:
            tokens = part.split()
        while tokens and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tokens[0]):
            tokens = tokens[1:]  # leading VAR=value assignments
        if tokens:
            out.append(tokens)
    return out


def git_subcommand(tokens: list[str]) -> tuple[str, list[str]] | None:
    """Return (subcommand, args) for ``git [opts] <sub> ...`` or None."""
    if not tokens or os.path.basename(tokens[0]) != "git":
        return None
    i = 1
    while i < len(tokens) and tokens[i].startswith("-"):
        i += 2 if tokens[i] in ("-C", "-c", "--git-dir", "--work-tree") else 1
    if i >= len(tokens):
        return None
    return tokens[i], tokens[i + 1 :]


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
    if name and not BRANCH_RE.match(name):
        return (
            f"Branch name '{name}' does not follow the convention. Use "
            "feat/, fix/, docs/, test/, refactor/ or chore/ followed by a lowercase "
            "kebab-case description, e.g. fix/trailing-dot-extension."
        )
    return None


def decide_bash(command: str, ctx: Context) -> Decision:
    """Decide what to do with a Bash command. Pure: all repository state is in ``ctx``."""
    decision = Decision()
    for tokens in split_commands(command):
        git = git_subcommand(tokens)
        if git:
            sub, args = git
            if "--no-verify" in args or (sub == "commit" and "n" in _short_flags(args)):
                decision.block = (
                    "Do not bypass git hooks or checks (--no-verify / -n). "
                    "Fix the failing check instead."
                )
            elif sub == "push":
                decision.block = _check_push(args, ctx)
            elif sub == "commit":
                if ctx.branch in PROTECTED:
                    decision.block = (
                        f"You are on '{ctx.branch}'. Do not commit to main; create a branch "
                        "first, e.g. `git switch -c fix/short-description`."
                    )
            elif sub in ("switch", "checkout"):
                decision.block = _check_branch_creation(sub, args)
            elif sub == "rebase" and ctx.branch_pushed():
                decision.block = (
                    "Do not rebase a branch that has been pushed; merge main into it instead "
                    "(CONTRIBUTING.md > Branching and workflow)."
                )
        if decision.block:
            return decision
    return decision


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


def real_context(root: str) -> Context:
    branch = _git(root, "branch", "--show-current")

    def pushed() -> bool:
        return bool(_git(root, "rev-parse", "--verify", "--quiet", f"refs/remotes/origin/{branch}"))

    return Context(branch=branch, branch_pushed=pushed)


# --------------------------------------------------------------------------- entry point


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
        decision = decide_bash(str(tool_input.get("command", "")), real_context(root))
        if decision.block:
            print(decision.block, file=sys.stderr)
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
