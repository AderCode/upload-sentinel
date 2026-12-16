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

import contextlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
from collections import Counter
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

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
class TagInfo:
    """A local tag: the commit it points at and, for an annotated tag, the tagger's email."""

    commit: str
    annotated: bool
    tagger_email: str = ""


@dataclass
class Context:
    """What the pure decision logic needs to know about the repository."""

    branch: str
    branch_pushed: Callable[[], bool] = lambda: False
    diff_lines: Callable[[], int] = lambda: 0
    vectors_changed: Callable[[], bool] = lambda: False
    is_tag: Callable[[str], bool] = lambda name: False
    git_alias: Callable[[str], str | None] = lambda name: None
    tag_info: Callable[[str], TagInfo | None] = lambda name: None
    on_main: Callable[[str], bool] = lambda sha: False
    file_at: Callable[[str, str], str | None] = lambda sha, path: None


@dataclass(frozen=True)
class GateTarget:
    """A commit the pre-push gate must check: ``src`` as pushed to ``remote``/``dst``.

    ``always`` targets (release tags) are checked even when the remote already has them."""

    src: str
    remote: str
    dst: str
    always: bool = False


@dataclass
class Decision:
    block: str | None = None
    notes: list[str] = field(default_factory=list)
    run_checks: bool = False
    gate: list[GateTarget] = field(default_factory=list)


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


RELEASE_MARKER = "UPLOAD_SENTINEL_RELEASE_TAG"
NOREPLY_RE = re.compile(
    r"(?:[0-9]+\+)?[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?@users\.noreply\.github\.com"
)
_PUSH_VALUE_OPTS = {"-o", "--push-option", "--repo", "--receive-pack", "--exec"}
# git subcommands that move HEAD to a commit the hook cannot see before the command runs.
_HISTORY_WRITERS = {"commit", "merge", "pull", "cherry-pick", "revert", "am", "rebase", "reset"}
# Subcommands the guard reads; git never lets an alias shadow a built-in command.
_GUARDED = {"push", "commit", "switch", "checkout", "rebase"} | _HISTORY_WRITERS


@dataclass(frozen=True)
class PushRef:
    src: str  # empty for a deletion
    dst: str
    explicit_dst: bool
    to_branch: bool = False  # dst was spelled refs/heads/...


def parse_push(args: list[str], branch: str) -> tuple[str, list[PushRef], set[str]]:
    """Return (remote, refspecs, flags) for ``git push`` arguments."""
    flags: set[str] = set()
    positional: list[str] = []
    i = 0
    while i < len(args):
        word = args[i]
        if word in _PUSH_VALUE_OPTS:
            i += 2
            continue
        if word == "--":
            positional += args[i + 1 :]
            break
        if word.startswith("-"):
            flags.add(word)
        else:
            positional.append(word)
        i += 1
    delete = "--delete" in flags or "d" in _short_flags(sorted(flags))
    refs: list[PushRef] = []
    for spec in positional[1:]:
        spec = spec.removeprefix("+")
        src, colon, dst = spec.partition(":")
        if not colon:
            dst = src
        if delete:
            src, dst = "", dst or src
        to_branch = dst.startswith("refs/heads/")
        dst = dst.removeprefix("refs/heads/")
        refs.append(PushRef(src, branch if dst in ("HEAD", "") else dst, bool(colon), to_branch))
    if not positional[1:] and not flags & {"--tags", "--follow-tags"}:
        refs.append(PushRef("HEAD", branch, False))
    return (positional[0] if positional else "origin"), refs, flags


def _tag_of(ref: PushRef, ctx: Context) -> str | None:
    """The tag a refspec creates on the remote, or None for a branch."""
    if ref.to_branch:
        return None
    if ref.dst.startswith("refs/tags/"):
        return ref.dst.removeprefix("refs/tags/")
    src_is_tag = ref.src.startswith("refs/tags/") or (bool(ref.src) and ctx.is_tag(ref.src))
    if src_is_tag and not ref.dst.startswith("refs/"):
        return ref.dst.removeprefix("refs/tags/")
    return None


def _project_version(pyproject: str) -> str | None:
    try:
        data = tomllib.loads(pyproject)
    except tomllib.TOMLDecodeError:
        return None
    version = data.get("project", {}).get("version")
    return version if isinstance(version, str) else None


def check_release_tag(tag: str, marker: str | None, ctx: Context) -> str | None:
    """Why a release tag push is refused, or None when it is a deliberate, consistent release."""
    if marker != tag:
        return (
            f"'{tag}' is a release tag. Release tags are pushed only when the maintainer asks "
            "for that release in the current conversation. If he has, mark the command with the "
            f"tag: `{RELEASE_MARKER}={tag} git push origin {tag}` (one release tag per push)."
        )
    info = ctx.tag_info(tag)
    if info is None:
        return f"Tag '{tag}' does not exist locally; create it on the release commit first."
    if info.annotated and not NOREPLY_RE.fullmatch(info.tagger_email):
        return (
            f"Tag '{tag}' is annotated with the tagger email <{info.tagger_email}>, which would "
            "be published. Recreate it as a lightweight tag, or with a GitHub no-reply email "
            "(user.email = ID+name@users.noreply.github.com)."
        )
    if not ctx.on_main(info.commit):
        return f"Tag '{tag}' points at {info.commit[:12]}, which is not on origin/main (fetch?)."
    version = tag.removeprefix("v")
    found = _project_version(ctx.file_at(info.commit, "pyproject.toml") or "")
    if found != version:
        return f"pyproject.toml at '{tag}' has version {found!r}, not {version!r}."
    heading = re.compile(
        rf"^## \[{re.escape(version)}\] - [0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}}[ \t]*$", re.M
    )
    if not heading.search(ctx.file_at(info.commit, "CHANGELOG.md") or ""):
        return f"CHANGELOG.md at '{tag}' has no `## [{version}] - YYYY-MM-DD` heading."
    return None


def _check_push(
    args: list[str], ctx: Context, env: dict[str, str] | None = None
) -> tuple[str | None, list[GateTarget]]:
    """Refuse forbidden pushes; otherwise list the commits the pre-push gate must check."""
    if any(a in ("--all", "--mirror", "--branches") for a in args):
        return "git push --all/--mirror is not allowed; push the current branch by name.", []
    if (
        any(a == "--force" or a.startswith("--force-with-lease") for a in args)
        or "f" in _short_flags(args)
        or any(not a.startswith("-") and a.startswith("+") for a in args)
    ):
        return (
            "Force-pushing is not allowed (CONTRIBUTING.md > Branching and workflow). "
            "Merge main into the branch instead of rewriting pushed history."
        ), []
    remote, refs, flags = parse_push(args, ctx.branch)
    if flags & {"--tags", "--follow-tags"}:
        return "Push tags one at a time by name, not with --tags or --follow-tags.", []
    if any(not r.src.startswith("refs/tags/") and r.dst in PROTECTED for r in refs):
        return (
            "Pushing to main is not allowed. Push a feature branch and open a pull request "
            "(CONTRIBUTING.md > Branching and workflow)."
        ), []
    gate: list[GateTarget] = []
    marker = (env or {}).get(RELEASE_MARKER)
    for ref in refs:
        if not ref.src:
            continue  # a deletion pushes no commit
        tag = _tag_of(ref, ctx)
        if tag is None:
            src = ctx.branch if ref.src == "HEAD" and ctx.branch else ref.src
            gate.append(GateTarget(src, remote, ref.dst))
        elif tag.startswith("v"):
            problem = check_release_tag(tag, marker, ctx)
            info = ctx.tag_info(tag)
            if problem or info is None:
                return problem or f"Tag '{tag}' does not exist locally.", []
            gate.append(GateTarget(info.commit, remote, f"refs/tags/{tag}", always=True))
    return None, gate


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
    moved_head: str | None = None
    for simple in simple_commands(command):
        tokens = simple.tokens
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
                decision.block, gate = _check_push(args, ctx, simple.env)
                if gate and moved_head and not decision.block:
                    decision.block = (
                        f"Run `git push` as its own command after `git {moved_head}`, so the "
                        "pre-push checks see the commit that is actually pushed."
                    )
                decision.gate += gate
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
            if sub in _HISTORY_WRITERS:
                moved_head = sub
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


def _run(
    cmd: list[str], cwd: str, timeout: int = 100, env: dict[str, str] | None = None
) -> tuple[int, str]:
    try:
        p = subprocess.run(  # noqa: S603
            cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout, check=False, env=env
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

    def tag_info(name: str) -> TagInfo | None:
        ref = f"refs/tags/{name}"
        commit = _git(root, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}")
        if not commit:
            return None
        if _git(root, "cat-file", "-t", ref) != "tag":
            return TagInfo(commit, annotated=False)
        header = _git(root, "cat-file", "tag", ref).split("\n\n", 1)[0]
        email = re.search(r"^tagger .*?<([^>]*)>", header, re.M)
        return TagInfo(commit, annotated=True, tagger_email=email.group(1) if email else "")

    def on_main(sha: str) -> bool:
        return (
            _run(["git", "merge-base", "--is-ancestor", sha, "refs/remotes/origin/main"], root)[0]
            == 0
        )

    def file_at(sha: str, path: str) -> str | None:
        code, out = _run(["git", "show", f"{sha}:{path}"], root, timeout=20)
        return out if code == 0 else None

    return Context(
        branch=branch,
        branch_pushed=pushed,
        diff_lines=lambda: review_lines(numstat()),
        vectors_changed=lambda: vectors_changed(numstat()),
        is_tag=lambda name: bool(_git(root, "show-ref", "--verify", f"refs/tags/{name}")),
        git_alias=lambda name: _git(root, "config", "--get", f"alias.{name}") or None,
        tag_info=tag_info,
        on_main=on_main,
        file_at=file_at,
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


# --------------------------------------------------------------------------- checks

# Every check the pre-push gate needs, by name; the commit hook runs the first four.
GATE_CHECKS = ("ruff-format", "ruff-check", "spec-sync", "pytest", "mypy", "bandit")
COMMIT_CHECKS = GATE_CHECKS[:4]
TREE_RE = re.compile(r"^[0-9a-f]{40,64}$")
CHECK_TIMEOUT = 240


def _src_env(workdir: str) -> dict[str, str]:
    """Environment that imports upload_sentinel from ``workdir``, not an installed copy."""
    paths = [os.path.join(workdir, "src"), os.environ.get("PYTHONPATH", "")]
    return {**os.environ, "PYTHONPATH": os.pathsep.join(p for p in paths if p)}


def _step_command(name: str, root: str, workdir: str) -> list[str] | None:
    """The command for one check, or None when its tool is not installed."""
    py = find_python(root)
    if name in ("ruff-format", "ruff-check"):
        ruff = _tool(root, "ruff")
        sub = ["format", "--check"] if name == "ruff-format" else ["check"]
        return ruff and [*ruff, *sub, "src/", "tests/"]
    if name == "spec-sync":
        return [py, "scripts/sync_spec_data.py", "--check"]
    if name == "pytest":
        probe = [py, "-c", "import pytest, upload_sentinel"]
        if _run(probe, workdir, timeout=20, env=_src_env(workdir))[0] != 0:
            return None
        return [py, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", "-W", "error"]
    if name == "bandit":
        bandit = _tool(root, "bandit")
        return bandit and [*bandit, "-r", "src/upload_sentinel", "-ll"]  # as CI runs it
    raise ValueError(name)


def run_check(name: str, root: str, workdir: str) -> tuple[str, str]:
    """Run one check in ``workdir``: ("pass" | "fail" | "skip", output)."""
    if name == "mypy":
        return mypy_check(root, workdir)
    cmd = _step_command(name, root, workdir)
    if cmd is None:
        return "skip", ""
    rc, out = _run(cmd, workdir, timeout=CHECK_TIMEOUT, env=_src_env(workdir))
    return ("pass" if rc == 0 else "fail"), out


def _report(failures: dict[str, str], skipped: list[str], action: str) -> str | None:
    if skipped:
        print(
            f"[guard] warning: skipped (tool not installed): {', '.join(skipped)}; "
            "CI still runs them.",
            file=sys.stderr,
        )
    if not failures:
        return None
    body = "\n\n".join(f"--- {n} failed ---\n{out[-1500:]}" for n, out in failures.items())
    return f"Checks failed; fix them before {action}:\n\n{body}"


def run_precommit_checks(root: str) -> str | None:
    """Run the quick checks CI runs. Returns a failure report, or None if all passed.

    A pass is recorded in the gate cache for the tree being committed, so the pre-push gate
    does not run the same checks again."""
    tree = worktree_tree(root)
    passed: list[str] = []
    failures: dict[str, str] = {}
    skipped: list[str] = []
    for name in COMMIT_CHECKS:
        status, out = run_check(name, root, root)
        {"pass": passed, "skip": skipped}.get(status, []).append(name)
        if status == "fail":
            failures[name] = out
    report = _report(failures, skipped, "committing")
    # Only trust the result if the tree did not change while the checks ran.
    if report is None and tree and worktree_tree(root) == tree:
        cache_record(root, tree, passed)
    return report


# --------------------------------------------------------------------------- mypy baseline


def normalize_mypy(output: str) -> list[str]:
    """mypy error lines without line and column numbers, so unrelated edits do not shift them."""
    return [
        re.sub(r"^([^:\n]+):[0-9]+(?::[0-9]+)?: ", r"\1: ", line)
        for line in output.splitlines()
        if ": error:" in line
    ]


def new_mypy_errors(branch: list[str], baseline: list[str]) -> list[str]:
    """Errors in ``branch`` beyond those in ``baseline``, counting repeats."""
    return list((Counter(branch) - Counter(baseline)).elements())


def _mypy_run(mypy: list[str], workdir: str, no_site: bool) -> tuple[int, str]:
    cmd = [*mypy, "src/upload_sentinel", "--ignore-missing-imports"]
    return _run(cmd + (["--no-site-packages"] if no_site else []), workdir, timeout=CHECK_TIMEOUT)


def mypy_check(root: str, workdir: str) -> tuple[str, str]:
    """Pass when mypy finds no errors beyond those of the commit's merge base with main."""
    mypy = _tool(root, "mypy")
    if not mypy:
        return "skip", ""
    no_site = False
    rc, out = _mypy_run(mypy, workdir, no_site)
    if "prevented further checking" in out:
        # A broken third-party stub in this environment stops mypy before it reads our code.
        no_site = True
        rc, out = _mypy_run(mypy, workdir, no_site)
    if rc not in (0, 1):
        return "fail", out
    errors = normalize_mypy(out)
    if not errors:
        return "pass", out
    base = baseline_mypy(root, workdir, mypy, no_site)
    if base is None:
        return "fail", "could not compute main's mypy baseline:\n" + out
    new = new_mypy_errors(errors, base)
    return ("fail", "new mypy errors:\n" + "\n".join(new)) if new else ("pass", out)


def baseline_mypy(root: str, workdir: str, mypy: list[str], no_site: bool) -> list[str] | None:
    """mypy errors at the merge base of ``workdir``'s HEAD and origin/main (cached by tree)."""
    main_ref = (
        "origin/main" if _git(root, "rev-parse", "--verify", "--quiet", "origin/main") else "main"
    )
    base = _git(workdir, "merge-base", "HEAD", main_ref)
    tree = base and _git(root, "rev-parse", f"{base}^{{tree}}")
    if not tree or not TREE_RE.match(tree):
        return None
    cache = cache_dir(root)
    path = cache and os.path.join(cache, f"mypy-{tree}-{'nosite' if no_site else 'site'}.json")
    if path and os.path.exists(path):
        with contextlib.suppress(OSError, ValueError):
            with open(path, encoding="utf-8") as f:
                cached = json.load(f)
            if isinstance(cached, list) and all(isinstance(e, str) for e in cached):
                return cached
    try:
        with checkout(root, base, in_place=False) as base_dir:
            rc, out = _mypy_run(mypy, base_dir, no_site)
    except GateError:
        return None
    if rc not in (0, 1):
        return None
    errors = normalize_mypy(out)
    if path:
        _write_json(path, errors)
    return errors


# --------------------------------------------------------------------------- gate cache


class GateError(Exception):
    """The gate could not set up a check; the push is refused."""


def cache_dir(root: str) -> str | None:
    """``<git common dir>/upload-sentinel-gate``, shared by every worktree of the repository."""
    common = _git(root, "rev-parse", "--git-common-dir")
    if not common:
        return None
    path = os.path.join(root, common, "upload-sentinel-gate")
    with contextlib.suppress(OSError):
        os.makedirs(path, exist_ok=True)
    return path if os.path.isdir(path) else None


def _write_json(path: str, value: object) -> None:
    tmp = f"{path}.{os.getpid()}.tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(value, f)
        os.replace(tmp, path)
    except OSError:
        with contextlib.suppress(OSError):
            os.unlink(tmp)


def cache_passed(root: str, tree: str) -> set[str]:
    """Checks already recorded as passed for a tree."""
    cache = cache_dir(root)
    if not cache or not TREE_RE.match(tree):
        return set()
    try:
        with open(os.path.join(cache, tree), encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return set()
    passed = data.get("passed") if isinstance(data, dict) else None
    return {p for p in passed if p in GATE_CHECKS} if isinstance(passed, list) else set()


def cache_record(root: str, tree: str, passed: list[str]) -> None:
    cache = cache_dir(root)
    if cache and TREE_RE.match(tree) and passed:
        merged = sorted(cache_passed(root, tree) | set(passed))
        _write_json(os.path.join(cache, tree), {"passed": merged})


def worktree_tree(root: str) -> str | None:
    """The tree a commit of everything in the working tree would have (ignored files left out).

    Built in a throwaway copy of the index, so the user's staging area is never touched."""
    index = _git(root, "rev-parse", "--git-path", "index")
    tmp = tempfile.mkdtemp(prefix="upload-sentinel-index-")
    try:
        copy = os.path.join(tmp, "index")
        src = os.path.join(root, index) if index else ""
        if src and os.path.exists(src):
            shutil.copyfile(src, copy)
        env = {**os.environ, "GIT_INDEX_FILE": copy}
        if _run(["git", "add", "-A"], root, timeout=60, env=env)[0] != 0:
            return None
        code, tree = _run(["git", "write-tree"], root, timeout=30, env=env)
        return tree if code == 0 and TREE_RE.match(tree) else None
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@contextlib.contextmanager
def checkout(root: str, sha: str, in_place: bool) -> Iterator[str]:
    """A directory holding exactly commit ``sha``: ``root`` itself, or a temporary worktree."""
    if in_place:
        yield root
        return
    tmp = tempfile.mkdtemp(prefix="upload-sentinel-gate-")
    workdir = os.path.join(tmp, "tree")
    try:
        code, out = _run(["git", "worktree", "add", "--detach", "-q", workdir, sha], root, 60)
        if code != 0:
            raise GateError(f"could not check out {sha[:12]} for the pre-push checks: {out}")
        yield workdir
    finally:
        _run(["git", "worktree", "remove", "--force", workdir], root, timeout=60)
        shutil.rmtree(tmp, ignore_errors=True)
        _run(["git", "worktree", "prune"], root, timeout=30)


# --------------------------------------------------------------------------- pre-push gate


def gate_commit(root: str, sha: str) -> str | None:
    """Run the checks a commit has not passed yet. Returns a failure report or None."""
    tree = _git(root, "rev-parse", f"{sha}^{{tree}}")
    if not TREE_RE.match(tree):
        return f"Could not read commit {sha[:12]} for the pre-push checks."
    need = [c for c in GATE_CHECKS if c not in cache_passed(root, tree)]
    if not need:
        return None
    code, status = _run(["git", "status", "--porcelain"], root, timeout=30)
    clean = code == 0 and not status and _git(root, "rev-parse", "HEAD") == sha
    passed: list[str] = []
    failures: dict[str, str] = {}
    skipped: list[str] = []
    try:
        with checkout(root, sha, in_place=clean) as workdir:
            for name in need:
                result, out = run_check(name, root, workdir)
                {"pass": passed, "skip": skipped}.get(result, []).append(name)
                if result == "fail":
                    failures[name] = out
    except GateError as exc:
        return str(exc)
    cache_record(root, tree, passed)
    report = _report(failures, skipped, "pushing")
    return report and f"Pre-push gate, commit {sha[:12]}: {report}"


def run_push_gate(root: str, targets: list[GateTarget]) -> str | None:
    """Check every commit a push sends that the remote does not already have."""
    started = time.monotonic()
    shas: list[str] = []
    for t in targets:
        sha = _git(root, "rev-parse", "--verify", "--quiet", f"{t.src}^{{commit}}")
        if not sha:
            continue  # git itself refuses a source that does not exist
        tracking = f"refs/remotes/{t.remote}/{t.dst}"
        if (
            not t.always
            and _git(root, "rev-parse", "--verify", "--quiet", tracking)
            and _run(["git", "merge-base", "--is-ancestor", sha, tracking], root)[0] == 0
        ):
            continue  # nothing new to push
        if sha not in shas:
            shas.append(sha)
    for sha in shas:
        problem = gate_commit(root, sha)
        if problem:
            return problem
    if shas:
        print(f"[guard] pre-push gate passed in {time.monotonic() - started:.1f}s", file=sys.stderr)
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
        if decision.block is None and decision.gate:
            decision.block = run_push_gate(root, decision.gate)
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
