"""How the Claude Code guard (.claude/hooks/guard.py) reads shell command lines.

The guard is a convenience gate, not a security boundary, but the obvious spellings of a git
command (extra spaces, wrappers, aliases, ``sh -c``) must be judged like the plain one."""

from __future__ import annotations

import importlib.util
import sys
import time
from pathlib import Path

import pytest

GUARD = Path(__file__).resolve().parent.parent / ".claude" / "hooks" / "guard.py"
spec = importlib.util.spec_from_file_location("guard_parsing", GUARD)
assert spec is not None and spec.loader is not None
guard = importlib.util.module_from_spec(spec)
sys.modules["guard_parsing"] = guard
spec.loader.exec_module(guard)

ALIASES = {"p": "push", "sp": "!git push origin HEAD", "lg": "log --oneline", "pm": "p origin main"}


def blocked(command, branch="fix/x"):
    ctx = guard.Context(branch=branch, git_alias=ALIASES.get)
    return guard.decide_bash(command, ctx).block


@pytest.mark.parametrize(
    "command",
    [
        "git  push origin main",
        "git\tpush origin main",
        "command git push origin main",
        "env X=1 git push origin main",
        "env -u HOME X=1 git push origin main",
        "/usr/bin/git push origin main",
        "timeout 60 git push origin main",
        "nice -n 5 nohup git push origin main",
        "sudo git push origin main",
        "git -c push.negotiate=true push origin main",
        "git --git-dir=.git push origin main",
        "git p origin main",
        "git pm",
        "git -c alias.q=push q origin main",
        "bash -c 'cd /d && git push origin main'",
        'sh -c "git push origin main"',
        "(git push origin main)",
        "echo $(git push origin main)",
        "echo `ls`; git push origin main",
        "git push origin main 2>&1 | tail -1",
        "git push origin main > /tmp/log",
        "git commit -m 'a; b' && git push origin main",
    ],
)
def test_spellings_of_a_push_to_main_are_all_refused(command):
    assert blocked(command)


@pytest.mark.parametrize(
    "command",
    [
        "git push origin fix/x 2>&1 | tail -1",
        "git commit -m 'git push origin main; rm -rf x' && ls",
        "echo 'git push origin main'",
        "git lg",
        "bash -c 'git status'",
        "git push origin fix/x > out.txt",
    ],
)
def test_data_that_looks_like_a_push_is_not_a_push(command):
    assert blocked(command) is None


def test_a_shell_alias_that_pushes_is_refused():
    assert "alias" in blocked("git sp")


def test_the_redirection_target_is_not_read_as_a_refspec():
    # "main" here is a file name, not the branch pushed
    assert blocked("git push origin fix/x > main") is None


def test_aliases_do_not_loop_forever():
    ctx = guard.Context(branch="fix/x", git_alias={"a": "b", "b": "a"}.get)
    assert guard.decide_bash("git a", ctx).block is None


def test_parsing_a_long_hostile_command_is_linear():
    def cost(n):
        command = " && ".join(["env A=1 command git -c x=y push origin 'a b' 2>&1"] * n)
        ctx = guard.Context(branch="fix/x")
        started = time.perf_counter()
        guard.decide_bash(command, ctx)
        return time.perf_counter() - started

    small, large = cost(400), cost(800)
    assert large < small * 4 + 0.05
