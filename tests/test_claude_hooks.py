"""Tests for the Claude Code git-workflow guard (.claude/hooks/guard.py)."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

GUARD = Path(__file__).resolve().parent.parent / ".claude" / "hooks" / "guard.py"
spec = importlib.util.spec_from_file_location("guard", GUARD)
assert spec is not None and spec.loader is not None
guard = importlib.util.module_from_spec(spec)
sys.modules["guard"] = guard
spec.loader.exec_module(guard)


def ctx(branch="fix/thing", pushed=False):
    return guard.Context(branch=branch, branch_pushed=lambda: pushed)


def blocked(command, **kw):
    return guard.decide_bash(command, ctx(**kw)).block is not None


@pytest.mark.parametrize(
    "command",
    [
        "git push origin main",
        "git push origin HEAD:main",
        "git push origin feat/x:main",
        "git push origin refs/heads/main",
        "git push origin :main",
        "git push -u origin main",
        "git push origin master",
        "git -C /tmp/x push origin main",
        "cd repo && git push origin main",
        "git push --force origin feat/x",
        "git push -f origin feat/x",
        "git push -fu origin feat/x",
        "git push --force-with-lease origin feat/x",
        "git push --force-with-lease=feat/x origin feat/x",
        "git push origin +feat/x",
        "git push --all origin",
        "git push --mirror",
        "git commit --no-verify -m x",
        "git commit -n -m x",
        "git push --no-verify origin feat/x",
    ],
)
def test_dangerous_git_commands_are_blocked(command):
    assert blocked(command)


@pytest.mark.parametrize(
    "command",
    [
        "git push",
        "git push -u origin fix/thing",
        "git push origin HEAD",
        "git push origin fix/thing:fix/thing",
        "git status",
        "git log --oneline",
        "git diff main...HEAD",
        "git fetch origin main",
        "git pull --ff-only origin main",
        "git switch main",
        "git merge main",
        "echo git push origin main",
    ],
)
def test_ordinary_git_commands_are_allowed(command):
    assert not blocked(command)


def test_push_without_a_ref_from_main_is_blocked():
    assert blocked("git push", branch="main")
    assert blocked("git push origin HEAD", branch="main")


def test_commit_on_main_is_blocked_but_not_on_a_branch():
    assert blocked('git commit -m "x"', branch="main")
    assert not blocked('git commit -m "x"')


def test_commit_message_with_flag_like_text_is_not_misread():
    assert not blocked('git commit -m "remove -n and --force flags"')


def test_rebase_only_blocked_when_branch_was_pushed():
    assert not blocked("git rebase main", pushed=False)
    assert blocked("git rebase main", pushed=True)


@pytest.mark.parametrize(
    ("command", "bad"),
    [
        ("git switch -c fix/trailing-dot", False),
        ("git switch -c feat/a1.b_c-d", False),
        ("git checkout -b docs/gitflow", False),
        ("git switch -c my-branch", True),
        ("git switch -c Fix/Thing", True),
        ("git checkout -b feature/thing", True),
        ("git checkout -b fix/", True),
        ("git switch -c fix/UPPER", True),
        ("git switch existing-branch", False),
    ],
)
def test_branch_names_are_checked_on_creation(command, bad):
    assert blocked(command) is bad


def test_leading_env_assignments_and_chains_are_parsed():
    assert blocked("FOO=1 git push origin main")
    assert blocked("git add -A && git commit -n -m x")
    assert blocked("ls | git push origin main")
    assert not blocked("git add -A && git status")


def test_unparseable_command_does_not_crash():
    assert not blocked('echo "unterminated')


def run_hook(mode, payload, cwd):
    return subprocess.run(
        [sys.executable, str(GUARD), mode],
        input=payload,
        capture_output=True,
        text=True,
        cwd=cwd,
        env={"CLAUDE_PROJECT_DIR": str(cwd), "PATH": "/usr/bin:/bin"},
        check=False,
    )


def test_hook_never_blocks_on_malformed_input(tmp_path):
    for payload in ["", "not json", "[]"]:
        assert run_hook("pre-bash", payload, tmp_path).returncode == 0


def test_hook_blocks_with_exit_code_2_and_a_message(tmp_path):
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=tmp_path, check=True)
    payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": "git push origin main"}})
    result = run_hook("pre-bash", payload, tmp_path)
    assert result.returncode == 2
    assert "main" in result.stderr
