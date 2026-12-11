"""Tests for the Claude Code workflow guard (.claude/hooks/guard.py)."""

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


def ctx(branch="fix/thing", pushed=False, lines=0):
    return guard.Context(branch=branch, branch_pushed=lambda: pushed, diff_lines=lambda: lines)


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


def test_commit_on_main_is_blocked_and_on_a_branch_runs_checks():
    assert blocked('git commit -m "x"', branch="main")
    d = guard.decide_bash('git commit -m "x"', ctx())
    assert d.block is None and d.run_checks


def test_commit_message_with_flag_like_text_is_not_misread():
    d = guard.decide_bash('git commit -m "remove -n and --force flags"', ctx())
    assert d.block is None and d.run_checks


def test_nobody_commits_or_opens_a_pr_from_a_release_branch():
    # release/X.Y.x are long-lived targets: work happens on fix/ branches that merge into them.
    assert blocked('git commit -m "x"', branch="release/0.1.x")
    assert blocked("gh pr create --title t", branch="release/0.1.x")
    assert blocked("git switch release/0.1.x && git commit -m x", branch="fix/x")
    assert not blocked("git switch -c fix/backport && git commit -m x", branch="release/0.1.x")


def test_a_release_branch_can_be_created_from_a_tag_and_pushed():
    # Intent: the maintainer must be able to create release/X.Y.x with a push. Blocking pushes to
    # release/* wholesale would make that impossible; the server-side ruleset guards the branch.
    assert not blocked("git push origin v0.1.0:refs/heads/release/0.1.x", branch="main")
    assert not blocked("git push -u origin release/0.1.x", branch="fix/x")
    assert blocked("git push origin fix/x:main", branch="fix/x")  # main stays protected


def test_branch_switches_within_a_command_chain_are_followed():
    assert blocked("git switch main && git commit -m x")
    assert blocked("git checkout main && git push")
    assert not blocked("git switch -c fix/x && git commit -m x", branch="main")
    assert not blocked("git switch fix/y && git push", branch="main")
    assert not blocked("git checkout main -- README.md && git commit -m x")


def test_heredoc_bodies_are_data_not_commands():
    script = "python3 - <<'EOF'\nrun('git push origin main')\ngit commit -m x\nEOF"
    assert not blocked(script, branch="main")
    assert not blocked("cat <<EOF\ngit push --force\nEOF\nls", branch="main")
    # a real command after the heredoc is still checked
    assert blocked("cat <<'EOF'\nhello\nEOF\ngit push origin main")
    # and a command before it
    assert blocked("git push origin main <<'EOF'\nbody\nEOF")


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
        # patch branches for older releases: release/MAJOR.MINOR.x
        ("git switch -c release/0.1.x", False),
        ("git checkout -b release/12.34.x v0.1.0", False),
        ("git switch -c release/0.1", True),
        ("git switch -c release/0.1.y", True),
        ("git switch -c release/0.1.x-extra", True),
        ("git switch -c Release/0.1.x", True),
        ("git switch -c release/latest", True),
    ],
)
def test_branch_names_are_checked_on_creation(command, bad):
    assert blocked(command) is bad


def test_pr_create_checks_branch_name_and_size():
    assert blocked("gh pr create --title x", branch="main")
    assert blocked("gh pr create --title x", branch="my-branch")
    assert not blocked("gh pr create --title x", lines=300)
    assert blocked("gh pr create --title x", lines=501)
    assert not blocked("gh pr create --title x", lines=500)


def test_pr_create_warns_between_warn_and_block_thresholds():
    d = guard.decide_bash("gh pr create --title x", ctx(lines=350))
    assert d.block is None and d.notes
    assert not guard.decide_bash("gh pr create --title x", ctx(lines=100)).notes


def test_other_gh_commands_are_untouched():
    assert not blocked("gh pr view 3", branch="main", lines=9999)
    assert not blocked("gh pr merge 3 --merge", branch="main", lines=9999)


def test_leading_env_assignments_and_chains_are_parsed():
    assert blocked("FOO=1 git push origin main")
    assert blocked("git add -A && git commit -n -m x")
    assert blocked("ls | git push origin main")
    assert not blocked("git add -A && git status")


def test_unparseable_command_does_not_crash():
    assert not blocked('echo "unterminated')


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("src/upload_sentinel/core.py", []),
        ("src/upload_sentinel/validators/filename.py", ["spec-reminder"]),
        ("src/upload_sentinel/policy.py", ["spec-reminder"]),
        ("tests/test_core.py", []),
        ("spec/data/signatures.json", []),
        ("spec/SPEC.md", ["regen-reminder"]),
        ("scripts/gen_vectors.py", ["regen-reminder"]),
        ("README.md", []),
    ],
)
def test_edit_follow_up_actions(path, expected):
    actions = guard.relevant_for_edit(path, "/repo")
    assert [a for a in actions if a != "lint"] == (
        [*expected] if path != "spec/data/signatures.json" else ["sync"]
    )
    assert ("lint" in actions) == (path.endswith(".py"))


def test_absolute_paths_are_made_relative():
    assert "sync" in guard.relevant_for_edit("/repo/spec/data/rules.json", "/repo")


@pytest.mark.skipif(sys.platform == "win32", reason="the hook parses POSIX shell commands")
def test_workdir_follows_cd_and_git_dash_c_only_into_own_worktrees(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.com"]
    subprocess.run([*git, "init", "-q", "-b", "main"], cwd=repo, check=True)
    subprocess.run([*git, "commit", "-q", "--allow-empty", "-m", "init"], cwd=repo, check=True)
    wt = tmp_path / "wt"
    subprocess.run([*git, "worktree", "add", "-q", "-b", "fix/x", str(wt)], cwd=repo, check=True)
    foreign = tmp_path / "foreign"
    foreign.mkdir()
    root = str(repo)
    wt_real = str(wt.resolve())
    assert guard.detect_workdir(f"cd {wt} && git status", root) == wt_real
    assert guard.detect_workdir(f"git -C {wt} commit -m x", root) == wt_real
    assert guard.detect_workdir(f"cd {repo} && ls", root) == str(repo.resolve())
    # a directory that is not this project's worktree is never trusted
    assert guard.detect_workdir(f"cd {foreign} && git commit -m x", root) == root
    assert guard.detect_workdir("cd /does/not/exist && ls", root) == root
    assert guard.detect_workdir("git status", root) == root
    assert guard.detect_workdir("python3 - <<'EOF'\ncd " + str(wt) + "\nEOF", root) == root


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


def test_review_lines_leave_out_generated_files_and_vector_json():
    numstat = "\n".join(
        [
            "120\t10\tsrc/upload_sentinel/validators/content.py",
            "900\t0\tspec/vectors/content_csv.json",
            "-\t-\tspec/vectors/files/zip_multi_dot_ok.zip",
            "40\t2\tsrc/upload_sentinel/_data/rules.json",
            "55\t0\tscripts/gen_vectors.py",  # the cases are written here, so they count
            "12\t3\tspec/data/rules.json",
        ]
    )
    assert guard.review_lines(numstat) == 120 + 10 + 55 + 12 + 3
    assert guard.vectors_changed(numstat)
    assert not guard.vectors_changed("5\t1\tREADME.md")


def test_a_pr_that_changes_vectors_is_reminded_to_include_the_summary():
    c = guard.Context(branch="fix/thing", diff_lines=lambda: 100, vectors_changed=lambda: True)
    notes = guard.decide_bash("gh pr create --title x", c).notes
    assert any("review_vectors.py" in n for n in notes)
    plain = guard.Context(branch="fix/thing", diff_lines=lambda: 100)
    assert not guard.decide_bash("gh pr create --title x", plain).notes
