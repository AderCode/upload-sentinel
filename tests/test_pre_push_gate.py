"""Tests for the pre-push gate in the Claude Code guard (.claude/hooks/guard.py).

The checks themselves are replaced by a recorder: these tests cover which commits the gate
checks, what it trusts from its cache and which pushes it refuses, not the test suite."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

GUARD = Path(__file__).resolve().parent.parent / ".claude" / "hooks" / "guard.py"
spec = importlib.util.spec_from_file_location("guard_gate", GUARD)
assert spec is not None and spec.loader is not None
guard = importlib.util.module_from_spec(spec)
sys.modules["guard_gate"] = guard
spec.loader.exec_module(guard)

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="the hook runs on POSIX shells")
SHA = "a" * 40
ALIASES = {"p": "push"}


def ctx(branch="fix/x", **kw):
    kw.setdefault("is_tag", lambda name: name.startswith("v") or name == "nightly")
    kw.setdefault("git_alias", ALIASES.get)
    return guard.Context(branch=branch, **kw)


def decide(command, **kw):
    return guard.decide_bash(command, ctx(**kw))


@pytest.mark.parametrize(
    "command",
    [
        "git push",
        "git push -u origin fix/x",
        "git push origin HEAD",
        "env X=1 git push",
        "git -C /some/dir push",
        "git -c push.negotiate=true push -q -u origin fix/x",
        "git p",
        "bash -c 'cd /d && git push'",
        "git push origin fix/x 2>&1 | tail -1",
        "git push -o ci.skip origin fix/x",
    ],
)
def test_every_spelling_of_a_push_reaches_the_gate(command):
    d = decide(command)
    assert d.block is None
    assert [(t.src, t.dst) for t in d.gate] == [("fix/x", "fix/x")]


def test_a_push_after_a_commit_in_the_same_command_is_refused():
    # The gate runs before the command, so it cannot see the commit that would be pushed.
    for first in ("git commit -m x", "git merge main", "git pull --ff-only"):
        assert "own command" in decide(f"{first} && git push").block
    assert decide("git switch fix/y && git push").gate[0].src == "fix/y"


def test_deletions_and_ordinary_tags_push_no_commit_to_check():
    for command in (
        "git push origin :fix/x",
        "git push --delete origin fix/x",
        "git push origin nightly",
        "git push origin refs/tags/build-1",
    ):
        d = decide(command)
        assert d.block is None and d.gate == []


def test_a_branch_made_from_a_release_tag_is_a_branch_push():
    d = decide("git push origin v0.1.0:refs/heads/release/0.1.x", branch="main")
    assert d.block is None and [t.src for t in d.gate] == ["v0.1.0"]


# --------------------------------------------------------------------------- cache and runner


def git(repo, *args):
    cmd = ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args]
    return subprocess.run(cmd, cwd=repo, check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    git(root, "init", "-q", "-b", "main")
    (root / "a.txt").write_text("one\n")
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "init")
    return root


@pytest.fixture
def checks(monkeypatch):
    """Replace every check with a recorder; ``results`` sets a check's outcome."""
    calls: list[tuple[str, str]] = []
    results: dict[str, str] = {}

    def fake(name, root, workdir):
        calls.append((name, workdir))
        return results.get(name, "pass"), f"{name} output"

    monkeypatch.setattr(guard, "run_check", fake)
    return calls, results


@posix_only
def test_a_passing_commit_is_cached_and_a_failing_one_is_not(repo, checks):
    calls, results = checks
    root, sha = str(repo), git(repo, "rev-parse", "HEAD")
    results["pytest"] = "fail"
    assert "pytest" in guard.gate_commit(root, sha)
    assert [n for n, _ in calls] == list(guard.GATE_CHECKS)
    assert all(w == root for _, w in calls)  # clean tree at HEAD: checked in place
    calls.clear()
    assert "pytest" in guard.gate_commit(root, sha)
    assert [n for n, _ in calls] == ["pytest"]  # only the failing check runs again
    results.clear()
    calls.clear()
    assert guard.gate_commit(root, sha) is None
    assert [n for n, _ in calls] == ["pytest"]
    calls.clear()
    assert guard.gate_commit(root, sha) is None
    assert calls == []  # warm cache


@posix_only
def test_a_skipped_tool_is_never_recorded_as_passed(repo, checks):
    calls, results = checks
    results["ruff-check"] = "skip"
    sha = git(repo, "rev-parse", "HEAD")
    assert guard.gate_commit(str(repo), sha) is None
    calls.clear()
    guard.gate_commit(str(repo), sha)
    assert [n for n, _ in calls] == ["ruff-check"]


@posix_only
def test_a_dirty_tree_is_not_trusted(repo, checks):
    calls, _ = checks
    sha = git(repo, "rev-parse", "HEAD")
    (repo / "a.txt").write_text("uncommitted\n")
    seen = []

    def fake(name, root, workdir):
        seen.append(Path(workdir, "a.txt").read_text())
        calls.append((name, workdir))
        return "pass", ""

    guard.run_check = fake  # restored by the checks fixture's monkeypatch
    assert guard.gate_commit(str(repo), sha) is None
    assert set(seen) == {"one\n"}  # the committed file, not the edit
    assert all(w != str(repo) for _, w in calls)
    assert (repo / "a.txt").read_text() == "uncommitted\n"
    assert len(git(repo, "worktree", "list").splitlines()) == 1  # temporary worktree removed


@posix_only
def test_a_commit_hook_pass_makes_the_push_gate_quick(repo, checks):
    calls, _ = checks
    (repo / "b.txt").write_text("two\n")
    assert guard.run_precommit_checks(str(repo)) is None
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "two")
    calls.clear()
    assert guard.gate_commit(str(repo), git(repo, "rev-parse", "HEAD")) is None
    assert [n for n, _ in calls] == ["mypy", "bandit"]  # the checks a commit does not run


@posix_only
def test_a_corrupt_cache_entry_is_ignored(repo, checks):
    calls, _ = checks
    sha = git(repo, "rev-parse", "HEAD")
    tree = git(repo, "rev-parse", "HEAD^{tree}")
    cache = Path(guard.cache_dir(str(repo)))
    for content in ("not json", json.dumps({"passed": "pytest"}), json.dumps(["pytest"])):
        (cache / tree).write_text(content)
        calls.clear()
        guard.gate_commit(str(repo), sha)
        assert len(calls) == len(guard.GATE_CHECKS)
        (cache / tree).unlink()


@posix_only
def test_commits_the_remote_already_has_are_skipped_unless_always_checked(repo, checks):
    calls, _ = checks
    sha = git(repo, "rev-parse", "HEAD")
    git(repo, "update-ref", "refs/remotes/origin/fix/x", sha)
    target = guard.GateTarget("HEAD", "origin", "fix/x")
    assert guard.run_push_gate(str(repo), [target]) is None
    assert calls == []
    release = guard.GateTarget(
        sha, "origin", "fix/x", always=True
    )  # same commit, but must be checked
    assert guard.run_push_gate(str(repo), [release]) is None
    assert len(calls) == len(guard.GATE_CHECKS)


# --------------------------------------------------------------------------- mypy baseline


def test_only_mypy_errors_beyond_the_baseline_count():
    main = "src/a.py:10: error: X  [x]\nsrc/a.py:20: error: X  [x]\nsrc/b.py:1: note: n\n"
    moved = "src/a.py:12: error: X  [x]\nsrc/a.py:30: error: X  [x]\n"
    base = guard.normalize_mypy(main)
    assert guard.new_mypy_errors(guard.normalize_mypy(moved), base) == []
    worse = moved + "src/a.py:40:5: error: X  [x]\n"
    assert guard.new_mypy_errors(guard.normalize_mypy(worse), base) == ["src/a.py: error: X  [x]"]


@pytest.fixture
def fake_mypy(monkeypatch):
    """mypy that reports the lines of ``mypy.txt`` in the directory it runs in."""
    runs: list[tuple[str, bool]] = []
    real_tool = guard._tool

    def run(mypy, workdir, no_site):
        runs.append((workdir, no_site))
        out = Path(workdir, "mypy.txt").read_text()
        if not no_site and "BROKEN-STUB" in out:
            return 2, "site-packages/x.pyi:1: error: bad\nerrors prevented further checking"
        return (1 if ": error:" in out else 0), out

    monkeypatch.setattr(guard, "_mypy_run", run)
    monkeypatch.setattr(
        guard, "_tool", lambda root, m: ["mypy"] if m == "mypy" else real_tool(root, m)
    )
    return runs


def branch_with(repo, main_errors, branch_errors):
    (repo / "mypy.txt").write_text(main_errors)
    git(repo, "commit", "-qam", "main")
    git(repo, "switch", "-qc", "fix/x")
    (repo / "mypy.txt").write_text(branch_errors)
    git(repo, "commit", "-qam", "branch")


@posix_only
def test_mypy_passes_with_mains_errors_and_fails_on_a_new_one(repo, fake_mypy):
    (repo / "mypy.txt").write_text("")
    git(repo, "add", "-A")
    old = "src/a.py:3: error: old  [x]\n"
    branch_with(repo, old, "src/a.py:9: error: old  [x]\n")
    assert guard.mypy_check(str(repo), str(repo))[0] == "pass"
    assert len(fake_mypy) == 2  # the branch, then its merge base in a temporary worktree
    (repo / "mypy.txt").write_text(old + "src/a.py:4: error: new  [y]\n")
    git(repo, "commit", "-qam", "new error")
    status, out = guard.mypy_check(str(repo), str(repo))
    assert status == "fail" and "new  [y]" in out
    assert len(fake_mypy) == 3  # the baseline came from the cache


@posix_only
def test_a_broken_environment_falls_back_without_hiding_errors(repo, fake_mypy):
    (repo / "mypy.txt").write_text("")
    git(repo, "add", "-A")
    branch_with(repo, "BROKEN-STUB\n", "BROKEN-STUB\nsrc/a.py:1: error: new  [y]\n")
    status, out = guard.mypy_check(str(repo), str(repo))
    assert status == "fail" and "new  [y]" in out
    assert [no_site for _, no_site in fake_mypy] == [False, True, True]


def test_bandit_runs_as_ci_runs_it_and_is_skipped_when_missing(monkeypatch, tmp_path):
    workflow = GUARD.parent.parent.parent / ".github" / "workflows" / "security.yml"
    monkeypatch.setattr(guard, "_tool", lambda root, m: ["bandit"] if m == "bandit" else None)
    cmd = guard._step_command("bandit", str(tmp_path), str(tmp_path))
    assert " ".join(cmd) in workflow.read_text()
    monkeypatch.setattr(guard, "_tool", lambda root, m: None)
    assert guard.run_check("bandit", str(tmp_path), str(tmp_path))[0] == "skip"


def test_bulk_tag_pushes_are_refused():
    assert decide("git push --tags").block
    assert decide("git push --follow-tags origin fix/x").block


# --------------------------------------------------------------------------- release tags

PYPROJECT = '[project]\nname = "upload-sentinel"\nversion = "0.3.1"\n'
CHANGELOG = "# Changelog\n\n## [Unreleased]\n\n## [0.3.1] - 2026-12-15\n\n- things\n"


def release_ctx(email="", files=None, on_main=True):
    files = {"pyproject.toml": PYPROJECT, "CHANGELOG.md": CHANGELOG, **(files or {})}
    info = guard.TagInfo(SHA, annotated=bool(email), tagger_email=email)
    return {
        "tag_info": lambda name: info if name == "v0.3.1" else None,
        "on_main": lambda sha: on_main and sha == SHA,
        "file_at": lambda sha, path: files.get(path) if sha == SHA else None,
    }


MARKED = "UPLOAD_SENTINEL_RELEASE_TAG=v0.3.1 git push origin v0.3.1"


@pytest.mark.parametrize(
    "command",
    [
        "git push origin v0.3.1",
        "git push origin refs/tags/v0.3.1",
        "git push origin HEAD:refs/tags/v0.3.1",
        "UPLOAD_SENTINEL_RELEASE_TAG=v0.3.0 git push origin v0.3.1",
        "UPLOAD_SENTINEL_RELEASE_TAG=v0.3.1 git push origin v0.3.1 v0.3.2",
        "export UPLOAD_SENTINEL_RELEASE_TAG=v0.3.1; git push origin v0.3.1",
    ],
)
def test_a_release_tag_without_the_matching_marker_is_refused(command):
    block = decide(command, **release_ctx()).block
    assert block and "maintainer asks" in block


def test_a_marked_consistent_release_tag_is_gated_on_its_commit():
    for command in (MARKED, "env UPLOAD_SENTINEL_RELEASE_TAG=v0.3.1 git push origin v0.3.1"):
        d = decide(command, **release_ctx())
        assert d.block is None
        assert [(t.src, t.always) for t in d.gate] == [(SHA, True)]
    noreply = "12345+someone@users.noreply.github.com"
    assert decide(MARKED, **release_ctx(email=noreply)).block is None


@pytest.mark.parametrize(
    ("kw", "expect"),
    [
        ({"email": "someone@example.com"}, "published"),
        ({"email": "x@users.noreply.github.com.evil.example"}, "published"),
        ({"on_main": False}, "origin/main"),
        ({"files": {"pyproject.toml": PYPROJECT.replace("0.3.1", "0.3.0")}}, "version"),
        ({"files": {"pyproject.toml": "not toml ["}}, "version"),
        ({"files": {"CHANGELOG.md": "## [0.3.1]\n"}}, "CHANGELOG"),
        ({"files": {"CHANGELOG.md": "## [0.3.10] - 2026-12-15\n"}}, "CHANGELOG"),
    ],
)
def test_an_inconsistent_release_tag_is_refused(kw, expect):
    assert expect in decide(MARKED, **release_ctx(**kw)).block


def test_a_marked_tag_that_does_not_exist_is_refused():
    marked = "UPLOAD_SENTINEL_RELEASE_TAG=v9.9.9 git push origin v9.9.9"
    assert "does not exist" in decide(marked, **release_ctx()).block


@posix_only
def test_the_hook_refuses_an_unmarked_release_tag(repo):
    git(repo, "tag", "v1.0.0")
    payload = json.dumps({"tool_input": {"command": "git push origin v1.0.0"}})
    result = subprocess.run(
        [sys.executable, str(GUARD), "pre-bash"],
        input=payload,
        capture_output=True,
        text=True,
        env={"CLAUDE_PROJECT_DIR": str(repo), "PATH": "/usr/bin:/bin"},
        check=False,
    )
    assert result.returncode == 2
    assert "UPLOAD_SENTINEL_RELEASE_TAG=v1.0.0" in result.stderr
