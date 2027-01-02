"""The script that opens pull requests with write permissions, run against a local origin and a stand-in for gh."""

import os
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / ".github/scripts/propose.sh"
BOT = "41898282+github-actions[bot]@users.noreply.github.com"
GH = """#!/usr/bin/env bash
echo "$*" >> "$STATE/calls"
case "$1 $2" in
  "pr list") case "$*" in *"--state all"*) cat "$STATE/bodies" ;; *) cat "$STATE/number" ;; esac ;;
  "pr create" | "pr edit") cat "${@: -1}" >> "$STATE/bodies" ;;
  "api "*) cat "$STATE/authors" ;;
esac
"""


@pytest.fixture
def checkout(tmp_path):
    state, work = tmp_path / "state", tmp_path / "work"
    (tmp_path / "bin").mkdir()
    state.mkdir()
    for name in ("calls", "bodies", "number", "authors"):
        (state / name).write_text("")
    (tmp_path / "bin/gh").write_text(GH)
    (tmp_path / "bin/gh").chmod(0o755)
    environment = {**os.environ, "PATH": f"{tmp_path / 'bin'}:{os.environ['PATH']}", "STATE": str(state),
                   "GITHUB_REPOSITORY": "owner/rules", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}
    def git(*args, cwd=work):
        return subprocess.run(["git", *args], cwd=cwd, env=environment, check=True, capture_output=True, text=True).stdout
    git("init", "-q", "--bare", "-b", "main", "origin.git", cwd=tmp_path)
    git("init", "-q", "-b", "main", "work", cwd=tmp_path)
    (work / "costs.json").write_text("[]\n")
    (work / "other.txt").write_text("other\n")
    git("add", "-A")
    git("-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "First")
    git("remote", "add", "origin", str(tmp_path / "origin.git"))
    git("push", "-q", "origin", "main")
    def propose(content, marker):
        git("switch", "-q", "main")
        (work / "costs.json").write_text(content)
        (tmp_path / "body.md").write_text("Body\n")
        (state / "calls").write_text("")
        result = subprocess.run([SCRIPT, "costs/measured", "Update costs", marker, tmp_path / "body.md", "costs.json"],
                                cwd=work, env=environment, capture_output=True, text=True)
        assert result.returncode == 0, result.stderr
        calls = [" ".join(call.split()[:2]) for call in (state / "calls").read_text().splitlines()]
        git("checkout", "-q", "--", ".")
        return calls, result.stdout
    return propose, git, state, work


def proposed(git):
    return git("show", "origin/costs/measured:costs.json"), git("log", "-1", "--format=%ae %s", "origin/costs/measured")


def test_a_proposal_is_one_commit_on_its_own_branch(checkout):
    propose, git, state, work = checkout
    (work / "other.txt").write_text("changed, but not proposed\n")
    calls, _ = propose("[1]\n", "m: 1")
    assert calls == ["pr list", "pr list", "pr create", "workflow run"]
    assert proposed(git) == ("[1]\n", f"{BOT} Update costs\n")
    assert git("show", "--name-only", "--format=", "origin/costs/measured").split() == ["costs.json"]
    assert git("show", "origin/main:costs.json") == "[]\n"
    assert (state / "bodies").read_text() == "Body\n\n<!-- m: 1 -->\n"


def test_a_newer_proposal_updates_the_open_pull_request(checkout):
    propose, git, state, _ = checkout
    propose("[1]\n", "m: 1")
    (state / "number").write_text("7\n")
    (state / "authors").write_text(BOT + "\n")
    calls, _ = propose("[2]\n", "m: 2")
    assert calls == ["pr list", "api repos/owner/rules/compare/main...costs/measured", "pr list", "pr edit", "workflow run"]
    assert proposed(git)[0] == "[2]\n"


def test_nothing_is_proposed_twice(checkout):
    propose, git, state, _ = checkout
    propose("[1]\n", "m: 1")
    # Long enough that gh is still writing when the marker is found.
    (state / "bodies").write_text((state / "bodies").read_text() + "x\n" * 200_000)
    calls, output = propose("[1]\n", "m: 1")
    assert calls == ["pr list"] and "Already proposed: m: 1" in output


def test_a_branch_people_committed_to_is_left_alone(checkout):
    propose, git, state, _ = checkout
    propose("[1]\n", "m: 1")
    (state / "authors").write_text(f"{BOT}\nperson@example.com\n")
    calls, output = propose("[2]\n", "m: 2")
    assert calls[-1].startswith("api") and "has commits by people" in output
    assert proposed(git)[0] == "[1]\n"
