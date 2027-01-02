import json
import subprocess
from hashlib import sha256

import pytest

from release_check import check_release


@pytest.fixture
def repository(tmp_path):
    def git(*args):
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args], cwd=tmp_path, check=True,
                       capture_output=True)
    def write(name, content):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(content)
    def release(**artifacts):
        for name, content in artifacts.items():
            write(name, content)
        write("release-manifest.json", json.dumps({
            "sources": {"one": {"artifacts": {name: sha256(content.encode()).hexdigest()
                                              for name, content in artifacts.items()}}}}))
        write("rulesets/windows.json", "[]")
        write("rulesets/manifest.json", json.dumps({"files": {"windows.json": {"sha256": sha256(b"[]").hexdigest()}}}))
        git("add", "-A")
    git("init", "-q")
    write("rules_old.json", "[]")
    write("gen_ruleset.py", "print()\n")
    release(**{"rules_linux.json": "[]"})
    git("commit", "-qm", "Published")
    return tmp_path, git, write, release


def test_a_release_matching_its_manifest_is_accepted(repository):
    root, git, write, release = repository
    write("docs/assets/overview-dark.svg", "<svg/>")
    write("exclusions.json", "[]")
    (root / "rules_old.json").unlink()
    release(**{"rules_linux.json": "[1]", "experimental/rules_linux_correlation.json": "[]", "licenses/one.txt": "MIT",
               "provenance/one.json": "{}"})
    assert check_release(root) == 8


@pytest.mark.parametrize("name", [".github/workflows/Update.yml", "gen_ruleset.py", "docs/maintenance.md", "rules_x.py",
                                  "sub/rules_linux.json", "pyproject.toml", "reports/x.json.sh", "rules_a.json\nx",
                                  "rulesets/README.md", "rulesets/sub/windows.json"])
def test_a_change_outside_the_published_files_is_refused(repository, name):
    root, git, write, release = repository
    write(name, "changed")
    git("add", "-A")
    with pytest.raises(ValueError, match="does not change"):
        check_release(root)


def test_only_regular_files_are_published(repository):
    root, git, write, release = repository
    (root / "rules_linux.json").chmod(0o755)
    git("add", "-A")
    with pytest.raises(ValueError, match="mode 100755"):
        check_release(root)
    (root / "rules_linux.json").unlink()
    (root / "rules_linux.json").symlink_to("/etc/hosts")
    git("add", "-A")
    with pytest.raises(ValueError, match="mode 120000"):
        check_release(root)


def test_rules_the_manifest_does_not_vouch_for_are_refused(repository):
    root, git, write, release = repository
    write("rules_linux.json", "[2]")
    git("add", "-A")
    with pytest.raises(ValueError, match="rules_linux.json is not the file"):
        check_release(root)
    release(**{"rules_linux.json": "[2]", "docs/../secret": "x"})
    with pytest.raises(ValueError, match="does not change|The manifest lists"):
        check_release(root)


def test_rulesets_are_checked_against_their_own_manifest(repository):
    root, git, write, release = repository
    def entry(content):
        return {"sha256": sha256(content.encode()).hexdigest()}
    write("rulesets/windows.json", "[1]")
    write("rulesets/linux-extended.json", "[2]")
    write("rulesets/manifest.json", json.dumps({"files": {
        "windows.json": entry("[1]"), "linux-extended.json": entry("[2]")}}))
    git("add", "-A")
    assert check_release(root) == 3
    write("rulesets/windows.json", "[3]")
    with pytest.raises(ValueError, match="rulesets/windows.json is not the file"):
        check_release(root)
    write("rulesets/windows.json", "[1]")
    write("rulesets/web.json", "[]")
    with pytest.raises(ValueError, match="different files: web.json"):
        check_release(root)
    (root / "rulesets" / "web.json").unlink()
    (root / "rulesets" / "windows.json").unlink()
    with pytest.raises(ValueError, match="different files: windows.json"):
        check_release(root)


def test_the_release_manifest_never_lists_rulesets(repository):
    """Zircolite 4.12 would install them."""
    root, git, write, release = repository
    release(**{"rulesets/windows.json": "[]"})
    with pytest.raises(ValueError, match="The manifest lists 'rulesets/windows.json'"):
        check_release(root)
