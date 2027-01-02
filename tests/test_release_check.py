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
                                  "sub/rules_linux.json", "pyproject.toml", "reports/x.json.sh", "rules_a.json\nx"])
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
