"""Check a staged release before the publish job commits it.

Standard library only: the job that can push runs this with the runner's own
Python, and never the packages that generated the rules. It accepts changes to
published files only, and rulesets only as their manifests record them.
"""

import json
import re
import subprocess
import sys
from hashlib import sha256
from pathlib import Path

PUBLISHED = re.compile(
    r"(?:experimental/)?rules_[a-z0-9_]+\.json|licenses/[a-z0-9_]+\.txt|(?:provenance|reports)/[a-z0-9_]+\.json"
    r"|docs/assets/[a-z]+-(?:light|dark)\.svg|release-manifest\.json|exclusions\.json|README\.md|docs/dashboard\.md")
# The release manifest never lists these: Zircolite 4.12 and older install what it lists.
RULESETS = re.compile(r"rulesets/[a-z]+(?:-extended)?\.json")
# A regular file, or no file once deleted: never a link, a program or a submodule.
MODES = {"100644", "000000"}


def staged(root):
    """The staged changes, as (path, new mode)."""
    output = subprocess.run(["git", "diff", "--cached", "--raw", "--no-renames", "-z", "HEAD"],
                            cwd=root, capture_output=True, check=True, text=True).stdout
    fields = output.split("\0")[:-1]
    return [(path, details.split(" ")[1]) for details, path in zip(fields[::2], fields[1::2], strict=True)]


def check_release(root):
    """The number of staged files; ValueError for anything a release does not contain."""
    changes = staged(root)
    for path, mode in changes:
        if not (PUBLISHED.fullmatch(path) or RULESETS.fullmatch(path)) or mode not in MODES:
            raise ValueError(f"A release does not change {path!r} (mode {mode})")
    manifest = json.loads((root / "release-manifest.json").read_bytes())
    for name, details in [*manifest["sources"].items(), *manifest.get("aggregates", {}).items()]:
        for path, expected in details.get("artifacts", {}).items():
            if not PUBLISHED.fullmatch(path):
                raise ValueError(f"The manifest lists {path!r} for {name}")
            if sha256((root / path).read_bytes()).hexdigest() != expected:
                raise ValueError(f"{path} is not the file the manifest lists for {name}")
    listed = json.loads((root / "rulesets/manifest.json").read_bytes())["files"]
    if unlisted := {path.name for path in (root / "rulesets").glob("*.json")} ^ {"manifest.json", *listed}:
        raise ValueError(f"rulesets/ and its manifest list different files: {', '.join(sorted(unlisted))}")
    for name, details in listed.items():
        if sha256((root / "rulesets" / name).read_bytes()).hexdigest() != details["sha256"]:
            raise ValueError(f"rulesets/{name} is not the file its manifest lists")
    return len(changes)


if __name__ == "__main__":
    try:
        print(f"{check_release(Path.cwd())} files to publish")
    except (OSError, ValueError, KeyError) as exc:
        sys.exit(f"Release refused: {exc}")
