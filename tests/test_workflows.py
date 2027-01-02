"""The workflow guards that keep publishing on main and write access away from new packages."""

import json
import re
import tomllib
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def workflow(name):
    return yaml.safe_load((ROOT / ".github" / "workflows" / name).read_text())


def runs(job):
    return "\n".join(step.get("run", "") for step in job["steps"])


def writers(jobs):
    return {name for name, job in jobs.items() if "write" in job.get("permissions", {}).values()}


def test_only_main_publishes_and_the_release_carries_exclusions():
    jobs = workflow("Update.yml")["jobs"]
    for name in ("generate", "publish"):
        assert "github.ref == 'refs/heads/main'" in jobs[name]["if"]
        assert "github.event_name != 'pull_request'" in jobs[name]["if"]
    assert re.search(r"git add -- [^\n]*\bexclusions\.json", runs(jobs["generate"]))


def test_the_job_that_publishes_runs_no_third_party_code():
    jobs = workflow("Update.yml")["jobs"]
    assert writers(jobs) == {"publish"}
    publish = jobs["publish"]
    # Tests run beside the generation, so nothing is published before both succeed.
    assert set(publish["needs"]) == {"verify", "generate"}
    script = runs(publish)
    assert not re.search(r"\b(pdm|pip|uv)\b", script)
    assert re.findall(r"\S+\.py\b(?! exited)", script) == ["release_check.py"]
    assert script.index("git apply") < script.index("python3 -I release_check.py") < script.index("git commit")
    actions = {step["uses"].split("@")[0] for step in publish["steps"] if "uses" in step}
    assert actions == {"actions/checkout", "actions/download-artifact"}


def test_the_release_check_accepts_every_path_the_release_stages():
    from release_check import PUBLISHED
    staged = re.search(r"git add -- ([^\n]*)", runs(workflow("Update.yml")["jobs"]["generate"]))[1]
    tracked = json.loads((ROOT / "release-manifest.json").read_text())
    names = {name for group in ("sources", "aggregates") for details in tracked[group].values()
             for name in details["artifacts"]}
    names |= {f"reports/{source}.json" for source in tracked["sources"]}
    names |= {path.relative_to(ROOT).as_posix() for path in (ROOT / "docs" / "assets").iterdir()}
    names |= {path for path in staged.replace("'", "").split() if not path.endswith("/") and "*" not in path}
    assert len(names) > 100 and all(PUBLISHED.fullmatch(name) for name in names)


def test_new_packages_never_run_with_write_access():
    jobs = workflow("dependency-canary.yml")["jobs"]
    assert writers(jobs) == {"report", "upgrade-pr"}
    assert jobs["report"]["permissions"] == {"issues": "write"}
    assert jobs["canary"]["permissions"] == {"contents": "read"}
    script = runs(jobs["upgrade-pr"])
    assert not re.search(r"\bpdm\s+(run|sync|install|lock|update|add)\b", script)
    assert re.findall(r"\S+\.py", script) == ["dependency_upgrade.py"]
    assert "python3 -I dependency_upgrade.py" in script
    assert "refs/heads/main" in jobs["upgrade-pr"]["if"]


def test_measured_costs_are_proposed_without_running_zircolite_or_its_packages():
    jobs = workflow("rule-cost.yml")["jobs"]
    assert writers(jobs) == {"propose"}
    assert jobs["measure"]["permissions"] == {"contents": "read"}
    propose = jobs["propose"]
    assert "refs/heads/main" in propose["if"]
    assert re.findall(r"\S+\.py", runs(propose)) == ["rule_budget.py"] and "python3 -I rule_budget.py" in runs(propose)
    assert {step["uses"].split("@")[0] for step in propose["steps"] if "uses" in step} == {
        "actions/checkout", "actions/download-artifact"}
    checkouts = [step["with"] for step in jobs["measure"]["steps"] if step.get("uses", "").startswith("actions/checkout@")]
    assert all(step["persist-credentials"] is False for step in checkouts)
    assert re.fullmatch(r"[0-9a-f]{40}", workflow("rule-cost.yml")["env"]["ZIRCOLITE_REF"])
    # Every downloaded log is pinned by its hash.
    assert len(re.findall(r"^[0-9a-f]{64} \S+\.tgz \S+$", runs(jobs["measure"]), re.M)) == 3


def test_proposals_share_a_script_that_runs_nothing_it_proposes():
    script = (ROOT / ".github/scripts/propose.sh").read_text()
    assert not re.search(r"\b(python3?|pdm|pip|uv|bash|sh|source|eval)\b(?!\n# )", script.partition("set -euo")[2])
    for name, job in (("dependency-canary.yml", "upgrade-pr"), ("rule-cost.yml", "propose")):
        assert ".github/scripts/propose.sh" in runs(workflow(name)["jobs"][job])


def test_every_pdm_shortcut_runs_a_file_that_exists():
    scripts = tomllib.loads((ROOT / "pyproject.toml").read_text())["tool"]["pdm"]["scripts"]
    for name, script in scripts.items():
        if "composite" in script:
            assert set(script["composite"]) <= scripts.keys(), name
            continue
        files = re.findall(r"\S+\.py", script["cmd"])
        assert all((ROOT / path).exists() for path in files), name


def test_pages_deploys_main_after_each_publish_with_least_privilege():
    pages = workflow("pages.yml")
    on = pages[True]  # PyYAML reads the `on` key as True
    assert on["workflow_run"] == {"workflows": [workflow("Update.yml")["name"]],
                                  "types": ["completed"], "branches": ["main"]}
    assert on["push"]["branches"] == ["main"]
    assert {"README.md", "docs/**", "index.html", "site.js", "_sidebar.md",
            "experimental/README.md", "licenses/README.md"} <= set(on["push"]["paths"])
    assert pages["permissions"] == {}
    jobs = pages["jobs"]
    assert jobs["build"]["permissions"] == {"contents": "read"}
    assert jobs["deploy"]["permissions"] == {"pages": "write", "id-token": "write"}
    assert "github.event.workflow_run.event != 'pull_request'" in jobs["build"]["if"]
    uses = [step["uses"] for job in jobs.values() for step in job["steps"] if "uses" in step]
    assert uses and all(re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", use) for use in uses)
