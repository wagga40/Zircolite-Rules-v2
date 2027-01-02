import json

import pytest
import yaml
from test_generation import detection, source
from test_parallel_generation import files, identifier, publish, started  # noqa: F401

import gen_ruleset
from rule_budget import sql_key
from rule_directory import LAYOUT, rule_lines, verify_directory
from rule_sources import digest
from ruleset_stats import verify_release

OTHER = detection(id=identifier(3), detection={"selection": {"Image|endswith": "\\other.exe"}, "condition": "selection"})
AWS = {"logsource": {"product": "aws"}, "detection": {"selection": {"eventName": "X"}, "condition": "selection"}}


def write(root, *documents):
    (root / "rules" / "example.yaml").write_text(yaml.safe_dump_all(documents))


def manifest(output):
    return json.loads((output / "rulesets/manifest.json").read_text())


def rules(output, name="windows.json"):
    return json.loads((output / "rulesets" / name).read_text())


def rewrite(output, name, change):
    """Change a file the way a generator with a defect would: its manifest agrees with it."""
    entries = rules(output, name)
    change(entries)
    (output / "rulesets" / name).write_bytes(rule_lines(entries))
    details = manifest(output)
    details["files"][name] = {"sha256": digest(rule_lines(entries)), "rules": len(entries)}
    (output / "rulesets/manifest.json").write_text(json.dumps(details))


def directory(output):
    return {name: raw for name, raw in files(output).items() if name.startswith("rulesets/")}


@pytest.fixture
def published(tmp_path):
    """Two sources sharing a rule, which the first one publishes, each with one of its own."""
    shared = detection()
    roots = {"one": source(tmp_path / "one", [shared, detection(id=identifier(1))]),
             "two": source(tmp_path / "two", [shared, detection(id=identifier(2), **AWS), OTHER])}
    assert not publish(tmp_path, roots)
    return tmp_path, roots, tmp_path / "published"


def test_one_file_per_family_holds_every_source(published):
    _, _, output = published
    assert {(rule["source"], rule["id"]) for rule in rules(output)} == {
        ("one", detection()["id"]), ("one", identifier(1)), ("two", identifier(3))}
    assert [rule["id"] for rule in rules(output, "cloud.json")] == [identifier(2)]
    details = manifest(output)
    assert details["layout"] == LAYOUT
    assert details["files"].keys() == {"windows.json", "cloud.json"}
    revision = details["sources"]["one"]["revision"]
    assert details["sources"]["two"]["rules"] == {"windows.json": 2, "cloud.json": 1}
    assert (details["sources"]["one"]["yields_to"], details["sources"]["two"]["yields_to"]) == ({}, {"one": revision})
    verify_release(output)


def test_each_rule_is_one_line(published):
    _, _, output = published
    lines = (output / "rulesets/windows.json").read_text().splitlines()
    assert [lines[0], lines[-1]] == ["[", "]"] and len(lines) == len(rules(output)) + 2


def test_the_release_manifest_lists_none_of_the_files(published):
    _, _, output = published
    assert "rulesets/" not in (output / "release-manifest.json").read_text()


@pytest.mark.parametrize("change", ["dropped", "edited", "gained", "none"])
def test_a_partial_run_publishes_what_a_full_run_does(published, change):
    root, roots, output = published
    shared, own = detection(), detection(id=identifier(1))
    write(roots["one"], *{"dropped": [own], "edited": [detection(title="Updated"), own], "none": [shared, own],
                          "gained": [shared, own, OTHER]}[change])
    assert not publish(root, roots)
    verify_release(output)
    partial = directory(output)
    assert not publish(root, roots, full=True)
    assert directory(output) == partial
    # The rule `two` left to `one` comes back once `one` drops it.
    assert {rule["source"] for rule in rules(output) if rule["id"] == shared["id"]} == {
        "two" if change == "dropped" else "one"}


def test_the_sigmahq_version_of_a_rule_replaces_the_others(tmp_path):
    outdated = detection(detection={"selection": {"Image|endswith": "\\old.exe"}, "condition": "selection"})
    roots = {"sigmahq": source(tmp_path / "sigmahq", [detection(), detection(id=identifier(1))]),
             "copies": source(tmp_path / "copies", [outdated, OTHER])}
    output = tmp_path / "published"
    found = lambda: {(rule["source"], rule["id"]) for rule in rules(output)}
    assert not publish(tmp_path, roots)
    assert found() == {("sigmahq", detection()["id"]), ("sigmahq", identifier(1)), ("copies", identifier(3))}
    assert "sigmahq" in manifest(output)["sources"]["copies"]["yields_to"]
    # The top level publishes both versions, as it always has.
    assert outdated["id"] in {rule["id"] for rule in json.loads((output / "rules_copies_windows_sysmon.json").read_text())}
    write(roots["sigmahq"], detection(id=identifier(1)))
    assert not publish(tmp_path, roots)
    assert ("copies", outdated["id"]) in found()


def test_a_source_published_on_its_own_rebuilds_those_that_left_rules_to_it(published):
    root, roots, output = published
    write(roots["one"], detection(id=identifier(1)))
    assert not publish(root, {"one": roots["one"]})
    assert detection()["id"] not in {rule["id"] for rule in rules(output)}
    assert not publish(root, roots)
    assert ("two", detection()["id"]) in {(rule["source"], rule["id"]) for rule in rules(output)}


def test_a_run_interrupted_before_the_directory_was_written_is_caught_up(published):
    root, roots, output = published
    before = directory(output)
    write(roots["two"], detection(id=identifier(5)))
    assert not publish(root, roots)
    after = directory(output)
    # The release has the new rules of `two`; the directory is still the old one.
    for name in {*before, *after}:
        (output / name).unlink(missing_ok=True)
    for name, raw in before.items():
        (output / name).write_bytes(raw)
    assert not publish(root, roots)
    assert directory(output) == after


def test_measured_costs_move_rules_without_converting_anything(published, started):
    root, roots, output = published
    before = directory(output)
    noisy = next(rule for rule in rules(output) if rule["id"] == identifier(3))
    costs = [{"sql": sql_key(noisy), "cost": ["noisy"]}]
    started()
    assert not publish(root, roots, costs=costs)
    assert started() == []
    # Its variant for the other profile reads other events.
    assert [rule["profiles"] for rule in rules(output) if rule["id"] == noisy["id"]] not in ([], [noisy["profiles"]])
    assert rules(output, "windows-extended.json") == [{**noisy, "cost": ["noisy"]}]
    verify_release(output)
    partial = directory(output)
    assert not publish(root, roots, costs=costs, full=True)
    assert directory(output) == partial
    assert not publish(root, roots)
    assert directory(output) == before


def test_a_failed_source_keeps_its_rules(published):
    root, roots, output = published
    before = rules(output)
    (roots["two"] / "rules" / "bad.yml").write_text("detection: [")
    assert publish(root, roots) == ["two"]
    assert rules(output) == before and manifest(output)["sources"]["two"]["status"] == "stale"
    verify_release(output)


@pytest.mark.parametrize("damage", [
    lambda path: (path / "windows.json").write_text("[]"), lambda path: (path / "windows.json").unlink(),
    lambda path: (path / "old.json").write_text("[]"), lambda path: (path / "manifest.json").unlink(),
    lambda path: (path / "manifest.json").write_text("{"), lambda path: (path / "manifest.json").write_text("{}"),
    lambda path: (path / "manifest.json").write_text(json.dumps({"layout": LAYOUT}))])
def test_a_damaged_directory_is_rebuilt_from_every_source(published, damage):
    root, roots, output = published
    before = directory(output)
    damage(output / "rulesets")
    assert not publish(root, roots)
    assert directory(output) == before


def test_one_source_cannot_rebuild_the_directory(published, capsys):
    root, roots, output = published
    (output / "rulesets/windows.json").write_text("[]")
    before = directory(output)
    assert not publish(root, {"one": roots["one"]}, full=True)
    assert directory(output) == before
    assert "rulesets/ is not updated: it also needs two" in capsys.readouterr().err


def test_a_source_that_never_converted_is_not_listed(tmp_path):
    roots = {name: source(tmp_path / name) for name in ("good", "bad")}
    (roots["bad"] / "rules" / "bad.yml").write_text("detection: [")
    assert publish(tmp_path, roots) == ["bad"]
    output = tmp_path / "published"
    assert manifest(output)["sources"].keys() == {"good"}
    verify_release(output)


def test_a_release_without_the_directory_is_valid(published):
    _, _, output = published
    for path in (output / "rulesets").iterdir():
        path.unlink()
    assert verify_directory(output, json.loads((output / "release-manifest.json").read_text())) == {}
    verify_release(output)


def test_notes_in_the_directory_are_ignored(published):
    _, _, output = published
    (output / "rulesets/README.md").write_text("Notes\n")
    (output / "rulesets/.DS_Store").write_text("")
    verify_release(output)


@pytest.mark.parametrize("change,problem", [
    (lambda entries: entries[0].update(channel=[]), "would switch off the event filter"),
    (lambda entries: entries[0].update(schema_version=3), "would switch off the event filter"),
    (lambda entries: entries[0].update(cost=["regex"]), "does not belong in"),
    (lambda entries: entries[0].update(family="linux"), "does not belong in"),
    (lambda entries: entries[0].update(source="other"), "does not belong in"),
    (lambda entries: entries[0].update(profiles=[]), "unknown profiles, costs or adaptations"),
    (lambda entries: entries[0].update(adapted="rewritten"), "unknown profiles, costs or adaptations"),
    (lambda entries: entries.append(entries[0]), "published twice")])
def test_a_file_that_breaks_a_promise_is_refused(published, change, problem):
    _, _, output = published
    rewrite(output, "windows.json", change)
    with pytest.raises(ValueError, match=problem):
        verify_release(output)


def test_the_directory_and_the_release_describe_the_same_sources(published):
    _, _, output = published
    path = output / "rulesets/manifest.json"
    details = manifest(output)
    path.write_text(json.dumps({**details, "sources": {"one": details["sources"]["one"]}}))
    with pytest.raises(ValueError, match="lacks two"):
        verify_release(output)
    details["sources"]["two"]["revision"] = "0" * 40
    path.write_text(json.dumps(details))
    with pytest.raises(ValueError, match="disagree on two"):
        verify_release(output)


def test_the_files_are_part_of_a_release_diff(published, tmp_path):
    from shutil import copytree

    from ruleset_diff import diff_releases
    root, roots, output = published
    copytree(output, tmp_path / "before")
    write(roots["one"], detection(id=identifier(1)), detection(id=identifier(4)))
    assert not publish(root, roots)
    changes = diff_releases(tmp_path / "before", output)["artifacts"]["rulesets/windows.json"]
    assert [rule["id"] for rule in changes["added"]] == [identifier(4)]


def test_the_dashboard_lists_the_files(published):
    _, _, output = published
    (output / "README.md").write_text("<!-- ruleset-stats:start -->\n<!-- ruleset-stats:end -->\n")
    gen_ruleset.update_readme_stats(output)
    dashboard = (output / "docs/dashboard.md").read_text()
    assert "4 unique rules in one file per log source family" in dashboard
    assert "| [windows.json](../rulesets/windows.json) |" in dashboard
    verify_release(output)
