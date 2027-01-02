"""Conversion in parts and in worker processes, and keeping sources that would not change."""

import ast
import json
import os
import uuid
from concurrent.futures import BrokenExecutor

import pytest
import yaml

import gen_ruleset
import rule_conversion
import rule_sources
from rule_conversion import chunks, compile_source, start_source
from rule_sources import Document, json_bytes, parse_yaml

from test_generation import SPEC, detection, source


def identifier(number):
    return str(uuid.UUID(int=number))


def correlation(rules, **changes):
    return {"title": "Correlated", "id": identifier(900), "level": "high", **changes,
            "correlation": {"type": "event_count", "rules": rules, "group-by": ["User"], "generate": True,
                            "timespan": "5m", "condition": {"gte": 3}}}


def corpus(tmp_path):
    """Rules in several files with every kind of record a report lists."""
    root = source(tmp_path, [
        correlation([identifier(7), "last_rule"]),
        *(detection(id=identifier(n), title=f"Rule {n}") for n in range(1, 8)),
        # Converted in the first part, with its correlation, but later in the source than rule 1.
        detection(id=identifier(1), title="Same ID and SQL as rule 1", name="linked_copy"),
        correlation(["linked_copy"], id=identifier(902)),
        correlation(["broken_rule"], id=identifier(903)),
        detection(id=identifier(20), logsource={"product": "macos"}),
        detection(id=identifier(21), status="deprecated"),
        detection(id=identifier(22), detection={"a": {"Image": "a.exe"}, "condition": "a and ("}),
        detection(id=identifier(23), logsource=["not", "a", "mapping"]),
        detection(id=identifier(24), detection="not a mapping"),
        detection(id=identifier(25), detection={"a": {"EventID": 99}, "condition": "a"}),
        correlation(["nowhere"], id=identifier(901)),
        detection(id=identifier(26), name="broken_rule", detection="not a mapping"),
    ])
    (root / "rules" / "a-broken.yml").write_text("title: Broken\ndetection: [\n")
    (root / "rules" / "z-last.yml").write_text(yaml.safe_dump(detection(id=identifier(30), name="last_rule")))
    return root


def results(root, monkeypatch, size, pool=None):
    monkeypatch.setattr(rule_conversion, "CHUNK", size)
    monkeypatch.setattr(rule_sources, "FILES", size)
    return json_bytes(compile_source("test", SPEC, root, [], pool))


def test_the_size_of_the_parts_changes_nothing(tmp_path, monkeypatch):
    root = corpus(tmp_path)
    whole = results(root, monkeypatch, 1000)
    report = json.loads(whole)[1]
    assert {failure["stage"] for failure in report["failures"]} == {"yaml", "adapt", "parse", "references", "convert"}
    assert report["profiles"]["sysmon"]["correlations"] == 2
    assert any("can never match" in exclusion["reason"] for exclusion in report["exclusions"])
    assert [item["title"] for item in json.loads(whole)[0]["sysmon"]["events"]].count("Rule 1") == 1
    for size in (1, 2, 5):
        assert results(root, monkeypatch, size) == whole


def test_worker_processes_change_nothing(tmp_path, monkeypatch):
    root = corpus(tmp_path)
    alone = results(root, monkeypatch, 3)
    with gen_ruleset.worker_pool(2) as pool:
        assert results(root, monkeypatch, 3, pool) == alone


@pytest.mark.parametrize("reference, target", [
    (identifier(5), {"id": identifier(5)}),
    ("a_name", {"name": "a_name"}),
    ("two words", {"name": "two\nwords"}),
    (identifier(5), {"id": identifier(5).upper()}),
])
def test_correlations_stay_with_the_rules_they_name(monkeypatch, reference, target):
    monkeypatch.setattr(rule_conversion, "CHUNK", 1)
    rules = [detection(id=identifier(n)) for n in range(1, 4)] + [{**detection(id=identifier(4)), **target}]
    documents = list(enumerate(Document("a.yml", "0" * 64, str(n), data)
                               for n, data in enumerate([correlation([reference]), *rules])))
    parts = [[position for position, _ in part] for part in chunks(documents)]
    assert parts == [[0, 4], [1], [2], [3]]


def test_correlations_stay_with_the_rules_their_condition_names(monkeypatch):
    monkeypatch.setattr(rule_conversion, "CHUNK", 1)
    extended = {"title": "Extended", "id": identifier(900),
                "correlation": {"type": "temporal", "timespan": "5m", "condition": "(first and not second)"}}
    documents = list(enumerate(Document("a.yml", "0" * 64, str(n), data) for n, data in enumerate(
        [detection(id=identifier(n), name=name) for n, name in enumerate(["first", "other", "second"], 1)] + [extended])))
    assert [[position for position, _ in part] for part in chunks(documents)] == [[0, 2, 3], [1]]


def test_yaml_errors_keep_the_wording_reviewed_exclusions_record():
    for raw in (b"a: [\n", b"a: *undefined\n", b"a: b: c\n", b"\ttab: 1\n", b"a: 'open\n"):
        with pytest.raises(yaml.YAMLError) as expected:
            list(yaml.safe_load_all(raw))
        with pytest.raises(yaml.YAMLError) as error:
            parse_yaml(raw)
        assert str(error.value) == str(expected.value)


class Unpicklable(Exception):
    def __init__(self, first, second):
        super().__init__(f"{first} and {second}")


def fail(*args):
    raise Unpicklable("one", "two")


def die(*args):
    os._exit(1)


def test_an_error_in_a_worker_fails_its_source_only(tmp_path):
    with gen_ruleset.worker_pool(2) as pool:
        with pytest.raises(RuntimeError, match="one and two"):
            rule_sources.later(pool, fail)()
        assert rule_sources.later(pool, len, "still working")() == 13


def publish(tmp_path, roots, **options):
    return gen_ruleset.generate({name: SPEC for name in roots}, list(roots), tmp_path / "published",
                                tmp_path / "cache", options.pop("exclusions", []), roots, **options)


def files(output):
    return {str(path.relative_to(output)): path.read_bytes() for path in output.rglob("*") if path.is_file()}


def test_a_dead_worker_stops_the_run_and_keeps_the_release(tmp_path, monkeypatch):
    roots = {name: source(tmp_path / name) for name in ("one", "two")}
    assert not publish(tmp_path, roots)
    before = files(tmp_path / "published")
    monkeypatch.setattr(rule_conversion, "convert_chunk", die)
    # Blaming every source would open an issue for rules that have nothing wrong.
    with pytest.raises(BrokenExecutor):
        publish(tmp_path, roots, jobs=2, full=True)
    assert files(tmp_path / "published") == before


def test_a_failing_source_leaves_the_others_alone_with_workers(tmp_path):
    roots = {name: source(tmp_path / name) for name in ("good", "bad")}
    assert not publish(tmp_path, roots, jobs=2)
    (roots["bad"] / "rules" / "bad.yml").write_text("detection: [")
    (roots["good"] / "rules" / "example.yaml").write_text(yaml.safe_dump(detection(title="Updated")))
    assert publish(tmp_path, roots, jobs=2) == ["bad"]
    output = tmp_path / "published"
    assert json.loads((output / "rules_good_windows_sysmon.json").read_text())[0]["title"] == "Updated"
    assert json.loads((output / "rules_bad_windows_sysmon.json").read_text())[0]["title"] == "Example"


@pytest.fixture
def started(monkeypatch):
    """The sources converted since the last look."""
    names = []
    def spy(source, *args):
        names.append(source)
        return start_source(source, *args)
    monkeypatch.setattr(gen_ruleset, "start_source", spy)
    def read():
        seen = sorted(names)
        names.clear()
        return seen
    return read


def test_unchanged_sources_are_kept(tmp_path, started):
    roots = {name: source(tmp_path / name) for name in ("one", "two")}
    assert not publish(tmp_path, roots)
    before = files(tmp_path / "published")
    assert started() == ["one", "two"]
    assert not publish(tmp_path, roots)
    assert started() == [] and files(tmp_path / "published") == before
    (roots["two"] / "rules" / "example.yaml").write_text(yaml.safe_dump(detection(title="Updated")))
    assert not publish(tmp_path, roots)
    assert started() == ["two"]


def test_full_and_audit_runs_convert_everything(tmp_path, started):
    roots = {"one": source(tmp_path / "one")}
    for options in ({}, {"full": True}, {"audit": True}):
        assert not publish(tmp_path, roots, **options)
        assert started() == ["one"]


def test_anything_a_source_depends_on_converts_it_again(tmp_path, monkeypatch, started):
    roots = {"one": source(tmp_path / "one")}
    output = tmp_path / "published"
    publish(tmp_path, roots)
    started()
    record = {"source": "one", "path": "x", "document": "0", "sha256": "0" * 64, "stage": "yaml", "profile": "*",
              "error": "x", "reason": "Reviewed"}
    publish(tmp_path, roots, exclusions=[record])
    assert started() == ["one"]
    (output / "rules_one_windows_sysmon.json").write_text("[]")
    publish(tmp_path, roots, exclusions=[record])
    assert started() == ["one"]
    (output / "reports" / "one.json").unlink()
    publish(tmp_path, roots, exclusions=[record])
    assert started() == ["one"]
    manifest = json.loads((output / "release-manifest.json").read_text())
    manifest["sources"]["one"]["status"] = "stale"
    (output / "release-manifest.json").write_bytes(json_bytes(manifest))
    publish(tmp_path, roots, exclusions=[record])
    assert started() == ["one"]
    for changed in ("python", "sqlite", "packages", "generator"):
        monkeypatch.setattr(gen_ruleset, "environment", lambda changed=changed: {changed: "other"})
        publish(tmp_path, roots, exclusions=[record])
        assert started() == ["one"]
    publish(tmp_path, roots, exclusions=[record])
    assert started() == []


def test_new_official_rules_rebuild_every_source(tmp_path, started):
    roots = {"sigmahq": source(tmp_path / "sigmahq"),
             "one": source(tmp_path / "one", [detection(id=identifier(1))])}
    publish(tmp_path, roots)
    assert started() == ["one", "sigmahq"]
    publish(tmp_path, roots)
    assert started() == []
    (roots["sigmahq"] / "rules" / "example.yaml").write_text(yaml.safe_dump(detection(id=identifier(1))))
    publish(tmp_path, roots)
    assert started() == ["one", "sigmahq"]
    # Its only rule is an official one now.
    assert not (tmp_path / "published" / "rules_one_windows_sysmon.json").exists()


def test_official_rules_published_on_their_own_rebuild_the_other_sources(tmp_path, started):
    roots = {"sigmahq": source(tmp_path / "sigmahq"),
             "one": source(tmp_path / "one", [detection(id=identifier(1))])}
    publish(tmp_path, roots)
    (roots["sigmahq"] / "rules" / "example.yaml").write_text(yaml.safe_dump(detection(title="Updated")))
    publish(tmp_path, {"sigmahq": roots["sigmahq"]})
    started()
    publish(tmp_path, {"one": roots["one"]})
    assert started() == ["one"]
    publish(tmp_path, {"one": roots["one"]})
    assert started() == []


def test_an_unchanged_source_is_not_downloaded(tmp_path, monkeypatch):
    root, head = source(tmp_path / "one"), ["a" * 40]
    downloads = []
    def fetch(spec, cache, revision=None):
        downloads.append(revision)
        return root, revision or head[0]
    monkeypatch.setattr(gen_ruleset, "fetch_source", fetch)
    monkeypatch.setattr(gen_ruleset, "resolve_revision", lambda repository, branch: head[0])
    def run():
        return gen_ruleset.generate({"one": SPEC}, ["one"], tmp_path / "published", tmp_path / "cache", [])
    assert not run() and downloads == [None]
    assert not run() and downloads == [None]
    head[0] = "b" * 40
    # The revision compared is the revision fetched.
    assert not run() and downloads == [None, "b" * 40]


def test_a_revision_that_cannot_be_read_is_a_fetch_failure(tmp_path, monkeypatch):
    root = source(tmp_path / "one")
    monkeypatch.setattr(gen_ruleset, "fetch_source", lambda *args: (root, "a" * 40))
    def run():
        return gen_ruleset.generate({"one": SPEC}, ["one"], tmp_path / "published", tmp_path / "cache", [])
    assert not run()
    def refuse(*args):
        raise RuntimeError("git ls-remote failed")
    monkeypatch.setattr(gen_ruleset, "resolve_revision", refuse)
    monkeypatch.setattr(gen_ruleset, "fetch_source", refuse)
    assert run() == ["one"]
    details = json.loads((tmp_path / "published" / "release-manifest.json").read_text())["sources"]["one"]
    assert details["status"] == "stale" and details["revision"] == "a" * 40


def test_a_change_to_any_module_that_converts_rules_rebuilds_them():
    found, pending = set(), ["rule_conversion.py"]
    while pending:
        name = pending.pop()
        found.add(name)
        imports = {f"{node.module}.py" for node in ast.walk(ast.parse((gen_ruleset.ROOT / name).read_text()))
                   if isinstance(node, ast.ImportFrom)}
        pending += [module for module in imports - found if (gen_ruleset.ROOT / module).exists()]
    assert "rule_recovery.py" in found and found <= set(gen_ruleset.GENERATOR)
