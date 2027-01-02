import json
import uuid
from copy import deepcopy

import pytest
import yaml

import gen_ruleset
from rule_conversion import artifact_rules, compile_source, merge_rulesets
from rule_sources import Document, adapt, json_bytes

SPEC = {"repository": "example/rules", "branch": "main", "directories": ["rules"],
        "adapter": "community", "profiles": ["sysmon", "generic"],
        "license": "MIT", "license_file": "LICENSE"}


def detection(**changes):
    value = {
        "title": "Example", "id": "6b575854-347f-44cc-a48b-1e4e1e62f569",
        "logsource": {"product": "windows", "category": "process_creation"},
        "detection": {"selection": {"Image|endswith": "\\evil.exe"}, "condition": "selection"},
        "level": "high",
    }
    value.update(changes)
    return value


def source(tmp_path, documents=None):
    tmp_path.mkdir(exist_ok=True)
    (tmp_path / "rules").mkdir(exist_ok=True)
    (tmp_path / "LICENSE").write_text("Test license\n")
    (tmp_path / "rules" / "example.yaml").write_text(yaml.safe_dump_all(documents or [detection()]))
    return tmp_path


def test_all_conditions_and_profile_variants_are_preserved(tmp_path):
    value = detection(detection={"a": {"Image": "a.exe"}, "b": {"Image": "b.exe"}, "condition": ["a", "b"]})
    outputs, report = compile_source("test", SPEC, source(tmp_path, [value]), [])
    assert report["status"] == "validated"
    assert len(outputs["sysmon"]["events"]) == 2
    assert len(outputs["generic"]["events"]) == 2
    merged = merge_rulesets(outputs["sysmon"]["events"], outputs["generic"]["events"])
    assert len(merged) == 4
    assert len({tuple(r["rule"]) for r in merged}) == 4


def test_unbounded_channel_is_not_discarded(tmp_path):
    rule = detection(logsource={"product": "windows"}, detection={
        "a": {"EventID": 1}, "b": {"Channel": "Security"}, "condition": "a or b"})
    outputs, report = compile_source("test", SPEC, source(tmp_path, [rule]), [])
    assert report["status"] == "validated"
    assert outputs["sysmon"]["events"][0]["channel"] == []


def test_profiles_exclude_unmapped_categories_and_wrong_platforms(tmp_path):
    rules = [detection(), detection(id=str(uuid.uuid4()), logsource={"product": "linux"}),
             detection(id=str(uuid.uuid4()), logsource={"product": "windows", "category": "file_event"})]
    outputs, report = compile_source("test", SPEC, source(tmp_path, rules), [])
    assert len(outputs["sysmon"]["events"]) == 2
    assert len(outputs["generic"]["events"]) == 1
    assert report["exclusions"]


def test_metadata_line_breaks_become_single_spaces(tmp_path):
    rule = detection(description="Detects one thing\nand  another.\n", falsepositives=["Admin\r\n  activity"])
    outputs, report = compile_source("test", SPEC, source(tmp_path, [rule]), [])
    entry = outputs["sysmon"]["events"][0]
    assert entry["description"] == "Detects one thing and  another."
    assert entry["falsepositives"] == ["Admin activity"]
    assert not report["provenance"][0]["adaptations"]


def test_mapped_categories_convert_in_both_windows_profiles(tmp_path):
    # Profile selection reads the pipelines' logsource conditions; a pipeline
    # release that reshapes them would drop rules as unmapped without an error.
    registry = detection(id=str(uuid.uuid4()), logsource={"product": "windows", "category": "registry_set"},
                         detection={"selection": {"TargetObject|endswith": "\\Run\\evil"}, "condition": "selection"})
    outputs, report = compile_source("test", SPEC, source(tmp_path, [detection(), registry]), [])
    assert report["status"] == "validated"
    assert len(outputs["sysmon"]["events"]) == len(outputs["generic"]["events"]) == 2
    generic = " ".join(query for entry in outputs["generic"]["events"] for query in entry["rule"])
    assert "EventID=4657" in generic and "ObjectName LIKE" in generic


def test_audit_registry_fields_without_a_4657_counterpart_are_a_reviewed_class(tmp_path):
    rule = detection(logsource={"product": "windows", "category": "registry_set"}, detection={
        "selection": {"EventType": "SetValue", "TargetObject|endswith": "\\Run\\evil"}, "condition": "selection"})
    exclusions = json.loads((gen_ruleset.ROOT / "exclusions.json").read_text())
    outputs, report = compile_source("test", SPEC, source(tmp_path, [rule]), exclusions)
    assert report["status"] == "validated"
    assert len(outputs["sysmon"]["events"]) == 1 and outputs["generic"]["events"] == []
    [failure] = report["failures"]
    assert (failure["stage"], failure["profile"], failure["approved"]) == ("convert", "generic", True)
    assert "no equivalent in Windows Security event 4657" in failure["error"]


def test_metadata_adapter_has_stable_id_and_preserves_original():
    data = detection(id=123, tags=["sysmon", "attack.t1003"], references="https://example.org",
                     logsource={"product": "windows", "category": ["ps_script", "ps_module"]})
    document = Document("rules/example.yaml", "abc", "0", data)
    variants = adapt(document, SPEC)
    assert data["id"] == 123
    assert len(variants) == 2
    assert variants[0].changes["tags"]["original"] == ["sysmon", "attack.t1003"]
    assert variants[0].data["references"] == ["https://example.org"]
    assert {v.data["id"] for v in variants} == {v.data["id"] for v in adapt(document, SPEC)}
    assert len({v.data["id"] for v in variants}) == 2


@pytest.mark.parametrize("original,expected", [
    ("attack.11136.001", "attack.t1136.001"),
    ("attack.1136.001", "attack.t1136.001"),
    ("attack.1562.001", "attack.t1562.001"),
    ("attack.Defense Evasion", "attack.defense_evasion"),
    ("attack.Defense.Evasion", "attack.defense_evasion"),
    ("attack.Defense-Evansion", "attack.defense_evasion"),
    ("attack.defense_evesion", "attack.defense_evasion"),
    ("attack.CommandAndControl", "attack.command_and_control"),
    ("attack.Command_and_control", "attack.command_and_control"),
    ("attack.CredentialAccess", "attack.credential_access"),
    ("ATTACK.T1059.001", "attack.t1059.001"),
    ("attack.Compiled.HTML.File", "attack.t1218.001"),
    ("attack.hidden.users", "attack.t1564.002"),
    ("attack.Exploitation for Privilege Escalation", "attack.t1068"),
    ("attack.account_discovery", "attack.t1087"),
    ("attack.TA0001", "attack.initial_access"),
    ("attack.ta0011", "attack.command_and_control"),
    ("attack.credential_dumping", "attack.t1003"),
])
def test_attack_tags_are_normalized_deduplicated_and_auditable(original, expected):
    value = detection(tags=[original, expected, "cve.2022-29072"])
    before = deepcopy(value)
    variant, = adapt(Document("rule.yml", "hash", "0", value), SPEC)
    assert variant.data["tags"] == [expected, "cve.2022-29072"]
    assert variant.changes["tags"] == {"original": value["tags"], "adapted": variant.data["tags"]}
    assert value == before
    assert adapt(variant, SPEC)[0].data == variant.data


def test_ambiguous_tactic_is_removed_with_provenance_without_losing_technique():
    value = detection(tags=["attack.privilege_execution", "attack.t1543.003"])
    variant, = adapt(Document("rule.yml", "hash", "0", value), SPEC)
    assert variant.data["tags"] == ["attack.t1543.003"]
    assert variant.changes["tags"]["original"] == value["tags"]


def test_valid_tag_forms_and_other_namespaces_are_preserved():
    tags = ["attack.defense-evasion", "attack.defense_evasion", "attack.ds0005",
            "attack.g0001", "attack.s0001", "attack.m0001", "attack.a0001", "custom.SomeValue"]
    variant, = adapt(Document("rule.yml", "hash", "0", detection(tags=tags)), SPEC)
    assert variant.data["tags"] == tags


@pytest.mark.parametrize("tag", ["attack.12345.001", "attack.Unknown Tactic", "attack.t123.1", "attack.ta0005"])
def test_unknown_malformed_tags_fail_source_validation(tmp_path, tag):
    _, report = compile_source("test", SPEC, source(tmp_path, [detection(tags=[tag])]), [])
    assert report["status"] == "failed"
    assert report["failures"][0]["stage"] == "validate"
    assert "Malformed ATT&CK tag" in report["failures"][0]["error"]


def test_excluded_templates_do_not_fail_tag_validation(tmp_path):
    template = detection(id=str(uuid.uuid4()), tags=["attack.", "attack.t"], detection={
        "s": {"Image": "%administration_hosts%"}, "condition": "s"})
    spec = dict(SPEC, repository="mdecrevoisier/SIGMA-detection-rules")
    _, report = compile_source("test", spec, source(tmp_path, [detection(), template]), [])
    assert report["status"] == "validated"
    assert any("requires organization values" in item["reason"] for item in report["exclusions"])


def test_exact_official_overlap_only_and_full_rulesets(tmp_path):
    outputs, _ = compile_source("test", SPEC, source(tmp_path), [])
    official = deepcopy(outputs)
    official["sysmon"]["events"][0]["rule"] = ["SELECT * FROM logs WHERE 0"]
    artifacts, overlap = artifact_rules("test", outputs, official)
    assert overlap["generic/events"] == 1
    assert "rules_test_windows_sysmon.json" in artifacts
    assert "rules_test_windows_generic.json" not in artifacts
    assert all(name.startswith("rules_test_") for name in artifacts)
    assert not any(name.endswith(("_high.json", "_medium.json")) for name in artifacts)
    assert all(rule["level"] == "high" for rules in artifacts.values() for rule in rules)


def test_hash_bound_exclusions_do_not_hide_changed_errors(tmp_path):
    root = source(tmp_path)
    broken = root / "rules" / "broken.yml"
    broken.write_text("title: Broken\ndetection: [\n")
    _, report = compile_source("test", SPEC, root, [])
    assert report["status"] == "failed"
    exclusions = [{**f, "source": "test", "reason": "Reviewed invalid YAML"} for f in report["failures"]]
    _, report = compile_source("test", SPEC, root, exclusions)
    assert report["status"] == "validated"
    # An unrelated edit that only moves the error's line fails as reviewed.
    broken.write_text("# upstream changed\n" + broken.read_text())
    _, report = compile_source("test", SPEC, root, exclusions)
    failure, = report["failures"]
    assert report["status"] == "validated" and failure["drifted"]
    assert failure["error"] != exclusions[0]["error"]
    broken.write_text("title: Broken\ndetection: *undefined\n")
    _, report = compile_source("test", SPEC, root, exclusions)
    assert report["status"] == "failed"


def test_a_moved_condition_error_fails_as_reviewed(tmp_path):
    value = detection(id=str(uuid.uuid4()), detection={"a": {"Image": "a.exe"}, "condition": "a and ("})
    _, report = compile_source("test", SPEC, source(tmp_path, [detection(), value]), [])
    exclusions = [{**{k: v for k, v in f.items() if k != "approved"}, "source": "test", "reason": "Reviewed"}
                  for f in report["failures"]]
    assert any("(at char" in record["error"] for record in exclusions)
    value["detection"]["condition"] = "a  and ("
    _, report = compile_source("test", SPEC, source(tmp_path, [detection(), value]), exclusions)
    assert report["status"] == "validated"
    assert len(report["failures"]) == 2 and all(failure["drifted"] for failure in report["failures"])


def test_reproducible_corpus_output(tmp_path):
    root = source(tmp_path)
    first = compile_source("test", SPEC, root, [])
    second = compile_source("test", SPEC, root, [])
    assert json_bytes(first) == json_bytes(second)


def test_failed_source_retains_previous_success_while_other_source_updates(tmp_path):
    roots = {name: source(tmp_path / name) for name in ("good", "bad")}
    registry = {name: SPEC for name in roots}
    output = tmp_path / "published"
    assert not gen_ruleset.generate(registry, list(roots), output, tmp_path / "cache", [], roots)
    before = (output / "rules_bad_windows_sysmon.json").read_bytes()
    previous = json.loads((output / "release-manifest.json").read_text())["sources"]["bad"]
    (roots["bad"] / "rules" / "bad.yml").write_text("detection: [")
    (roots["good"] / "rules" / "example.yaml").write_text(yaml.safe_dump(detection(title="Updated")))
    assert gen_ruleset.generate(registry, list(roots), output, tmp_path / "cache", [], roots) == ["bad"]
    assert (output / "rules_bad_windows_sysmon.json").read_bytes() == before
    manifest = json.loads((output / "release-manifest.json").read_text())
    assert manifest["sources"]["bad"]["status"] == "stale"
    assert manifest["sources"]["bad"]["revision"] == previous["revision"]
    assert manifest["sources"]["good"]["status"] == "current"
    assert json.loads((output / "rules_good_windows_sysmon.json").read_text())[0]["title"] == "Updated"


def test_fetch_failure_and_empty_source_cannot_publish(tmp_path, monkeypatch):
    def fail(*args, **kwargs):
        raise TimeoutError("Source unavailable")
    monkeypatch.setattr(gen_ruleset, "fetch_source", fail)
    assert gen_ruleset.generate({"test": SPEC}, ["test"], tmp_path, tmp_path / "cache", []) == ["test"]
    assert not list(tmp_path.glob("rules_*.json"))
    empty = source(tmp_path / "empty")
    (empty / "rules" / "example.yaml").unlink()
    assert gen_ruleset.generate({"test": SPEC}, ["test"], tmp_path, tmp_path / "cache", [], {"test": empty}) == ["test"]


def test_a_fetch_failure_keeps_every_published_file_and_report(tmp_path, monkeypatch):
    roots = {name: source(tmp_path / name) for name in ("one", "two")}
    registry = {name: SPEC for name in roots}
    output = tmp_path / "published"
    assert not gen_ruleset.generate(registry, list(roots), output, tmp_path / "cache", [], roots)
    def files():
        # The manifests and the bundle's lineage record each source's status, which does change.
        return {name: path.read_bytes() for path in output.rglob("*.json") if (name := str(
            path.relative_to(output))) not in ("release-manifest.json", "provenance/windows_all.json", "rulesets/manifest.json")}
    published = files()
    assert "reports/one.json" in published
    def fail(*args, **kwargs):
        raise RuntimeError("git ls-remote failed for example/rules: rate limited")
    monkeypatch.setattr(gen_ruleset, "fetch_source", fail)
    monkeypatch.setattr(gen_ruleset, "resolve_revision", fail)
    # Every source fails before a revision is known, as when GitHub refuses them all.
    assert gen_ruleset.generate(registry, list(roots), output, tmp_path / "cache", []) == ["one", "two"]
    assert files() == published
    sources = json.loads((output / "release-manifest.json").read_text())["sources"]
    assert {details["status"] for details in sources.values()} == {"stale"}
    assert sources["one"]["failed_revision"] is None


def test_audit_never_promotes_and_does_not_change_manifest(tmp_path):
    root = source(tmp_path / "source")
    output = tmp_path / "output"
    assert not gen_ruleset.generate({"test": SPEC}, ["test"], output, tmp_path / "cache", [], {"test": root}, audit=True)
    assert not list(output.glob("rules_*.json"))
    assert not (output / "release-manifest.json").exists()
    assert (output / "reports" / "test.json").exists()


def test_promotion_rolls_back_files_on_error(tmp_path, monkeypatch):
    (tmp_path / "first.json").write_bytes(b"old")
    real_replace = gen_ruleset.os.replace
    def fail_once(src, dst):
        if str(dst).endswith("second.json"):
            raise OSError("Simulated disk failure")
        return real_replace(src, dst)
    monkeypatch.setattr(gen_ruleset.os, "replace", fail_once)
    with pytest.raises(OSError):
        gen_ruleset.promote(tmp_path, {"first.json": b"new", "second.json": b"new"}, ["first.json"])
    assert (tmp_path / "first.json").read_bytes() == b"old"
    assert not (tmp_path / "second.json").exists()


def test_changed_sql_fails_validation_before_release(tmp_path, monkeypatch):
    from rule_conversion import sqliteBackend
    original = sqliteBackend.convert_rule
    def invalid(self, *args, **kwargs):
        entries = original(self, *args, **kwargs)
        entries[0]["rule"] = ["SELECT FROM logs"]
        return entries
    monkeypatch.setattr(sqliteBackend, "convert_rule", invalid)
    _, report = compile_source("test", SPEC, source(tmp_path), [])
    assert report["status"] == "failed"
    assert all(f["stage"] == "validate" for f in report["failures"])


def test_release_hash_gate_rejects_changed_artifact(tmp_path):
    root = source(tmp_path / "source")
    output = tmp_path / "published"
    gen_ruleset.generate({"test": SPEC}, ["test"], output, tmp_path / "cache", [], {"test": root})
    gen_ruleset.verify_release(output)
    (output / "rules_test_windows_sysmon.json").write_text("[]")
    with pytest.raises(ValueError, match="hash mismatch"):
        gen_ruleset.verify_release(output)


def test_full_rulesets_preserve_every_severity(tmp_path):
    from rule_conversion import LEVELS
    docs = [detection(id=str(uuid.uuid4()), level=level) for level in LEVELS]
    outputs, report = compile_source("test", SPEC, source(tmp_path, docs), [])
    assert report["status"] == "validated"
    artifacts, _ = artifact_rules("test", outputs, {})
    assert len(artifacts) == 3
    assert all({rule["level"] for rule in rules} == set(LEVELS) for rules in artifacts.values())


@pytest.mark.parametrize("product", ["Windows", "WINDOWS", "Linux", ["Windows", "LINUX"]])
def test_product_capitalization_is_normalized_with_provenance(tmp_path, product):
    spec = dict(SPEC, profiles=["sysmon", "linux"])
    value = detection(logsource={"product": product})
    outputs, report = compile_source("test", spec, source(tmp_path, [value]), [])
    assert report["status"] == "validated"
    expected = {p.lower() for p in product} if isinstance(product, list) else {product.lower()}
    for profile, platform in (("sysmon", "windows"), ("linux", "linux")):
        assert bool(outputs[profile]["events"]) == (platform in expected)
    assert all(p["adaptations"]["logsource"]["original"]["product"] == product for p in report["provenance"])
    assert value["logsource"]["product"] == product


def test_product_normalization_does_not_change_official_or_unknown_products():
    for spec, product in ((dict(SPEC, adapter="sigmahq"), "Windows"), (SPEC, "CustomOS")):
        value = detection(logsource={"product": product})
        assert adapt(Document("rule.yml", "hash", "0", value), spec)[0].data["logsource"]["product"] == product


@pytest.mark.parametrize("action", ["correlation", "global", "reset", "repeat"])
def test_unsupported_actions_are_reviewable_failures(tmp_path, action):
    action_doc = {"action": action, "title": "Legacy content"}
    root = source(tmp_path, [detection(), action_doc])
    _, report = compile_source("test", SPEC, root, [])
    assert report["status"] == "failed"
    assert report["ignored"] == []
    failure, = report["failures"]
    assert (failure["stage"], failure["document"], failure["profile"]) == ("discovery", "1", "*")
    assert failure["error"] == f"Unsupported Sigma collection action: {action!r}"
    exclusion = {**failure, "source": "test", "reason": "Reviewed unsupported collection action"}
    _, report = compile_source("test", SPEC, root, [exclusion])
    assert report["status"] == "validated"
    # A collection action shapes its sibling documents, which publish, so an
    # edit to it needs review even when it fails the same way.
    (root / "rules" / "example.yaml").write_text(yaml.safe_dump_all([detection(), dict(action_doc, title="Changed")]))
    _, report = compile_source("test", SPEC, root, [exclusion])
    assert report["status"] == "failed"


@pytest.mark.parametrize("recorded", [False, True])
def test_retired_variants_are_removed_only_after_success(tmp_path, recorded):
    from rule_sources import digest
    root = source(tmp_path / "source")
    output = tmp_path / "published"
    registry = {"test": SPEC}
    args = (registry, ["test"], output, tmp_path / "cache", [])
    assert not gen_ruleset.generate(*args, {"test": root})
    retired = "rules_test_windows_generic_high.json"
    data = (output / "rules_test_windows_generic.json").read_bytes()
    (output / retired).write_bytes(data)
    experimental = output / "experimental" / "rules_test_windows_merged_correlation_medium.json"
    experimental.parent.mkdir(exist_ok=True)
    experimental.write_text("[]")
    unrelated = output / "notes_high.json"
    unrelated.write_text("keep me")
    if recorded:
        path = output / "release-manifest.json"
        manifest = json.loads(path.read_text())
        details = manifest["sources"]["test"]
        details["artifacts"][retired] = digest(data)
        details["rule_counts"][retired] = 1
        gen_ruleset.write_json(path, manifest)
    broken = root / "rules" / "broken.yaml"
    broken.write_text("detection: [")
    assert gen_ruleset.generate(*args, {"test": root}) == ["test"]
    assert (output / retired).read_bytes() == data
    assert experimental.exists()
    broken.unlink()
    assert not gen_ruleset.generate(*args, {"test": root}, audit=True)
    assert (output / retired).exists() and experimental.exists()
    assert not gen_ruleset.generate(*args, {"test": root})
    assert not (output / retired).exists() and not experimental.exists()
    assert unrelated.read_text() == "keep me"
    manifest = json.loads((output / "release-manifest.json").read_text())
    assert retired not in manifest["sources"]["test"]["artifacts"]
    assert retired not in manifest["sources"]["test"]["rule_counts"]
    gen_ruleset.verify_release(output)


def test_retirement_is_rolled_back_on_promotion_error(tmp_path, monkeypatch):
    root = source(tmp_path / "source")
    output = tmp_path / "published"
    args = ({"test": SPEC}, ["test"], output, tmp_path / "cache", [], {"test": root})
    assert not gen_ruleset.generate(*args)
    retired = output / "rules_test_windows_generic_high.json"
    retired.write_bytes(b"old variant")
    original = gen_ruleset.os.replace
    def fail(src, dst):
        if str(dst).endswith("rules_test_windows_sysmon.json"):
            raise OSError("Simulated promotion failure")
        return original(src, dst)
    monkeypatch.setattr(gen_ruleset.os, "replace", fail)
    assert gen_ruleset.generate(*args) == ["test"]
    assert retired.read_bytes() == b"old variant"
    assert json.loads((output / "release-manifest.json").read_text())["sources"]["test"]["status"] == "stale"


def test_revisions_from_manifest_pins_published_sources(tmp_path, monkeypatch):
    pinned, other = "a" * 40, "b" * 40
    registry = tmp_path / "sources.json"
    registry.write_text(json.dumps({name: SPEC for name in ("pinned", "local", "unpublished")}))
    manifest = tmp_path / "release-manifest.json"
    manifest.write_text(json.dumps({"sources": {
        "pinned": {"revision": pinned}, "local": {"revision": "local-sha256:" + "c" * 64},
        "removed": {"revision": other}}}))
    calls = []
    monkeypatch.setattr(gen_ruleset, "generate", lambda *args, **options: calls.append(args) or [])
    def run(*extra):
        monkeypatch.setattr(gen_ruleset.sys, "argv", ["gen_ruleset.py", "--registry", str(registry),
                                                      "--revisions-from", str(manifest), *extra])
        assert gen_ruleset.main() == 0
        _, selected, *_, roots, revisions, _ = calls.pop()
        return selected, roots, revisions
    assert run() == (["pinned"], {}, {"pinned": pinned})
    assert run("--revision", f"pinned={other}") == (["pinned"], {}, {"pinned": other})
    assert run("--source-root", f"pinned={tmp_path}") == (["pinned"], {"pinned": str(tmp_path)}, {})
    assert run("--sources", "unpublished") == (["unpublished"], {}, {"pinned": pinned})


def test_duplicate_origin_does_not_depend_on_reference_order(tmp_path, monkeypatch):
    from sigma.collection import SigmaCollection
    root = source(tmp_path)
    (root / "rules" / "z_copy.yml").write_text(yaml.safe_dump(detection(title="Copy")))
    expected, _ = compile_source("test", SPEC, root, [])
    original = SigmaCollection.resolve_rule_references
    def other_order(self):
        # Idempotent: pySigma may resolve the same collection more than once.
        original(self)
        self.rules.sort(key=lambda rule: rule.title)
    monkeypatch.setattr(SigmaCollection, "resolve_rule_references", other_order)
    outputs, _ = compile_source("test", SPEC, root, [])
    assert outputs == expected
    assert [rule["filename"] for rule in outputs["sysmon"]["events"]] == ["rules/example.yaml"]


def test_regex_rules_convert_for_every_profile(tmp_path):
    rule = detection(detection={"s": {"CommandLine|re": "evil.*\\.exe"}, "condition": "s"})
    outputs, report = compile_source("test", SPEC, source(tmp_path, [rule]), [])
    assert report["status"] == "validated"
    assert all("REGEXP" in outputs[profile]["events"][0]["rule"][0] for profile in SPEC["profiles"])


def test_regex_rejected_by_re2_is_a_reviewable_parse_failure(tmp_path):
    rule = detection(id=str(uuid.uuid4()), detection={"s": {"CommandLine|re": "(?<!good)evil"}, "condition": "s"})
    root = source(tmp_path, [detection(), rule])
    _, report = compile_source("test", SPEC, root, [])
    failure, = report["failures"]
    assert (report["status"], failure["stage"], failure["profile"]) == ("failed", "parse", "*")
    _, report = compile_source("test", SPEC, root, [{**failure, "source": "test", "reason": "Reviewed lookbehind"}])
    assert report["status"] == "validated"


def test_keyword_rules_are_left_out_of_the_top_level_by_policy(tmp_path):
    rule = detection(id=str(uuid.uuid4()), detection={"keywords": ["mimikatz"], "condition": "keywords"})
    outputs, report = compile_source("test", SPEC, source(tmp_path, [detection(), rule]), [])
    assert report["status"] == "validated" and not report["failures"]
    assert [(item["profile"], item["reason"]) for item in report["exclusions"]] == [
        (profile, "keyword search: published in rulesets/ only") for profile in ("sysmon", "generic")]
    assert all(entry["schema_version"] == 2 and entry["id"] != rule["id"] for kinds in outputs.values()
               for entries in kinds.values() for entry in entries)


def test_conversion_never_loads_attack_or_d3fend_data(tmp_path, monkeypatch):
    from sigma.data import mitre_attack, mitre_d3fend
    def offline():
        raise AssertionError("Conversion must not fetch ATT&CK or D3FEND data")
    monkeypatch.setattr(mitre_attack, "_load_mitre_attack_data", offline)
    monkeypatch.setattr(mitre_d3fend, "_load_mitre_d3fend_data", offline)
    rule = detection(tags=["attack.execution", "attack.t1059.001", "cve.2024-1234"])
    _, report = compile_source("test", SPEC, source(tmp_path, [rule]), [])
    assert report["status"] == "validated"


def test_every_entry_records_its_source_and_license(tmp_path):
    from test_sql_execution import definitions
    root = source(tmp_path, [detection(), *definitions()])
    outputs, report = compile_source("test", SPEC, root, [])
    assert report["status"] == "validated"
    entries = [entry for kinds in outputs.values() for rules in kinds.values() for entry in rules]
    assert {entry["result_type"] for entry in entries} == {"event", "correlation"}
    assert {(entry["source"], entry["license"]) for entry in entries} == {("test", "MIT")}


def test_attribution_does_not_hide_official_duplicates(tmp_path):
    outputs, _ = compile_source("community", SPEC, source(tmp_path / "community"), [])
    official, _ = compile_source("sigmahq", dict(SPEC, license="DRL-1.1"), source(tmp_path / "official"), [])
    artifacts, overlap = artifact_rules("community", outputs, official)
    assert artifacts == {} and overlap["sysmon/events"] == 1


def test_cache_pruning_keeps_published_and_failed_revisions(tmp_path):
    published, failed, old = "a" * 40, "b" * 40, "c" * 40
    for name in (f"one/{published}", f"one/{old}", f"two/{failed}", "two/not-a-revision"):
        (tmp_path / name).mkdir(parents=True)
    manifest = {"sources": {"one": {"revision": published}, "two": {"failed_revision": failed}}}
    assert gen_ruleset.prune_cache(tmp_path, manifest) == [f"one/{old}"]
    assert sorted(p.relative_to(tmp_path).as_posix() for p in tmp_path.glob("*/*")) == [
        f"one/{published}", f"two/{failed}", "two/not-a-revision"]


def test_registry_patterns_skip_non_rule_yaml_visibly(tmp_path):
    root = source(tmp_path)
    (root / "rules" / "ci").mkdir()
    (root / "rules" / "ci" / "workflow.yml").write_text("on: [push\n")
    (root / "rules" / "pack" / "playbook" / "nested").mkdir(parents=True)
    (root / "rules" / "pack" / "playbook" / "nested" / "steps.yaml").write_text("detection: [\n")
    assert compile_source("test", SPEC, root, [])[1]["status"] == "failed"
    spec = dict(SPEC, exclude=["rules/ci/**", "*/*/playbook/**"])
    outputs, report = compile_source("test", spec, root, [])
    assert report["status"] == "validated" and len(outputs["sysmon"]["events"]) == 1
    assert sorted((item["path"], item["reason"]) for item in report["ignored"]) == [
        ("rules/ci/workflow.yml", "excluded by source configuration"),
        ("rules/pack/playbook/nested/steps.yaml", "excluded by source configuration")]


def test_failed_sources_exit_distinctly_from_a_crash(tmp_path, monkeypatch):
    registry = tmp_path / "sources.json"
    registry.write_text(json.dumps({"test": SPEC}))
    monkeypatch.setattr(gen_ruleset.sys, "argv", ["gen_ruleset.py", "--registry", str(registry)])
    monkeypatch.setattr(gen_ruleset, "generate", lambda *args, **options: ["test"])
    # An uncaught exception exits 1, so CI can tell retained sources from a crash.
    assert gen_ruleset.main() == gen_ruleset.SOURCES_FAILED == 3
    monkeypatch.setattr(gen_ruleset, "generate", lambda *args, **options: [])
    assert gen_ruleset.main() == 0


def test_a_message_less_exception_still_records_an_error(tmp_path, monkeypatch):
    def fail(*args, **kwargs):
        raise AssertionError
    monkeypatch.setattr(gen_ruleset, "start_source", fail)
    root = source(tmp_path / "source")
    assert gen_ruleset.generate({"test": SPEC}, ["test"], tmp_path / "out", tmp_path / "cache", [],
                                {"test": root}) == ["test"]
    manifest = json.loads((tmp_path / "out" / "release-manifest.json").read_text())
    assert manifest["sources"]["test"]["error"] == "AssertionError"


def test_a_later_error_replaces_an_earlier_attempts_report(tmp_path, monkeypatch):
    root = source(tmp_path / "source")
    (root / "rules" / "broken.yml").write_text("detection: [")
    output = tmp_path / "published"
    args = ({"test": SPEC}, ["test"], output, tmp_path / "cache")
    assert gen_ruleset.generate(*args, [], {"test": root}) == ["test"]
    failures = json.loads((output / "reports" / "test.json").read_text())["failures"]
    reviewed = [{**failure, "source": "test", "reason": "Reviewed"} for failure in failures]
    def fail(*args):
        raise OSError("Disk full")
    monkeypatch.setattr(gen_ruleset, "promote", fail)
    # Same revision, now validated, then a promotion error: the report must not
    # keep showing the earlier attempt's failures.
    assert gen_ruleset.generate(*args, reviewed, {"test": root}) == ["test"]
    report = json.loads((output / "reports" / "test.json").read_text())
    assert report["error"] == "Disk full" and "failures" not in report


def test_re_pinning_a_drifted_record_publishes_identical_provenance(tmp_path):
    root = source(tmp_path / "source")
    (root / "rules" / "broken.yml").write_text("detection: [")
    output = tmp_path / "published"
    args = ({"test": SPEC}, ["test"], output, tmp_path / "cache")
    assert gen_ruleset.generate(*args, [], {"test": root}) == ["test"]
    failures = json.loads((output / "reports" / "test.json").read_text())["failures"]
    reviewed = [{**failure, "source": "test", "reason": "Reviewed"} for failure in failures]
    assert not gen_ruleset.generate(*args, [{**item, "sha256": "0" * 64} for item in reviewed], {"test": root})
    assert json.loads((output / "reports" / "test.json").read_text())["failures"][0]["drifted"]
    drifted = (output / "provenance" / "test.json").read_bytes()
    assert not gen_ruleset.generate(*args, reviewed, {"test": root})
    assert (output / "provenance" / "test.json").read_bytes() == drifted

