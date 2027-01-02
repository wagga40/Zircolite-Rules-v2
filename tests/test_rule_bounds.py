import json

import pytest
from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection

import gen_ruleset
from rule_bounds import NEVER, rule_bounds
from rule_bundles import WINDOWS_ALL
from rule_conversion import compile_source
from ruleset_stats import family_counts, read_release
from test_generation import SPEC, detection, source


def bounds(condition, **selections):
    """Bounds of a rule after conversion, which is when compile_source reads them."""
    rule = SigmaCollection.from_dicts([detection(
        logsource={"product": "windows"}, detection={**selections, "condition": condition})]).rules[0]
    sqliteBackend().convert_rule(rule, "zircolite")
    [found] = rule_bounds(rule)
    return found


def test_and_intersects_and_or_unions():
    assert bounds("a and b", a={"Channel": "Security"}, b={"EventID": [4624, 4625]}) == {
        "channel": {"security"}, "eventid": {4624, 4625}}
    assert bounds("a and b", a={"EventID": [1, 2]}, b={"EventID": [2, 3]}) == {"eventid": {2}}
    assert bounds("a or b", a={"Channel": "A", "EventID": 1}, b={"Channel": "B"}) == {"channel": {"a", "b"}}


@pytest.mark.parametrize("first,second", [
    ({"EventID": 1}, {"EventID": 4688}),
    ({"EventID": [1, 2]}, {"EventID": ["3", 4]}),
    ({"Channel": "Security"}, {"Channel": "System"}),
])
def test_contradictory_values_never_match(first, second):
    assert bounds("a and b", a=first, b=second) is NEVER


@pytest.mark.parametrize("first,second", [
    ({"Channel": "Security"}, {"Channel": "SECURITY"}),
    ({"EventID": 4688}, {"EventID": "4688"}),
    # A wildcard, another operator or another field may still hold.
    ({"Channel": "Security"}, {"Channel|contains": "Sys"}),
    ({"EventID": 1}, {"EventID|gte": 5}),
    ({"EventID": 1}, {"EventCode": 2}),
    # SQLite may compare numeric-looking channels by value.
    ({"Channel": "1"}, {"Channel": "1.0"}),
])
def test_uncertain_conditions_are_not_called_contradictory(first, second):
    assert bounds("a and b", a=first, b=second) is not NEVER


def test_an_impossible_branch_does_not_widen_or_condemn_the_rule():
    branches = {"a": {"EventID": 1}, "b": {"EventID": 2}, "c": {"Channel": "Security", "EventID": 3}}
    assert bounds("(a and b) or c", **branches) == {"channel": {"security"}, "eventid": {3}}
    assert bounds("(a and b) or (a and b and c)", **branches) is NEVER


def test_negation_bounds_nothing():
    assert bounds("a and not b", a={"Channel": "Security"}, b={"EventID": 4624}) == {"channel": {"security"}}
    # "EventID 1 and not (1 and 2)" holds for event 1.
    assert bounds("a and not (a and b)", a={"EventID": 1}, b={"EventID": 2}) == {"eventid": {1}}
    assert bounds("not a", a={"Channel": "Security"}) == {}


def test_a_rule_contradicting_its_mapping_is_left_out_of_that_profile_only(tmp_path):
    value = detection(detection={"selection": {"EventID": 4688, "Image|endswith": "\\evil.exe"}, "condition": "selection"})
    outputs, report = compile_source("test", SPEC, source(tmp_path, [value]), [])
    assert report["status"] == "validated" and not report["failures"]
    assert outputs["sysmon"]["events"] == [] and len(outputs["generic"]["events"]) == 1
    [excluded] = report["exclusions"]
    assert excluded["profile"] == "sysmon" and "can never match" in excluded["reason"]


def test_only_the_impossible_condition_of_a_rule_is_left_out(tmp_path):
    value = detection(logsource={"product": "windows"}, detection={
        "a": {"EventID": 1}, "b": {"EventID": 2}, "c": {"EventID": 3}, "condition": ["a and b", "c"]})
    outputs, report = compile_source("test", SPEC, source(tmp_path, [value]), [])
    [entry] = outputs["sysmon"]["events"]
    assert "EventID=3" in entry["rule"][0]
    assert {item["profile"] for item in report["exclusions"]} == {"sysmon", "generic"}


def test_rules_without_a_channel_stay_in_their_source_but_not_in_the_combined_file(tmp_path):
    bounded = detection()
    unbounded = detection(id="8e25d1af-f393-476b-bdb3-b1ad947877c9", logsource={"product": "windows"},
                          detection={"selection": {"EventID": 1}, "condition": "selection"})
    root, output = source(tmp_path / "source", [bounded, unbounded]), tmp_path / "published"
    arguments = ({"test": SPEC}, ["test"], output, tmp_path / "cache", [], {"test": root})
    assert not gen_ruleset.generate(*arguments)
    manifest = json.loads((output / "release-manifest.json").read_text())
    assert manifest["sources"]["test"]["without_channel"] == [unbounded["id"]]
    assert unbounded["id"] in {rule["id"] for rule in json.loads((output / "rules_test_windows_merged.json").read_text())}
    assert {rule["id"] for rule in json.loads((output / WINDOWS_ALL).read_text())} == {bounded["id"]}
    provenance = json.loads((output / "provenance/windows_all.json").read_text())
    assert provenance["without_channel"] == {"test": [unbounded["id"]]}
    assert provenance["input_entries"] == provenance["entries"] + provenance["duplicates_removed"]
    release, rulesets = read_release(output)
    assert release["aggregates"]["windows_all"]["without_channel"] == 1
    assert family_counts(release, rulesets)["duplicates"] == "0"
    gen_ruleset.verify_release(output)

    # A release published before sources listed these rules still verifies.
    del manifest["sources"]["test"]["without_channel"]
    gen_ruleset.write_json(output / "release-manifest.json", manifest)
    gen_ruleset.rebuild_windows_all(output)
    assert unbounded["id"] in {rule["id"] for rule in json.loads((output / WINDOWS_ALL).read_text())}
    gen_ruleset.verify_release(output)
