import json
import uuid

import pytest
from test_generation import SPEC, detection, source

from rule_conversion import finish_source, start_source
from rule_families import FAMILIES, LINUX_CHANNEL, column, family

WHOAMI = {"selection": {"Image|endswith": "/whoami"}, "condition": "selection"}


def convert(tmp_path, *rules, profiles=("sysmon", "generic")):
    rules = [detection(**{"id": str(uuid.uuid4()), **rule}) for rule in rules]
    spec = {**SPEC, "profiles": list(profiles)}
    # A source has to publish something at the top level.
    outputs, report, directory = finish_source(
        "test", spec, [], start_source("test", spec, source(tmp_path, [detection(), *rules])))
    assert report["status"] == "validated", report["failures"]
    return outputs, report, [entry for entry in directory if entry["id"] != detection()["id"]]


@pytest.mark.parametrize("logsource,expected", [
    ({"product": "windows", "service": "security"}, "windows"), ({"product": "linux", "service": "auditd"}, "linux"),
    ({"product": "macos", "category": "process_creation"}, "macos"), ({"product": "aws"}, "cloud"),
    ({"product": "zeek", "service": "http"}, "network"), ({"category": "ids"}, "network"),
    ({"category": "webserver"}, "web"), ({"category": "proxy"}, "web"), ({"product": "django"}, "web"), ({}, "web")])
def test_families(logsource, expected):
    assert family(logsource) == expected and expected in FAMILIES


@pytest.mark.parametrize("field,expected", [
    ("Image", "Image"), ("cs-uri-query", "csuriquery"), ("Feature_Name", "FeatureName"),
    ("Provider_Name", "Provider_Name"), ("userIdentity.type", "userIdentity_type"),
    ("FilePath", "FilePath"), ("file.path", "file_path"), ("SourceUrl", "SourceUrl"), ("source.url", "source_url")])
def test_columns(field, expected):
    assert column(field) == expected


def test_rules_outside_windows_and_linux_are_for_rulesets_only(tmp_path):
    outputs, report, rules = convert(tmp_path, {
        "logsource": {"product": "aws", "service": "cloudtrail"},
        "detection": {"selection": {"userIdentity.type": "Root", "eventName": "ConsoleLogin"}, "condition": "selection"}})
    assert [len(kinds["events"]) for kinds in outputs.values()] == [1, 1]
    rule, = rules
    assert (rule["family"], rule["profiles"], rule.get("cost")) == ("cloud", ["other"], None)
    assert rule["rule"] == ["SELECT * FROM logs WHERE eventName='ConsoleLogin' AND userIdentity_type='Root'"]
    # Zircolite needs the path to fill a column it does not create itself.
    assert rule["field_paths"] == {"userIdentity_type": "userIdentity.type"}
    assert report["profiles"]["other"]["rulesets_only"] == 1


def test_the_top_level_keeps_its_column_names(tmp_path):
    outputs, _, rules = convert(tmp_path, {
        "detection": {"selection": {"process.name": "evil"}, "condition": "selection"}})
    top = [entry for entry in outputs["sysmon"]["events"] if entry["id"] == rules[0]["id"]]
    assert "process.name" in top[0]["required_fields"] and "field_paths" not in top[0]
    assert all("process_name" in rule["required_fields"] and "process.name" not in rule["rule"][0]
               and rule["field_paths"] == {"process_name": "process.name"} for rule in rules)


def test_the_profiles_that_convert_alike_share_one_entry(tmp_path):
    _, _, rules = convert(tmp_path, {}, {
        "logsource": {"product": "windows", "service": "security"},
        "detection": {"selection": {"TargetUserName": "evil"}, "condition": "selection"}})
    assert sorted(rule["profiles"] for rule in rules) == [["generic"], ["generic", "sysmon"], ["sysmon"]]


def test_linux_rules_are_bound_to_sysmon_for_linux(tmp_path):
    _, _, rules = convert(tmp_path, {"logsource": {"product": "linux", "category": "process_creation"},
                                     "detection": WHOAMI})
    bound, unbound = sorted(rules, key=lambda rule: rule.get("cost", []))
    assert (bound["profiles"], bound["channel"], bound["eventid"]) == (["linux_sysmon"], [LINUX_CHANNEL], [1])
    assert (unbound["profiles"], unbound["channel"], unbound["cost"]) == (["linux"], [], ["unbound"])


@pytest.mark.parametrize("category", [{}, {"category": "process_creation"}])
def test_linux_rules_for_a_service_stay_as_they_are(tmp_path, category):
    _, _, rules = convert(tmp_path, {
        "logsource": {"product": "linux", "service": "auditd", **category}, "detection": WHOAMI})
    rule, = rules
    assert (rule["profiles"], rule["channel"], rule.get("cost")) == (["linux"], [], None)


def test_endpoint_rules_without_a_product_are_reported(tmp_path):
    _, report, rules = convert(tmp_path, {"logsource": {"category": "process_creation"}, "detection": WHOAMI})
    assert not rules
    assert "names no platform to map its events to: category 'process_creation' without a product" in [
        item["reason"] for item in report["exclusions"]]


def test_keyword_rules_are_for_rulesets_only(tmp_path):
    _, _, rules = convert(tmp_path, {"detection": {"keywords": ["mimikatz"], "condition": "keywords"}})
    assert rules and all(rule["schema_version"] == 3 and rule["cost"] == ["keywords"] for rule in rules)


def test_a_correlation_belongs_to_the_family_of_its_rules(tmp_path):
    base = {"name": "logins", "logsource": {"product": "aws"}, "detection": {
        "selection": {"userIdentity.type": "Root"}, "condition": "selection"}}
    correlation = {"title": "Many logins", "id": str(uuid.uuid4()), "level": "high", "correlation": {
        "type": "event_count", "rules": ["logins"], "group-by": ["sourceIPAddress"], "timespan": "5m",
        "condition": {"gte": 10}}}
    rules = [detection(), detection(id=str(uuid.uuid4()), **base), correlation]
    _, report, directory = finish_source("test", SPEC, [], start_source("test", SPEC, source(tmp_path, rules)))
    assert report["status"] == "validated", json.dumps(report["failures"])
    found, = [rule for rule in directory if rule["result_type"] == "correlation"]
    assert (found["family"], found["profiles"]) == ("cloud", ["other"])
    assert found["field_paths"] == {"userIdentity_type": "userIdentity.type"}
