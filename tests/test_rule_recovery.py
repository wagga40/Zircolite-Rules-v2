"""Rules that only rulesets/ publishes, because they are rewritten for it, against events they must and must not match."""

import json

import pytest
from sigma.backends.sqlite.runtime import execute_plan
from test_generation import SPEC, detection, source
from test_parallel_generation import files, identifier, publish, started  # noqa: F401
from test_rule_directory import manifest, rules
from test_sql_execution import database

import gen_ruleset
from rule_conversion import compile_source, finish_source, start_source
from ruleset_stats import verify_release

SECURITY = {"product": "windows", "service": "security"}
SHELL = {"selection": {"Image|endswith": "/sh"}, "condition": "selection"}
RULE = identifier(50)


def recovered(tmp_path, rule, status="validated", spec=SPEC, exclusions=()):
    """What the top level and rulesets/ publish of a rule, beside one that publishes everywhere."""
    started = start_source("test", spec, source(tmp_path, [detection(), {**detection(id=RULE), **rule}]))
    outputs, report, directory = finish_source("test", spec, list(exclusions), started)
    assert report["status"] == status, report["failures"]
    top = [entry for kinds in outputs.values() for entries in kinds.values() for entry in entries if entry["id"] == RULE]
    return top, [entry for entry in directory if entry["id"] != detection()["id"]], report


def counting(condition, timeframe="5m", logsource=SECURITY, **selections):
    detections = selections or {"selection": {"EventID": 4625}}
    return {"logsource": logsource, "detection": {
        **detections, **({"timeframe": timeframe} if timeframe else {}), "condition": condition}}


def reviewed(name="pipe-aggregation"):
    records = json.loads((gen_ruleset.ROOT / "exclusions.json").read_text())
    return [record for record in records if record.get("class") == name]


def failed_logins(count, seconds=1, **fields):
    """`count` failed logins, `seconds` apart; a field's function gives its value for each of them."""
    return [{"EventID": 4625, "Channel": "Security", "SystemTime": f"2027-01-02T10:{n * seconds // 60:02}:{n * seconds % 60:02}Z",
             **{name: value(n) if callable(value) else value for name, value in fields.items()}} for n in range(count)]


def alerts(entry, events):
    connection = database({"required_fields": entry["correlation_plan"]["required_fields"]["logs"]}, events)
    try:
        found, _ = execute_plan(connection, entry["correlation_plan"], include_events=False)
        return len(found)
    finally:
        connection.close()


@pytest.mark.parametrize("condition,matching,others", [
    ("selection | count() by IpAddress > 3", failed_logins(4, IpAddress="10.0.0.1"), [
        failed_logins(3, IpAddress="10.0.0.1"),
        failed_logins(4, IpAddress=lambda n: f"10.0.0.{n}"),
        failed_logins(4, seconds=200, IpAddress="10.0.0.1"),
        [{**event, "EventID": 4624} for event in failed_logins(4, IpAddress="10.0.0.1")]]),
    ("selection | count() by IpAddress >= 3", failed_logins(3, IpAddress="10.0.0.1"), [
        failed_logins(2, IpAddress="10.0.0.1")]),
    # Counting a field counts its distinct values, for each group.
    ("selection | count(TargetUserName) by IpAddress > 3",
     failed_logins(4, IpAddress="10.0.0.1", TargetUserName=lambda n: f"user{n}"), [
         failed_logins(9, IpAddress="10.0.0.1", TargetUserName=lambda n: f"user{n % 3}"),
         failed_logins(4, IpAddress=lambda n: f"10.0.0.{n}", TargetUserName=lambda n: f"user{n}")]),
    # Without a group, over every event.
    ("selection | count(Computer) > 2", failed_logins(3, Computer=lambda n: f"PC{n}"), [
        failed_logins(9, Computer=lambda n: f"PC{n % 2}")]),
    ("selection | count() by IpAddress, TargetUserName > 2",
     failed_logins(3, IpAddress="10.0.0.1", TargetUserName="bob"), [
         failed_logins(3, IpAddress="10.0.0.1", TargetUserName=lambda n: f"user{n}")]),
    ("selection and not filter | count() by IpAddress > 2", failed_logins(3, IpAddress="10.0.0.1"), [
        failed_logins(3, IpAddress="::1")]),
])
def test_a_count_within_a_time_frame_is_a_correlation(tmp_path, condition, matching, others):
    rule = counting(condition, selection={"EventID": 4625}, filter={"IpAddress": "::1"})
    top, directory, report = recovered(tmp_path, rule, exclusions=reviewed())
    # The top level publishes nothing, for the reason already reviewed.
    assert not top and {failure["stage"] for failure in report["failures"]} == {"convert"}
    entry, = directory
    assert (entry["id"], entry["result_type"], entry["adapted"], entry["family"], entry["profiles"]) == (
        RULE, "correlation", "aggregation", "windows", ["generic", "sysmon"])
    assert (entry["title"], entry["level"], entry["filename"]) == ("Example", "high", "rules/example.yaml")
    assert alerts(entry, matching) and not any(alerts(entry, events) for events in others)


@pytest.mark.parametrize("rule", [
    counting("selection | count() by IpAddress > 3", timeframe=None),
    counting("selection | count() by IpAddress < 3"),
    counting("selection | sum(Size) by IpAddress > 3"),
    counting("selection | near other"),
    counting(["selection | count() > 3", "selection"]),
    # Not valid Sigma even without the count: reported, not repaired.
    counting("(selection) AND (selection) | count() > 3"),
])
def test_other_aggregations_stay_out(tmp_path, rule):
    top, directory, report = recovered(tmp_path, rule, exclusions=reviewed())
    assert not top and report["failures"] and not [entry for entry in directory if entry.get("adapted")]


def test_an_unreviewed_aggregation_still_holds_its_source_back(tmp_path):
    _, _, report = recovered(tmp_path, counting("selection | count() by IpAddress > 3"), status="failed")
    assert not any(failure["approved"] for failure in report["failures"])


def test_a_correlation_keeps_the_columns_of_nested_fields(tmp_path):
    rule = counting("selection | count(user.name) by source.ip > 2", logsource={"product": "azure"},
                    selection={"result.type": "denied"})
    _, (entry,), _ = recovered(tmp_path, rule, exclusions=reviewed())
    events = [{"result_type": "denied", "source_ip": "10.0.0.1", "user_name": f"user{n}",
               "SystemTime": f"2027-01-02T10:00:0{n}Z"} for n in range(3)]
    assert entry["family"] == "cloud" and alerts(entry, events) and not alerts(entry, events[:2])


def matches(entry, event):
    connection = database(entry, [event])
    try:
        return bool(connection.execute(entry["rule"][0]).fetchall())
    finally:
        connection.close()


@pytest.mark.parametrize("logsource,selection,channel,events", [
    # Mapped to Sysmon event 1 and Security event 4688, which are not the events it names.
    ({"product": "windows", "category": "process_creation"}, {"EventID": 13}, "Microsoft-Windows-Sysmon/Operational", [13]),
    ({"product": "windows", "category": "process_creation"}, {"EventID": 4664}, "Security", [4664]),
    (SECURITY, {"Channel": "Microsoft-Windows-SMBClient/Security", "EventID": 31018},
     "Microsoft-Windows-SMBClient/Security", [31018]),
])
def test_the_events_a_rule_names_win_over_its_log_source(tmp_path, logsource, selection, channel, events):
    top, directory, report = recovered(tmp_path, {
        "logsource": logsource, "detection": {"selection": {**selection, "ObjectName": "x"}, "condition": "selection"}})
    assert not top and sum("can never match" in item["reason"] for item in report["exclusions"]) == 2
    entry, = directory
    assert (entry["adapted"], entry["channel"], entry["eventid"]) == ("log-source", [channel], events)
    event = {"Channel": channel, "EventID": events[0], "ObjectName": "x"}
    assert matches(entry, event)
    assert not any(matches(entry, {**event, **other}) for other in ({"Channel": "System"}, {"EventID": 1}, {"ObjectName": "y"}))


@pytest.mark.parametrize("logsource,detections", [
    # It asks one event to be two.
    (SECURITY, {"a": {"EventID": 4624}, "b": {"EventID": 4688}, "condition": "a and b"}),
    # The PowerShell event 13 does not exist, and nothing says which channel has it.
    ({"product": "windows", "category": "ps_classic_start"}, {"a": {"EventID": 13}, "condition": "a"}),
    # No single channel has both.
    ({"product": "windows", "category": "process_creation"}, {"a": {"EventID": [13, 4664]}, "condition": "a"}),
])
def test_rules_that_name_no_usable_event_stay_out(tmp_path, logsource, detections):
    top, directory, _ = recovered(tmp_path, {"logsource": logsource, "detection": detections})
    assert not top and not directory


def test_a_rule_that_one_profile_publishes_is_not_rewritten(tmp_path):
    _, directory, _ = recovered(tmp_path, {
        "logsource": {"product": "windows", "category": "process_creation"},
        "detection": {"selection": {"EventID": 4688, "CommandLine": "x"}, "condition": "selection"}})
    assert [(entry["profiles"], entry.get("adapted")) for entry in directory] == [(["generic"], None)]


@pytest.mark.parametrize("image,families", [
    ("\\evil.exe", {"windows"}), ("/evil", {"linux", "macos"}), ("evil", {"windows", "linux", "macos"}),
    (["\\evil.exe", "/evil"], {"windows", "linux", "macos"})])
@pytest.mark.parametrize("product", [{}, {"product": "any"}])
def test_an_endpoint_rule_without_a_product_is_for_the_platforms_whose_paths_it_matches(tmp_path, product, image, families):
    top, directory, report = recovered(tmp_path, {
        "logsource": {"category": "process_creation", **product},
        "detection": {"selection": {"Image|endswith": image}, "filter": {"Image": "C:\\good.exe"},
                      "condition": "selection and not filter"}})
    assert not top and {entry["family"] for entry in directory} == families
    assert {entry["adapted"] for entry in directory} == {"platform"}
    assert {tuple(entry["profiles"]) for entry in directory if entry["family"] == "windows"} == (
        {("sysmon",), ("generic",)} if "windows" in families else set())


@pytest.mark.parametrize("rule,stage", [
    ({"logsource": {"category": "process_creation"},
      "detection": {"selection": {"CommandLine": "x"}, "condition": "selection and ("}}, "parse"),
    # The Security log has no such field, which only its conversion for Windows finds out.
    ({"logsource": {"category": "registry_event"},
      "detection": {"selection": {"EventType": "SetValue"}, "condition": "selection"}}, "convert")])
def test_a_rewritten_rule_that_fails_is_reviewed_like_any_other(tmp_path, rule, stage):
    _, _, report = recovered(tmp_path, rule, status="failed")
    assert {(failure["stage"], failure["approved"]) for failure in report["failures"]} == {(stage, False)}


APART = {**SPEC, "rulesets_only": True}


def test_a_source_can_publish_in_rulesets_only(tmp_path):
    top, directory, report = recovered(tmp_path, {"detection": SHELL}, spec=APART)
    assert not top and {tuple(entry["profiles"]) for entry in directory} == {("sysmon",), ("generic",)}
    assert all("rulesets_only" in counts for counts in report["profiles"].values())


def test_a_source_in_rulesets_only_still_has_to_publish_something(tmp_path):
    root = source(tmp_path, [detection(logsource={"product": "windows", "category": "unknown"})])
    _, report = compile_source("test", APART, root, [])
    assert report["status"] == "failed" and report["error"] == "Source produced no validated rules"


def test_its_broken_references_hold_it_back(tmp_path):
    correlation = {"title": "Many", "id": RULE, "level": "high", "correlation": {
        "type": "event_count", "rules": ["nowhere"], "timespan": "5m", "condition": {"gte": 3}}}
    _, report = compile_source("test", {**APART, "profiles": ["other"]}, source(tmp_path, [
        detection(logsource={"product": "macos"}), correlation]), [])
    assert report["status"] == "failed" and [item["stage"] for item in report["failures"]] == ["references"]


def test_the_release_lists_no_ruleset_of_a_source_in_rulesets_only(tmp_path, monkeypatch):
    monkeypatch.setitem(SPEC, "rulesets_only", True)
    apart = {"two": source(tmp_path / "two", [detection(id=identifier(2), detection=SHELL)])}
    assert not publish(tmp_path, apart)
    monkeypatch.delitem(SPEC, "rulesets_only")
    assert not publish(tmp_path, {"one": source(tmp_path / "one")})
    output = tmp_path / "published"
    release = json.loads((output / "release-manifest.json").read_text())
    assert set(release["sources"]["two"]["artifacts"]) == {"licenses/two.txt", "provenance/two.json"}
    assert not list(output.glob("rules_two*"))
    assert set(release["aggregates"]["windows_all"]["inputs"]) == {"one"}
    assert {rule["source"] for rule in rules(output)} == {"one", "two"} == set(manifest(output)["sources"])
    (output / "README.md").write_text("<!-- ruleset-stats:start -->\n<!-- ruleset-stats:end -->\n")
    gen_ruleset.update_readme_stats(output)
    verify_release(output)
    row, = [line for line in (output / "docs/dashboard.md").read_text().splitlines() if line.startswith("| [two]")]
    assert row.endswith("| [1 in rulesets/](#rulesets-after-zircolite-412) |")
