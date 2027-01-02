import re

import pytest
from test_rule_families import convert

from rule_cost import COSTS, regex_literal


def costs(tmp_path, condition="selection", logsource=None, **selections):
    _, _, rules = convert(tmp_path, {"detection": {**selections, "condition": condition},
                                     "logsource": logsource or {"category": "webserver"}})
    assert rules
    return {cost for entry in rules for cost in entry.get("cost", [])}


@pytest.mark.parametrize("pattern,length", [
    (r"evil\.exe", 8), (r"^.{3}abc\d", 3), (r"a.b.c", 1), (r"[a-z]{40}", 0), (r"(evil|bad)", 3), (r"evil|ab", 2),
    (r"(?:x{20})", 0), (r"ab?c", 1)])
def test_the_text_every_match_of_a_pattern_contains(pattern, length):
    assert regex_literal(pattern) == length


def test_letters_python_matches_outside_ascii_narrow_nothing():
    # The Kelvin sign matches k when case is ignored, so "k" is not in every match.
    assert regex_literal("task", re.IGNORECASE) == regex_literal("(?i)task") == regex_literal("(?i:task)") == 2
    assert regex_literal("task") == 4


@pytest.mark.parametrize("selections,condition,expected", [
    ({"selection": {"cs-uri-query|re": "[a-z]{40}"}}, "selection", {"regex"}),
    ({"selection": {"cs-uri-query|re": "powershell.*[a-z]{40}"}}, "selection", set()),
    # Fixed text next to the expression narrows the events down for it.
    ({"selection": {"cs-uri-query|re": "[a-z]{40}", "cs-user-agent|endswith": "/curl"}}, "selection", set()),
    ({"selection": {"cs-uri-query|re": "[a-z]{40}", "cs-user-agent|endswith": "x"}}, "selection", {"regex"}),
    ({"a": {"cs-uri-query|re": "[a-z]{40}"}, "b": {"cs-user-agent|endswith": "/curl"}}, "a or b", {"regex"}),
    ({"a": {"cs-uri-query|re": "[a-z]{40}"}, "b": {"cs-user-agent|endswith": "/curl"}}, "b and not a", set()),
    # The text a rule excludes does not narrow anything down.
    ({"a": {"cs-uri-query|re": "[a-z]{40}"}, "b": {"cs-user-agent|endswith": "/curl"}}, "a and not b", {"regex"}),
    ({"a": {"cs-uri-query|contains": "evil"}, "b": {"cs-uri-query|contains": "x"}, "c": {"cs-uri-query|re": "[a-z]{40}"}},
     "(a or b) and c", {"regex"}),
    # One of several values without fixed text is enough to read every event.
    ({"selection": {"cs-uri-query|re": ["powershell", "[a-z]{40}"]}}, "selection", {"regex"}),
    ({"selection": {"cs-uri-query|contains": ["evil", "bad"]}}, "selection", set()),
    ({"keywords": ["mimikatz"]}, "keywords", {"keywords"}),
])
def test_costs_of_a_condition(tmp_path, selections, condition, expected):
    assert costs(tmp_path, condition, **selections) == expected


def test_an_event_id_narrows_the_events_down(tmp_path):
    security = {"product": "windows", "service": "security"}
    assert costs(tmp_path, logsource=security, selection={"EventID": 7045, "ImagePath|re": "[a-z]{40}"}) == set()
    assert costs(tmp_path, logsource=security, selection={"ImagePath|re": "[a-z]{40}"}) == {"regex"}
    # A channel, or an event ID that only some matches have, leaves every event of the channel.
    assert costs(tmp_path, "a or b", security, a={"EventID": 7045}, b={"ImagePath|re": "[a-z]{40}"}) == {"regex"}


def test_a_windows_rule_without_a_channel_has_a_cost(tmp_path):
    assert costs(tmp_path, logsource={"product": "windows"}, selection={"User": "evil"}) == {"no-channel"}


@pytest.mark.parametrize("selections,condition,expected", [
    # Written for a log source that holds nothing but the events it is about.
    ({"a": {"Image|startswith": "/"}}, "a", {"any-event"}),
    ({"a": {"UserId": 0}}, "not a", {"any-event"}),
    ({"a": {"Image|startswith": "/"}, "b": {"UserId": 0}}, "a and not b", {"any-event"}),
    ({"a": {"Image|startswith": "/"}, "b": {"User": "evil"}}, "a or b", {"any-event"}),
    ({"a": {"Image|startswith": "/"}, "b": {"User": "evil"}}, "a and b", set()),
    ({"a": {"Image|startswith": "/tmp/"}}, "a", set()),
    ({"a": {"CommandLine|endswith": " "}}, "a", set()),
])
def test_a_rule_that_any_event_satisfies_has_a_cost(tmp_path, selections, condition, expected):
    assert costs(tmp_path, condition, {"product": "macos", "category": "xprotect"}, **selections) == expected


def test_the_channel_or_event_id_of_a_rule_selects_its_events(tmp_path):
    refusing = {"a": {"UserId": 0}}
    assert costs(tmp_path, "not a", {"product": "windows", "service": "security"}, **refusing) == set()
    assert costs(tmp_path, "b and not a", {"product": "macos"}, b={"EventID": 1}, **refusing) == set()


def test_every_cost_is_described():
    assert set(COSTS) == {"any-event", "keywords", "no-channel", "regex", "unbound", "noisy", "slow"} and all(COSTS.values())
