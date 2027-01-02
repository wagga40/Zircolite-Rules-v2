"""Rewrite rules that publish nothing as written, for the rulesets/ directory only.

The top-level rulesets never rewrite a rule's logic or log source. Here, each
entry of a rewritten rule says in `adapted` how it differs from its source.
"""

import re
import uuid
from copy import deepcopy

from sigma.conditions import ConditionAND, ConditionFieldEqualsValueExpression, ConditionOR
from sigma.exceptions import SigmaError
from sigma.rule import SigmaRule
from sigma.types import SigmaString

from rule_families import ENDPOINT

ADAPTATIONS = {
    "aggregation": "Its legacy count() condition is a Sigma correlation here",
    "log-source": "Its own Channel or EventID replaces the one its log source stands for",
    "platform": "It names no product, and is converted for each platform whose paths it can match",
}
AGGREGATION = re.compile(r"(?P<search>[^|]+)\|\s*count\((?P<field>[^()]*)\)\s*(?:by\s+(?P<group>[^<>=|]+?)\s*)?"
                         r"(?P<operator>>=?)\s*(?P<count>\d+)\s*")
# The separator that paths of other platforms use.
PLATFORMS = {"windows": "/", "linux": "\\", "macos": "\\"}
PATHS = {"CurrentDirectory", "Image", "ParentImage", "TargetFilename"}
SYSMON_EVENTS = range(1, 256)


def count_as_correlation(data, name):
    """The documents of a rule that counts events within a time frame, or None for any other rule.

    The rule keeps its identity as the correlation, and `name` names the events
    it counts. A rule whose search is not valid Sigma either is not repaired.
    """
    detection = data.get("detection") or {}
    condition, timeframe = detection.get("condition"), detection.get("timeframe")
    parts = AGGREGATION.fullmatch(condition.strip()) if isinstance(condition, str) else None
    if not parts or not timeframe:
        return None
    events = {"title": data.get("title"), "id": str(uuid.uuid5(uuid.NAMESPACE_URL, name)), "name": name,
              "level": data.get("level"), "logsource": data["logsource"], "detection": {
                  **{key: value for key, value in detection.items() if key != "timeframe"},
                  "condition": parts["search"].strip()}}
    try:
        SigmaRule.from_dict(deepcopy(events)).detection.parsed_condition[0].parsed
    except SigmaError:
        return None
    field = parts["field"].strip()
    correlation = {"type": "value_count" if field else "event_count", "rules": [name], "timespan": timeframe,
                   "condition": {"gte" if parts["operator"] == ">=" else "gt": int(parts["count"]),
                                 **({"field": field} if field else {})}}
    if parts["group"]:
        correlation["group-by"] = [group.strip() for group in parts["group"].split(",")]
    return deepcopy([events, {**{key: value for key, value in data.items() if key not in ("detection", "logsource")},
                              "correlation": correlation}])


def only_written_for(separator, condition):
    """Whether a condition can only match paths with this separator."""
    if isinstance(condition, ConditionAND):
        return any(only_written_for(separator, part) for part in condition.args)
    if isinstance(condition, ConditionOR):
        return all(only_written_for(separator, part) for part in condition.args)
    return (isinstance(condition, ConditionFieldEqualsValueExpression) and condition.field in PATHS
            and isinstance(condition.value, SigmaString) and separator in str(condition.value))


def for_each_platform(data, rule):
    """An endpoint rule without a product, once per platform it can match on; `rule` is the same rule parsed."""
    conditions = [condition.parsed for condition in rule.detection.parsed_condition]
    return [{**deepcopy(data), "logsource": {**data["logsource"], "product": product}}
            for product, separator in PLATFORMS.items()
            if not all(only_written_for(separator, condition) for condition in conditions)]


def with_own_events(data, bounds):
    """A Windows rule without the part of its log source that its own events contradict, or None.

    `bounds` are those of the rule before any mapping. An event ID alone needs
    a channel, which for endpoint events is Sysmon's or the Security log.
    """
    logsource = data["logsource"]
    if not bounds or any(bound is None for bound in bounds):
        return None
    if all(bound.get("channel") for bound in bounds):
        logsource = {"product": "windows"}
    elif all(bound.get("eventid") for bound in bounds) and logsource.get("category") in ENDPOINT:
        sysmon = {event in SYSMON_EVENTS for bound in bounds for event in bound["eventid"]}
        if len(sysmon) > 1:
            return None
        logsource = {"product": "windows", "service": "sysmon" if sysmon == {True} else "security"}
    else:
        return None
    return {**deepcopy(data), "logsource": logsource}
