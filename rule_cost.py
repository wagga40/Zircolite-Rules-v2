"""What a rule costs Zircolite, judged from its converted condition.

A few rules take most of a run's time. Those with any of these costs are
published apart, in the -extended file of their family. rule_budget.py adds
the costs that only show on real logs.
"""

import re
# The standard library's own pattern parser; private, and used only to read literals.
from re import _constants as opcodes
from re import _parser as parser

from sigma.conditions import ConditionAND, ConditionFieldEqualsValueExpression, ConditionNOT, ConditionOR
from sigma.types import SigmaExpansion, SigmaRegularExpression, SigmaString

from rule_budget import DESCRIPTIONS

COSTS = {
    "any-event": "counts on its log source, which Zircolite does not check, to select events; run it on that log only",
    "keywords": "searches the text of whole events, which Zircolite must store a second time",
    "no-channel": "names no channel, so Zircolite cannot skip the events of other channels",
    "regex": "runs a regular expression on events that neither an event ID nor fixed text has narrowed down",
    "unbound": "also matches the Sysmon events that its variant in the default file reports",
    **DESCRIPTIONS,
}
# Shorter text occurs in too many events to narrow them down. Zircolite's literal index draws the same line.
LITERAL = 3
# Fields that hold the same few values in every event; an event ID the query requires is judged apart.
COMMON = {"channel", "eventid", "provider_name"}


def longest_literal(items, caseless):
    """The longest text that every match of a sequence of pattern items contains."""
    longest = current = 0
    for opcode, value in items:
        # Python also matches i, k and s to characters outside ASCII when it ignores case.
        fixed = opcode is opcodes.LITERAL and not (caseless and (chr(value) in "iksIKS" or value > 127))
        current = current + 1 if fixed else 0
        longest = max(longest, current)
    return longest


def regex_literal(pattern, flags=0):
    tree = parser.parse(pattern, flags)
    items, caseless = list(tree), bool(tree.state.flags & re.IGNORECASE)
    while len(items) == 1 and items[0][0] is opcodes.SUBPATTERN:
        _, added, _, content = items[0][1]
        items, caseless = list(content), caseless or bool(added & re.IGNORECASE)
    if len(items) == 1 and items[0][0] is opcodes.BRANCH:
        return min(longest_literal(branch, caseless) for branch in items[0][1][1])
    return longest_literal(items, caseless)


def is_regex(condition):
    value = getattr(condition, "value", None)
    return any(isinstance(item, SigmaRegularExpression)
               for item in (value.values if isinstance(value, SigmaExpansion) else [value]))


def value_literal(value):
    if isinstance(value, SigmaExpansion):
        return min(map(value_literal, value.values), default=0)
    if isinstance(value, SigmaRegularExpression):
        flags = sum(value.sigma_to_python_flags[flag] for flag in value.flags)
        return regex_literal(str(value.regexp), flags)
    if isinstance(value, SigmaString):
        return max((len(part) for part in value.s if isinstance(part, str)), default=0)
    return 0


def narrows(condition):
    """Whether only events holding some fixed text can satisfy the condition."""
    if isinstance(condition, ConditionFieldEqualsValueExpression):
        return condition.field.lower() not in COMMON and value_literal(condition.value) >= LITERAL
    if isinstance(condition, ConditionAND):
        return any(map(narrows, condition.args))
    if isinstance(condition, ConditionOR):
        return all(map(narrows, condition.args))
    return False


def open_regex(condition):
    """Whether the condition runs a regular expression on events nothing has narrowed down."""
    if narrows(condition):
        return False
    return is_regex(condition) or any(open_regex(item) for item in getattr(condition, "args", []))


def holds_for_any_event(condition):
    """Whether a condition only refuses some values, or only asks for an absolute path, which any process has."""
    if isinstance(condition, ConditionAND):
        return all(map(holds_for_any_event, condition.args))
    if isinstance(condition, ConditionOR):
        return any(map(holds_for_any_event, condition.args))
    return isinstance(condition, ConditionNOT) or (
        isinstance(condition, ConditionFieldEqualsValueExpression) and isinstance(condition.value, SigmaString)
        and str(condition.value) == "/*")


def rule_costs(entry, condition):
    """The names of the costs of one converted detection, sorted."""
    return sorted(name for name, applies in {
        "any-event": holds_for_any_event(condition),
        "keywords": bool(entry.get("fulltext")),
        "no-channel": entry["logsource"].get("product") == "windows" and not entry["channel"],
        # Zircolite finds the events of an ID by index, and on sample hosts these rules took milliseconds.
        "regex": not entry["eventid"] and open_regex(condition),
    }.items() if applies)
