"""The Channel and EventID values a converted rule can match.

Zircolite skips events no rule can match before it reads the rest of them. One
rule it cannot bound, or whose bounds are empty, switches that off for the whole
ruleset, so both have to be known before a rule is published.
"""

import re

from sigma.conditions import ConditionAND, ConditionFieldEqualsValueExpression, ConditionOR
from sigma.types import SigmaNumber, SigmaString

FIELDS = ("channel", "eventid")
# No event satisfies the condition. Distinct from {}, which bounds nothing.
NEVER = None


def leaf_bounds(condition):
    """One comparison's bound, or {} when other spellings of the value may also match."""
    field, value = (condition.field or "").lower(), condition.value
    if field not in FIELDS:
        return {}
    if type(value) is SigmaNumber:
        return {field: {value.number}} if field == "eventid" and isinstance(value.number, int) else {}
    if not isinstance(value, SigmaString) or value.contains_special():
        return {}
    text = value.convert(escape_char=None)
    if field == "eventid":
        return {field: {int(text)}} if re.fullmatch(r"[+-]?[0-9]{1,15}", text, re.ASCII) else {}
    # SQLite may compare numeric-looking text by value, as in 1 and 1.0.
    return {} if re.match(r"\s*[+-]?\.?[0-9]", text) else {field: {text.lower()}}


def condition_bounds(condition):
    """{field: possible values} for a parsed condition, or NEVER if it contradicts itself.

    A field is missing when nothing proves a bound, so an unread construct can
    hide a contradiction but never invent one.
    """
    if isinstance(condition, ConditionFieldEqualsValueExpression):
        return leaf_bounds(condition)
    if isinstance(condition, ConditionAND):
        result = {}
        for bound in map(condition_bounds, condition.args):
            if bound is NEVER:
                return NEVER
            for field, values in bound.items():
                result[field] = result[field] & values if field in result else values
                if not result[field]:
                    return NEVER
        return result
    if isinstance(condition, ConditionOR):
        possible = [bound for bound in map(condition_bounds, condition.args) if bound is not NEVER]
        if not possible:
            return NEVER
        return {field: set().union(*(bound[field] for bound in possible))
                for field in FIELDS if all(field in bound for bound in possible)}
    # A negation says which values are refused, not which are wanted.
    return {}


def rule_bounds(rule):
    """The bounds of each of a detection rule's conditions, read after conversion mapped its fields."""
    return [condition_bounds(condition.parsed) for condition in rule.detection.parsed_condition]
