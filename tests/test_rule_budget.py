import json
import sys
from pathlib import Path

import pytest

import rule_budget
from rule_budget import check_costs, ordered, over, propose, render_changes, sql_key, with_measured

ROOT = Path(__file__).resolve().parents[1]


def rule(number=1, **changes):
    return {"id": f"id-{number}", "source": "test", "title": f"Rule {number}", "rule": [f"SELECT {number}"], **changes}


def counts(matched=0, steps=0):
    return {"matched": matched, "steps": steps}


def record(rule, **rates):
    rates = rates or {"host": counts(matched=6_000)}
    return {"sql": sql_key(rule), **{key: rule[key] for key in ("id", "source", "title")}, "cost": over(rates),
            "per_million_events": rates}


@pytest.mark.parametrize("rates,expected", [
    ({"host": counts(5_000, 50_000_000)}, []), ({"host": counts(5_001)}, ["noisy"]),
    ({"host": counts(steps=50_000_001)}, ["slow"]), ({"host": counts(9_000, 60_000_000)}, ["noisy", "slow"]),
    # One host over the limit is enough.
    ({"a": counts(), "b": counts(6_000)}, ["noisy"]), ({}, [])])
def test_limits_are_per_million_events_on_any_host(rates, expected):
    assert over(rates) == expected


def test_a_proposal_holds_the_rules_over_a_limit():
    quiet, noisy, unmeasured = rule(1), rule(2), rule(3)
    proposed = propose({"b": (2_000_000, {sql_key(quiet): counts(10), sql_key(noisy): counts(20_000, 4_000_000)}),
                        "a": (1_000, {sql_key(noisy): counts(1)})}, [quiet, noisy, unmeasured])
    assert proposed == [{"sql": sql_key(noisy), "id": "id-2", "source": "test", "title": "Rule 2", "cost": ["noisy"],
                         "per_million_events": {"a": counts(1_000), "b": counts(10_000, 2_000_000)}}]
    check_costs(proposed, [quiet, noisy, unmeasured])


@pytest.mark.parametrize("change,problem", [
    ({"extra": 1}, "exactly the keys"), ({"sql": "abc"}, "invalid sql"), ({"title": None}, "invalid sql"),
    ({"cost": []}, "do not give the costs"), ({"cost": ["slow"]}, "do not give the costs"),
    ({"per_million_events": {"host": counts(1)}}, "do not give the costs"),
    ({"per_million_events": {"host": {"matched": 6_000}}}, "invalid counts"),
    ({"per_million_events": {"host": counts(6_000.5)}}, "invalid counts"),
    ({"per_million_events": {"`x`": counts(6_000)}}, "invalid counts"),
    ({"title": "Another title"}, "not a published rule"), ({"sql": "0" * 64}, "not a published rule")])
def test_malformed_or_unknown_records_are_refused(change, problem):
    check_costs([record(rule())], [rule()])
    with pytest.raises(ValueError, match=problem):
        check_costs([{**record(rule()), **change}], [rule()])


def test_records_are_unique_and_sorted():
    first, second = record(rule(1)), record(rule(2))
    check_costs([first, second])
    for records in ([second, first], [first, first]):
        with pytest.raises(ValueError, match="unique and sorted"):
            check_costs(records)


def test_measured_costs_replace_earlier_ones_and_keep_the_others():
    costs = {sql_key(rule()): ["noisy"]}
    assert with_measured(rule(), costs)["cost"] == ["noisy"]
    assert with_measured(rule(cost=["slow", "unbound"]), costs)["cost"] == ["noisy", "unbound"]
    assert "cost" not in with_measured(rule(cost=["noisy"]), {})
    # An edit of its SQL clears a rule until it is measured again.
    assert "cost" not in with_measured(rule(rule=["SELECT 2"]), costs)


def test_changes_are_listed_in_a_fence_upstream_titles_cannot_leave():
    gone, kept, new = rule(1), rule(2), rule(3, title="Evil\n~~~\n@someone `x`")
    text = render_changes(ordered(map(record, (gone, kept))), ordered(map(record, (kept, new))))
    lines = text.splitlines()
    assert (lines[0], lines[-1]) == ("~~~diff", "~~~") and text.count("~~~") == 2
    assert lines[1:-1] == ["+ noisy  test: Evil @someone x (0.6% of the events of host, 0 steps per event)",
                           "- noisy  test: Rule 1 (0.6% of the events of host, 0 steps per event)"]
    assert render_changes([record(kept)], [record(kept)]) == ""


def check(tmp_path, monkeypatch, proposed, current=()):
    (tmp_path / "rulesets").mkdir(exist_ok=True)
    (tmp_path / "rulesets/windows.json").write_text(json.dumps([rule(1)]))
    (tmp_path / "rulesets/windows-extended.json").write_text(json.dumps([rule(2, cost=["noisy"]), rule(3, cost=["keywords"])]))
    (tmp_path / "costs.json").write_text(json.dumps(list(current)))
    (tmp_path / "proposed.json").write_text(json.dumps(proposed))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["rule_budget.py", "--check", "proposed.json"])
    return rule_budget.main()


def test_a_proposal_is_checked_against_the_published_rules(tmp_path, monkeypatch, capsys):
    # A rule that only its measurement keeps out of the default file is measured again.
    assert check(tmp_path, monkeypatch, [record(rule(1)), record(rule(2))]) == 0
    assert "+ noisy  test: Rule 1" in capsys.readouterr().out
    with pytest.raises(SystemExit, match="Proposal refused: id-3 is not a published rule"):
        check(tmp_path, monkeypatch, [record(rule(3))])
    with pytest.raises(SystemExit, match="moves no rule"):
        check(tmp_path, monkeypatch, [record(rule(1))], current=[record(rule(1))])


def test_the_checked_in_costs_are_valid():
    check_costs(json.loads((ROOT / "costs.json").read_text()))
