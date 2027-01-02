"""The measured cost budget of rulesets/: which rules ordinary logs show to be noisy or slow.

measure_costs.py counts what each rule does on logs of normal activity. A rule
over a limit gets a record in costs.json, and the generator then publishes it
in its family's -extended file. Records are proposed, and apply once merged.
Standard library only: the job that opens the pull request checks it with this.
"""

import argparse
import json
import re
import sys
from hashlib import sha256
from pathlib import Path

# What is counted, and the most a default rule may reach per million events on any host measured.
# Counts repeat exactly from run to run; times would not.
LIMITS = {"noisy": ("matched", 5_000), "slow": ("steps", 50_000_000)}
DESCRIPTIONS = {
    "noisy": "matched more than 0.5% of the events of a host with normal activity",
    "slow": "took SQLite more than 50 steps per event of a host with normal activity",
}
COUNTS = tuple(count for count, _ in LIMITS.values())
KEYS = {"sql", "id", "source", "title", "cost", "per_million_events"}


def sql_key(rule):
    """Identifies what was measured: an upstream edit of the SQL clears a rule until it is measured again."""
    return sha256("\n".join(rule["rule"]).encode()).hexdigest()


def over(rates):
    """The limits a rule exceeds on any host, from its counts per million events on each."""
    return sorted(cost for cost, (count, limit) in LIMITS.items()
                  if any(counts[count] > limit for counts in rates.values()))


def propose(measured, rules):
    """The records of the rules over a limit, from {host: (events, {SQL key: counts})}."""
    records = {}
    for rule in rules:
        key = sql_key(rule)
        rates = {host: {count: round(counts[key][count] * 1_000_000 / events) for count in COUNTS}
                 for host, (events, counts) in sorted(measured.items()) if key in counts}
        if cost := over(rates):
            records.setdefault(key, {"sql": key, "id": rule["id"], "source": rule["source"], "title": rule["title"],
                                     "cost": cost, "per_million_events": rates})
    return ordered(records.values())


def ordered(records):
    return sorted(records, key=lambda record: (record["source"], record["title"], record["sql"]))


def check_costs(records, rules=None):
    """Refuse malformed records and, given the published rules, records of anything else."""
    if not isinstance(records, list):
        raise ValueError("costs.json must be a list")
    for record in records:
        if not isinstance(record, dict) or record.keys() != KEYS:
            raise ValueError(f"A cost record needs exactly the keys {', '.join(sorted(KEYS))}")
        rates = record["per_million_events"]
        if not all(isinstance(record[key], str) for key in ("sql", "id", "source", "title")) or not re.fullmatch(
                r"[0-9a-f]{64}", record["sql"]):
            raise ValueError("A cost record has an invalid sql, id, source or title")
        if not isinstance(rates, dict) or not all(
                re.fullmatch(r"[a-z0-9-]{1,40}", host) and isinstance(counts, dict) and counts.keys() == set(COUNTS)
                and all(type(count) is int and count >= 0 for count in counts.values()) for host, counts in rates.items()):
            raise ValueError(f"{record['id']} has invalid counts")
        if not record["cost"] or record["cost"] != over(rates):
            raise ValueError(f"The counts of {record['id']} do not give the costs it lists")
    if len({record["sql"] for record in records}) != len(records) or records != ordered(records):
        raise ValueError("Cost records must be unique and sorted by source, title and sql")
    if rules is not None:
        known = {(sql_key(rule), rule["id"], rule["source"], rule["title"]) for rule in rules}
        for record in records:
            if (record["sql"], record["id"], record["source"], record["title"]) not in known:
                raise ValueError(f"{record['id']} is not a published rule with this SQL")


def measured_costs(records):
    return {record["sql"]: record["cost"] for record in records}


def with_measured(rule, costs):
    """The rule with its measured costs brought up to date; the others come from its conversion."""
    cost = sorted({*rule.get("cost", ())} - LIMITS.keys() | {*costs.get(sql_key(rule), ())})
    rule = {key: value for key, value in rule.items() if key != "cost"}
    return {**rule, "cost": cost} if cost else rule


def candidates(directory):
    """The rules of the default files and those only a measurement keeps out of them, as far as the logs cover."""
    return [rule for name in ("windows.json", "windows-extended.json") if (directory / name).exists()
            for rule in json.loads((directory / name).read_bytes()) if {*rule.get("cost", ())} <= LIMITS.keys()]


def render_changes(old, new):
    """The records two versions differ in, fenced because titles are upstream text."""
    before, after = measured_costs(old), measured_costs(new)
    lines = []
    for sign, records, other in (("+", new, before), ("-", old, after)):
        for record in records:
            if other.get(record["sql"]) != record["cost"]:
                rates = record["per_million_events"]
                worst = {count: max(rates.items(), key=lambda item: item[1][count]) for count in COUNTS}
                title = re.sub(r"[\s`~]+", " ", record["title"]).strip()
                lines.append(f"{sign} {'+'.join(record['cost']):<6} {record['source']}: {title} ("
                             f"{worst['matched'][1]['matched'] / 10_000:.1f}% of the events of {worst['matched'][0]}, "
                             f"{worst['steps'][1]['steps'] / 1_000_000:.0f} steps per event)")
    return "\n".join(["~~~diff", *lines, "~~~"]) + "\n" if lines else ""


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", type=Path, required=True, metavar="PROPOSED",
                        help="Check proposed records against rulesets/, and print how they change --costs")
    parser.add_argument("--costs", type=Path, default=Path("costs.json"))
    parser.add_argument("--rulesets", type=Path, default=Path("rulesets"))
    args = parser.parse_args()
    proposed = json.loads(args.check.read_bytes())
    try:
        check_costs(proposed, candidates(args.rulesets))
    except ValueError as exc:
        raise SystemExit(f"Proposal refused: {exc}") from None
    changes = render_changes(json.loads(args.costs.read_bytes()), proposed)
    if not changes:
        raise SystemExit("The proposal moves no rule")
    sys.stdout.write(changes)
    return 0


if __name__ == "__main__":
    sys.exit(main())
