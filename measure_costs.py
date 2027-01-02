"""Count what each Windows rule of rulesets/ does on logs of normal activity, and propose costs.json.

Runs with the Python environment of the Zircolite checkout given, and through
its own ingestion, event filter and literal index, so that a rule is measured
as users run it.
"""

import argparse
import json
import logging
import sys
import tempfile
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from rule_budget import candidates, check_costs, propose, render_changes, sql_key

STEPS = 1_000  # SQLite steps between two calls of the progress handler


def measure(zircolite, logs, rulesets):
    """The number of events of one host, and the matches and SQLite steps of each rule that ran."""
    sys.path.insert(0, str(zircolite))
    from zircolite.config import ProcessingConfig
    from zircolite.core import ZircoliteCore
    from zircolite.event_filter import EventFilter
    from zircolite.sqlscan import normalize_rule_sql

    keys, rules, counts, ticks = [], [], {}, 0
    for rule in candidates(rulesets):
        # Results are found by title, and several rules can share one.
        rules.append({**rule, "title": str(len(keys)), "rule": [normalize_rule_sql(query) for query in rule["rule"]]})
        keys.append(sql_key(rule))

    def tick():
        nonlocal ticks
        ticks += 1
        return 0

    class Core(ZircoliteCore):
        def execute_rule(self, rule, *args, **kwargs):
            before = ticks
            self.db_connection.set_progress_handler(tick, STEPS)
            try:
                result = super().execute_rule(rule, *args, **kwargs)
            finally:
                self.db_connection.set_progress_handler(None, 0)
            counts[keys[int(rule["title"])]] = {"matched": result.get("count", 0) if result else 0,
                                                "steps": (ticks - before) * STEPS}
            return result

    logger = logging.getLogger("measure_costs")
    logger.addHandler(logging.StreamHandler())
    logger.setLevel(logging.ERROR)
    with tempfile.TemporaryDirectory() as temporary:
        core = Core(str(zircolite / "config" / "config.yaml"), ProcessingConfig(
            no_output=True, disable_progress=True, time_field="SystemTime"), logger=logger)
        core.load_ruleset_from_var(rules)
        files = sorted(str(path) for path in logs.rglob("*.evtx"))
        core.run_streaming(files, "evtx", disable_progress=True, event_filter=EventFilter(rules, logger=logger))
        core.execute_ruleset(str(Path(temporary) / "unused.json"), show_table=False, disable_progress=True)
    data = core.metrics.data
    if data["rule_errors"]:
        raise RuntimeError(f"{len(data['rule_errors'])} rules failed on {logs.name}: {str(data['rule_errors'])[:500]}")
    if not data["events"]:
        raise RuntimeError(f"No events read from {logs}")
    # The events the filter skipped count too: they must not depend on the other rules.
    return data["events"] + data["filtered_events"], counts


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--zircolite", type=Path, required=True, help="Checkout whose environment runs this")
    parser.add_argument("--logs", nargs="+", type=Path, required=True, metavar="HOST",
                        help="One directory of EVTX files per host, named after it")
    parser.add_argument("--rulesets", type=Path, default=Path("rulesets"))
    parser.add_argument("--costs", type=Path, default=Path("costs.json"), help="The current records, to compare with")
    parser.add_argument("--output", type=Path, required=True, help="Where to write the proposed records")
    args = parser.parse_args()
    rules = candidates(args.rulesets)
    if not rules:
        parser.error(f"No Windows rules in {args.rulesets}")
    with ProcessPoolExecutor(len(args.logs)) as pool:
        results = {logs.name: pool.submit(measure, args.zircolite.resolve(), logs.resolve(), args.rulesets.resolve())
                   for logs in args.logs}
        measured = {host: result.result() for host, result in results.items()}
    proposed = propose(measured, rules)
    check_costs(proposed, rules)
    args.output.write_text(json.dumps(proposed, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"{len(rules):,} rules measured, {len(proposed)} over a limit.\n\n| Host | Events | Rules that ran |\n|---|---:|---:|")
    for host, (events, counts) in sorted(measured.items()):
        print(f"| {host} | {events:,} | {len(counts):,} |")
    current = json.loads(args.costs.read_bytes()) if args.costs.exists() else []
    print("\n" + (render_changes(current, proposed) or "No rule moves."))
    return 0


if __name__ == "__main__":
    sys.exit(main())
