"""Profile selection, dependency-aware conversion, and executable SQL validation."""

import re
import sqlite3
from collections import Counter, defaultdict
from copy import deepcopy
from functools import lru_cache

from sigma.backends.sqlite import sqliteBackend
from sigma.backends.sqlite.runtime import ensure_fields, execute_plan
from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationRule
from sigma.pipelines.sysmon import sysmon_pipeline
from sigma.pipelines.windows import windows_audit_pipeline, windows_logsource_pipeline
from sigma.processing.conditions import LogsourceCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import FieldMappingTransformation

from exclusion_records import approval, matches
from rule_bounds import NEVER, rule_bounds
from rule_cost import rule_costs
from rule_families import (EXTRA_PROFILES, LINUX_SYSMON, column, extra_applicable, family, linux_sysmon_pipeline,
                           names_no_platform, naming)
from rule_recovery import ADAPTATIONS, count_as_correlation, for_each_platform, with_own_events
from rule_sources import Document, adapt, later, read_documents, template_reason, validate_attack_tags

LEVELS = ["informational", "low", "medium", "high", "critical"]
FULLTEXT = "_sigma_fulltext"  # the column Zircolite fills with an event's text when a rule searches it
CHUNK = 200  # documents converted together; enough that starting a part costs little
# pySigma deletes control characters from these fields, so "one\ntwo" would
# become "onetwo"; folding the breaks first keeps the words apart.
METADATA_FIELDS = ("title", "name", "taxonomy", "description", "license", "references", "author",
                   "fields", "falsepositives", "scope")
BREAKS = "\t\n\x0b\x0c\r\x85\u2028\u2029"
EDGE_BREAKS = re.compile(rf"^\s*[{BREAKS}]\s*|\s*[{BREAKS}]\s*$")
INNER_BREAKS = re.compile(rf"\s*[{BREAKS}]\s*")


def fold_breaks(value):
    if isinstance(value, str):
        return INNER_BREAKS.sub(" ", EDGE_BREAKS.sub("", value))
    if isinstance(value, list):
        return [fold_breaks(item) for item in value]
    return value


def parseable(data):
    """A copy of a rule document whose metadata line breaks are single spaces."""
    data = deepcopy(data)
    for key in METADATA_FIELDS:
        if key in data:
            data[key] = fold_breaks(data[key])
    return data


def artifact_name(source, profile, kind):
    prefix = "rules" if source == "sigmahq" else f"rules_{source}"
    base = f"{prefix}_linux" if profile == "linux" else f"{prefix}_windows_{profile}"
    return f"experimental/{base}_correlation.json" if kind == "correlations" else f"{base}.json"


def retired_artifacts(source, profiles):
    """Known severity variants, including files predating the release manifest."""
    profiles = set(profiles)
    if {"sysmon", "generic"} <= profiles:
        profiles.add("merged")
    return {
        artifact_name(source, profile, kind).removesuffix(".json") + suffix + ".json"
        for profile in profiles
        for kind in ("events", "correlations")
        for suffix in ("_medium", "_high")
    }


def pipeline_for(profile):
    # These upstream aliases refer to Windows event leaves. Zircolite uses
    # the leaf name and removes punctuation/spaces when flattening events.
    windows_fields = ProcessingPipeline(items=[ProcessingItem(
        FieldMappingTransformation({"EventXML.Address": "Address", "EventXML.Param3": "Param3",
                                    "New Value": "NewValue"}),
        identifier="zircolite_windows_fields",
    )])
    if profile == "sysmon":
        return sysmon_pipeline() + windows_logsource_pipeline() + windows_fields
    if profile == "generic":
        return windows_audit_pipeline() + windows_logsource_pipeline() + windows_fields
    if profile == "native":
        return windows_fields
    if profile == "linux_sysmon":
        return linux_sysmon_pipeline()
    if profile in ("linux", "other"):
        return ProcessingPipeline()
    raise ValueError(f"Unknown profile: {profile}")


@lru_cache
def logsource_conditions(profile):
    return tuple(condition for item in pipeline_for(profile).items
                 for condition in item.rule_conditions if isinstance(condition, LogsourceCondition))


def detection_fields(detection):
    if getattr(detection, "field", None):
        yield detection.field
    for item in getattr(detection, "detection_items", []):
        yield from detection_fields(item)


def applicable(rule, profile):
    if profile in ("linux_sysmon", "other"):
        return extra_applicable(rule.logsource, profile), ""
    product = rule.logsource.product
    if product != ("linux" if profile == "linux" else "windows"):
        return False, f"logsource product {product!r} is outside this profile"
    if profile in ("native", "linux"):
        return True, ""
    source = rule.logsource
    # Explicit Windows event fields need no invented Channel restriction.
    if any("Channel" in set(detection_fields(d)) for d in rule.detection.detections.values()):
        return True, ""
    if source.category is None and source.service is None:
        return True, ""
    for condition in logsource_conditions(profile):
        if condition.match(rule):
            return True, ""
    return False, "no mapping for logsource in this profile"


def sql_tokens(query):
    """Split SQL into string/identifier literals, words and single characters."""
    for match in re.finditer(r"'(?:''|[^'])*'|`(?:``|[^`])*`|\"(?:\"\"|[^\"])*\"|\w+|[^\s]", query):
        yield match.group()


def sql_regexes(query):
    """Read regex literals outside other SQL string/identifier literals."""
    previous = ""
    for token in sql_tokens(query):
        if previous.upper() == "REGEXP" and token.startswith("'"):
            yield token[1:-1].replace("''", "'")
        previous = token


def explain(connection, queries):
    """Compile each query without running it.

    The SQL is the converter's output under test, so it cannot be a bound
    parameter. It runs on a throwaway in-memory database, and sqlite3 refuses
    a second statement in one call.
    """
    for query in queries:
        connection.execute("EXPLAIN " + query).fetchall()  # nosemgrep: python.sqlalchemy.security.sqlalchemy-execute-raw-query.sqlalchemy-execute-raw-query


def validate_entry(entry):
    if entry.get("schema_version") != (3 if entry.get("fulltext") else 2):
        raise ValueError("Expected backend schema_version 2, or 3 for a keyword search")
    if not entry.get("id") or not entry.get("title") or entry.get("level") not in LEVELS:
        raise ValueError("Invalid required rule metadata")
    if not isinstance(entry.get("required_fields"), list):
        raise ValueError("Missing required_fields")
    if not isinstance(entry.get("rule"), list) or not entry["rule"]:
        raise ValueError("Rule contains no queries")
    validate_attack_tags(entry.get("tags", []))
    connection = sqlite3.connect(":memory:")
    # Do not let a missing double-quoted column silently become a string.
    connection.setconfig(sqlite3.SQLITE_DBCONFIG_DQS_DML, False)
    connection.create_function("regexp", 2, lambda p, v: bool(v is not None and re.search(p, str(v))))
    try:
        connection.execute("CREATE TABLE logs(row_id INTEGER PRIMARY KEY)")
        for query in entry["rule"]:
            for pattern in sql_regexes(query):
                re.compile(pattern)
        if entry.get("result_type") == "correlation":
            if sqlite3.sqlite_version_info < (3, 38):
                raise ValueError("Correlations require SQLite >=3.38")
            plan = entry["correlation_plan"]
            ensure_fields(connection, plan["required_fields"])
            explain(connection, entry["rule"])
            execute_plan(connection, plan, include_events=False)
        elif entry.get("result_type") == "event":
            if entry.get("source_table") != "logs":
                raise ValueError("Zircolite detection table must be logs")
            # Zircolite declares every column NOCASE; an explicit collation is
            # either redundant or changes what the rule matches.
            if any(token.upper() == "COLLATE" for query in entry["rule"] for token in sql_tokens(query)):
                raise ValueError("Event SQL must not name a collation")
            ensure_fields(connection, {"logs": entry["required_fields"]})
            explain(connection, entry["rule"])
        else:
            raise ValueError("Unknown result_type")
    finally:
        connection.close()


def identity(entry):
    # Backend-generated SQL is canonical. Do not collapse whitespace inside literals.
    return entry["id"], tuple(entry["rule"])


def sort_rules(rules):
    return sorted(rules, key=lambda r: (LEVELS.index(r["level"]), r["id"], tuple(r["rule"]), r["title"]))


def directory_identity(entry):
    """An entry of rulesets/, where Linux and macOS rules without a channel can share an ID and SQL."""
    return *identity(entry), entry["family"]


def deduplicate(rules, key=identity):
    found = {}
    for rule in rules:
        found.setdefault(key(rule), rule)
    return sort_rules(found.values())


def merge_rulesets(sysmon, generic):
    rules = deduplicate([*generic, *sysmon])
    variants = Counter(rule["id"] for rule in rules)
    generic_keys = {identity(rule) for rule in generic}
    return [dict(rule, title=rule["title"] + (
        " - Generic" if identity(rule) in generic_keys else " - Sysmon"
    )) if variants[rule["id"]] > 1 else rule for rule in rules]


def error_record(document, stage, profile, error):
    return {**document.location(), "stage": stage, "profile": profile, "error": str(error)}


def approved_failure(source, failure, exclusions, ignore=()):
    return any(matches(item, source, failure, ignore) for item in exclusions)


def reference_key(text):
    return re.sub(r"[\W_]+", "", str(text)).casefold()


def strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, (dict, list)):
        for item in value.values() if isinstance(value, dict) else value:
            yield from strings(item)


def chunks(documents):
    """Split a source's (position, document) pairs into parts that convert on their own.

    Its correlations share one part with every document they could refer to.
    Names match loosely: a document too many changes nothing, and one too few
    fails its correlation as undefined, which holds the source back.
    """
    correlations = {position for position, document in documents if "correlation" in document.data}
    references = {reference_key(part) for position, document in documents if position in correlations
                  for text in strings(document.data["correlation"]) for part in (text, *re.split(r"[\s()]+", text))}
    linked = {position for position, document in documents if position in correlations or any(
        reference_key(document.data[key]) in references for key in ("id", "name") if document.data.get(key))}
    together = [pair for pair in documents if pair[0] in linked]
    alone = [pair for pair in documents if pair[0] not in linked]
    return [part for part in (together, *(alone[i:i + CHUNK] for i in range(0, len(alone), CHUNK))) if part]


def parse_rule(document):
    rules = SigmaCollection.from_dicts([parseable(document.data)], resolve_references=False).rules
    if len(rules) != 1:
        raise ValueError("Expected one rule per adapted document")
    return rules[0]


def select_rules(parsed, profile, excluded_references):
    """Yield each rule's position, document and eligibility: (allowed, reason) or the exception raised."""
    by_reference = defaultdict(list)
    for _, rule, _ in parsed:
        for reference in {str(rule.id), rule.name} - {None, ""}:
            by_reference[reference].append(rule)
    eligibility = {}

    def eligible(rule, stack=()):
        key = id(rule)
        if key in eligibility:
            return eligibility[key]
        if key in stack:
            raise ValueError("Cyclic correlation reference")
        if not isinstance(rule, SigmaCorrelationRule):
            result = applicable(rule, profile)
        else:
            names = [ref.reference for ref in rule.rules] if rule.rules is not None else list(
                rule.condition.get_referenced_rules()
            )
            result = (True, "")
            for name in names:
                candidates = by_reference[name]
                if not candidates and name in excluded_references:
                    result = (False, "excluded correlation dependency: " + excluded_references[name])
                    continue
                if len(candidates) != 1:
                    raise ValueError(f"Correlation reference {name!r} has {len(candidates)} definitions")
                child = candidates[0]
                allowed, reason = eligible(child, (*stack, key))
                if not allowed:
                    result = (False, "correlation dependency outside profile: " + reason)
        eligibility[key] = result
        return result

    for position, rule, document in parsed:
        try:
            yield position, document, eligible(rule)
        except Exception as exc:
            yield position, document, exc


# The steps whose records a report lists one after the other, for each profile.
SELECTING, CONVERTING = 0, 1
CONTRADICTION = "can never match: contradictory Channel or EventID values in this profile"


def convert_profile(source, spec, parsed, profile, excluded_references, rename=False):
    """Convert one part of a source for one profile, with the columns of rulesets/ if `rename`.

    An entry comes with its position, whether it is a correlation, and what
    rulesets/ adds to it.
    """
    failures, exclusions, converted_entries = [], [], []
    selected, origins = [], {}
    for position, document, result in select_rules(parsed, profile, excluded_references):
        if isinstance(result, Exception):
            failures.append((SELECTING, position, error_record(document, "references", profile, result)))
        elif result[0]:
            # Conversion rewrites a rule, so each profile converts its own copy.
            # Parsing it again takes less time than copying the parsed one.
            rule = parse_rule(document)
            selected.append(rule)
            origins[id(rule)] = position, document
        else:
            exclusions.append((SELECTING, position,
                               {**document.location(), "profile": profile, "reason": result[1]}))
    # Only selected correlations may hide their dependencies. Eligibility
    # checks must not change the output of an otherwise standalone rule.
    collection = SigmaCollection(selected)
    collection.resolve_rule_references()
    paths, rule_paths, families = {}, {}, {}
    backend = sqliteBackend(pipeline_for(profile) + naming(paths) if rename else pipeline_for(profile),
                            timestamp_field="SystemTime", timestamp_format="iso", event_id_field="row_id",
                            fulltext_field=FULLTEXT)
    backend.init_processing_pipeline("zircolite")
    converted, reference_only = 0, 0
    for rule in collection:
        position, document = origins[id(rule)]
        # Converted already: pySigma puts the rules a correlation refers to before it.
        children = [child for child in selected if any(parent is rule for parent in child._backreferences)
                    ] if isinstance(rule, SigmaCorrelationRule) else []
        paths.clear()
        try:
            is_correlation = isinstance(rule, SigmaCorrelationRule)
            entries = (backend.convert_correlation_rule(rule, "zircolite") if is_correlation
                       else backend.convert_rule(rule, "zircolite"))
            converted += 1
            rule_paths[id(rule)] = {**paths, **{name: path for child in children
                                                for name, path in rule_paths.get(id(child), {}).items()}}
            families[id(rule)] = families.get(id(children[0]), "web") if children else family(
                {key: getattr(rule.logsource, key) for key in ("product", "category")})
            if not rule._output:
                reference_only += 1
                continue
        except Exception as exc:
            failures.append((CONVERTING, position, error_record(document, "convert", profile, exc)))
            continue
        bounds = [] if is_correlation else rule_bounds(rule)
        for index, entry in enumerate(entries):
            # One entry per condition. Such a rule detects nothing, and it
            # switches off Zircolite's event filter for its whole ruleset.
            if len(bounds) == len(entries) and bounds[index] is NEVER:
                exclusions.append((CONVERTING, position, {
                    **document.location(), "profile": profile,
                    "reason": CONTRADICTION}))
                continue
            try:
                # Attribution survives cross-source bundles such as rules_windows_all.json.
                entry.update(filename=document.path, source=source, license=spec["license"])
                validate_entry(entry)
            except Exception as exc:
                failures.append((CONVERTING, position, error_record(document, "validate", profile, exc)))
                continue
            extra = {"family": families[id(rule)]}
            if nested := {name: path for name, path in rule_paths[id(rule)].items() if name in entry["required_fields"]}:
                extra["field_paths"] = nested
            costs = [] if is_correlation or len(bounds) != len(entries) else rule_costs(
                entry, rule.detection.parsed_condition[index].parsed)
            if profile == "linux" and not is_correlation and rule.logsource.category in LINUX_SYSMON \
                    and not rule.logsource.service:
                costs.append("unbound")
            if costs:
                extra["cost"] = costs
            converted_entries.append((position, document, is_correlation, entry, extra))
    return failures, exclusions, converted_entries, {
        "eligible": len(selected), "converted": converted, "reference_only": reference_only}


def convert_chunk(source, spec, documents, excluded_references):
    """Convert one part of a source for each profile, in a worker process or in this one.

    Failures and exclusions carry their step and position, and entries their
    position, so finish_source can restore the source's order.
    """
    parsed, unparsed = [], []
    for position, document in documents:
        try:
            parsed.append((position, parse_rule(document), document))
        except Exception as exc:
            unparsed.append((position, error_record(document, "parse", "*", exc)))
    profiles = {}
    for profile in all_profiles(spec):
        published = profile in top_level_profiles(spec)
        failures, exclusions, entries, counts = convert_profile(
            source, spec, parsed, profile, excluded_references, rename=not published)
        events, correlations = [], []
        if published:
            for position, document, is_correlation, entry, _ in entries:
                if entry["schema_version"] == 3:
                    exclusions.append((CONVERTING, position, {
                        **document.location(), "profile": profile,
                        "reason": "keyword search: published in rulesets/ only"}))
                else:
                    (correlations if is_correlation else events).append((position, entry))
            if any(column(field) != field for *_, entry, _ in entries for field in columns_read(entry)):
                more, _, entries, _ = convert_profile(source, spec, parsed, profile, excluded_references, rename=True)
                failures += [failure for failure in more if failure not in failures]
        elif profile not in spec["profiles"]:
            # Broken references fail in the source's own profiles too, which
            # also report the rules outside them.
            failures = [item for item in failures if item[0] != SELECTING]
            exclusions = [item for item in exclusions if item[0] != SELECTING]
        profiles[profile] = {
            "failures": failures, "exclusions": exclusions, "events": events, "correlations": correlations,
            "directory": [(position, {**entry, **extra, "profiles": [profile]}) for position, *_, entry, extra in entries],
            "counts": counts}
    recovered, failed = recover(parsed, profiles)
    unparsed += failed
    for adaptation, rules in recovered.items():
        for profile, result in profiles.items():
            failures, exclusions, entries, _ = convert_profile(source, spec, rules, profile, {}, rename=True)
            result["failures"] += failures
            result["exclusions"] += [item for item in exclusions if item[0] != SELECTING]
            result["directory"] += [(position, {**entry, **extra, "profiles": [profile], "adapted": adaptation})
                                    for position, *_, entry, extra in entries]
    return unparsed, profiles


def recover(parsed, profiles):
    """Rewrite the rules that publish nothing as written, by adaptation, for rulesets/.

    A rewritten rule that fails is reviewed like any other. A rule without a
    rewrite stays out, as its own failure or exclusion already says.
    """
    recovered, failed = {name: [] for name in ADAPTATIONS}, []
    contradicted = {position for result in profiles.values() for _, position, record in result["exclusions"]
                    if record["reason"] == CONTRADICTION}
    published = {position for result in profiles.values() for position, _ in result["directory"]}
    for position, _, document in parsed:
        if "correlation" in document.data:
            continue
        try:
            if names_no_platform(document.data["logsource"]):
                adaptation, rewritten = "platform", for_each_platform(document.data, parse_rule(document))
            elif position in contradicted - published:
                own = with_own_events(document.data, rule_bounds(parse_rule(document)))
                adaptation, rewritten = "log-source", [own] if own else []
            else:
                adaptation = "aggregation"
                rewritten = count_as_correlation(document.data, f"{document.path}#{document.document}") or []
            for data in rewritten:
                copy = Document(document.path, document.sha256, document.document, data)
                recovered[adaptation].append((position, parse_rule(copy), copy))
        except Exception as exc:
            failed.append((position, error_record(document, "parse", "*", exc)))
    return {adaptation: rules for adaptation, rules in recovered.items() if rules}, failed


def top_level_profiles(spec):
    """The profiles a source publishes outside rulesets/, for Zircolite 4.12 and older."""
    return () if spec.get("rulesets_only") else spec["profiles"]


def all_profiles(spec):
    """The profiles a source names, then those converted for rulesets/ whatever the source."""
    return [*spec["profiles"], *(profile for profile in EXTRA_PROFILES if profile not in spec["profiles"])]


def columns_read(entry):
    """An entry's columns without those the backend adds itself."""
    return set(entry["required_fields"]) - {FULLTEXT, "SystemTime", "row_id"}


def merge_profiles(rules):
    """One entry per rule, family and SQL, with every profile that converts to it."""
    found = {}
    for rule in rules:
        first = found.setdefault(directory_identity(rule), rule)
        first["profiles"] = sorted({*first["profiles"], *rule["profiles"]})
    return list(found.values())


def start_source(source, spec, root, pool=None):
    """Read a source and start converting its parts in the pool; without one, finish_source converts them."""
    documents, failures, ignored = read_documents(root, spec, pool)
    report = {"source": source, "input_documents": len(documents), "ignored": ignored,
              "exclusions": [], "failures": failures, "provenance": [], "profiles": {}}
    adapted, unadapted, excluded_references = [], [], {}
    for index, original in enumerate(documents):
        try:
            variants = adapt(original, spec)
        except Exception as exc:
            unadapted.append(((index, 0), error_record(original, "adapt", "*", exc)))
            continue
        for variant, document in enumerate(variants):
            report["provenance"].append({**document.location(), "id": document.data.get("id"),
                                         "adaptations": document.changes})
            reason = template_reason(document, spec)
            if document.data.get("status") in ("deprecated", "unsupported"):
                reason = "excluded upstream status: " + document.data["status"]
            if reason:
                report["exclusions"].append({**document.location(), "profile": "*", "reason": reason})
                for reference in (document.data.get("id"), document.data.get("name")):
                    if reference:
                        excluded_references[reference] = reason
                continue
            adapted.append(((index, variant), document))
    return report, unadapted, [later(pool, convert_chunk, source, spec, part, excluded_references)
                               for part in chunks(adapted)]


def finish_source(source, spec, exclusions, started):
    """Put the converted parts back in source order, and review the failures.

    Returns the top-level rulesets by profile, the report, and the rules for rulesets/.
    """
    report, unadapted, parts = started
    results = [part() for part in parts]
    in_order = lambda records: [record[-1] for record in sorted(records, key=lambda item: item[:-1])]
    report["failures"] += in_order([*unadapted, *(item for unparsed, _ in results for item in unparsed)])
    outputs, directory = {}, []
    for profile in all_profiles(spec):
        pieces = [profiles[profile] for _, profiles in results]
        gather = lambda key: in_order([item for piece in pieces for item in piece[key]])
        report["failures"] += gather("failures")
        report["exclusions"] += gather("exclusions")
        # In source order, so the same duplicate always survives.
        rules = gather("directory")
        directory += rules
        report["profiles"][profile] = {key: sum(piece["counts"][key] for piece in pieces)
                                       for key in ("eligible", "converted", "reference_only")}
        if profile in top_level_profiles(spec):
            outputs[profile] = {kind: deduplicate(gather(kind)) for kind in ("events", "correlations")}
            report["profiles"][profile].update({kind: len(rules) for kind, rules in outputs[profile].items()})
        else:
            report["profiles"][profile].update(rulesets_only=len(rules))
    for failure in report["failures"]:
        failure.update(approval(source, failure, exclusions))
    report["status"] = "failed" if any(not f["approved"] for f in report["failures"]) else "validated"
    if not any(result["events"] or result["correlations"] for result in outputs.values()) and not (
            spec.get("rulesets_only") and directory):
        report["status"] = "failed"
        report["error"] = "Source produced no validated rules"
    return outputs, report, merge_profiles(directory)


def compile_source(source, spec, root, exclusions, pool=None):
    """The top-level rulesets and the report of one source."""
    return finish_source(source, spec, exclusions, start_source(source, spec, root, pool))[:2]


def without_channel(artifacts):
    """IDs of the Windows detections that any channel's events could match."""
    return sorted({rule["id"] for rules in artifacts.values() for rule in rules
                   if rule["result_type"] == "event" and rule["logsource"].get("product") == "windows"
                   and not rule["channel"]})


def artifact_rules(source, outputs, official):
    """Keep source namespaces separate and remove only exact official duplicates."""
    result, overlap = {}, {}
    for profile, categories in outputs.items():
        for kind, rules in categories.items():
            keys = {identity(rule) for rule in official.get(profile, {}).get(kind, [])}
            kept = [rule for rule in rules if identity(rule) not in keys]
            overlap[f"{profile}/{kind}"] = len(rules) - len(kept)
            result.setdefault(profile, {})[kind] = kept
    if "sysmon" in result and "generic" in result:
        result["merged"] = {
            kind: merge_rulesets(result["sysmon"][kind], result["generic"][kind])
            for kind in ("events", "correlations")
        }
    artifacts = {}
    for profile, kinds in result.items():
        for kind, rules in kinds.items():
            if not rules and (source != "sigmahq" or kind == "correlations"):
                continue
            artifacts[artifact_name(source, profile, kind)] = rules
    return artifacts, overlap
