"""Build and check rulesets/, the rulesets of Zircolite versions after 4.12.

One file per log source family instead of one per source and profile. Each rule
is an entry on its own line that says where it comes from, which profiles it is
for and, in an -extended file, why it costs more than the others. The top-level
release manifest never lists these files, because older versions install what it
lists.
"""

import json
from collections import Counter

from rule_budget import with_measured
from rule_conversion import deduplicate, directory_identity
from rule_cost import COSTS
from rule_families import FAMILIES
from rule_recovery import ADAPTATIONS
from rule_sources import digest

DIRECTORY = "rulesets"
MANIFEST = f"{DIRECTORY}/manifest.json"
CORRELATIONS = "correlations.json"
LAYOUT = 2


def file_name(rule):
    if rule["result_type"] == "correlation":
        return CORRELATIONS
    return f"{rule['family']}{'-extended' if rule.get('cost') else ''}.json"


def rule_lines(rules):
    """One rule per line: smaller than indented JSON, and a changed rule is one line of a diff."""
    return ("[\n" + ",\n".join(json.dumps(rule, sort_keys=True, separators=(",", ":")) for rule in rules) + "\n]\n").encode()


def read_directory(output):
    """The manifest and the rules of each file, verified against it; (None, {}) before the first release."""
    path = output / MANIFEST
    if not path.exists():
        return None, {}
    manifest, files = json.loads(path.read_bytes()), {}
    if manifest.get("layout") != LAYOUT:
        raise ValueError(f"{MANIFEST} has layout {manifest.get('layout')!r}, not {LAYOUT}")
    found = {item.name for item in (output / DIRECTORY).glob("*.json")} - {"manifest.json"}
    if found != manifest["files"].keys():
        raise ValueError(f"{DIRECTORY}/ and its manifest list different files: "
                         + ", ".join(sorted(found ^ manifest["files"].keys())))
    for name, details in manifest["files"].items():
        raw = (output / DIRECTORY / name).read_bytes()
        if digest(raw) != details["sha256"]:
            raise ValueError(f"Artifact hash mismatch: {DIRECTORY}/{name}")
        files[name] = json.loads(raw)
        if len(files[name]) != details["rules"]:
            raise ValueError(f"Rule count mismatch: {DIRECTORY}/{name}")
    return manifest, files


def verify_directory(output, release):
    """The rules of each file, after checking what the files promise and that their sources are the release's."""
    manifest, files = read_directory(output)
    if manifest is None:
        return files
    if missing := unpublished(release, manifest["sources"]):
        raise ValueError(f"{DIRECTORY}/ lacks {', '.join(missing)}; regenerate the rulesets")
    for name, details in manifest["sources"].items():
        published = release["sources"].get(name, {})
        if any(details[key] != published.get(key) for key in ("revision", "status")):
            raise ValueError(f"{MANIFEST} and the release manifest disagree on {name}")
    seen = Counter()
    for name, rules in files.items():
        for rule in rules:
            if rule["source"] not in manifest["sources"] or file_name(rule) != name:
                raise ValueError(f"{rule['id']} does not belong in {DIRECTORY}/{name}")
            if (not rule["profiles"] or not set(rule.get("cost", [])) <= COSTS.keys()
                    or rule.get("adapted") not in (None, *ADAPTATIONS)):
                raise ValueError(f"{rule['id']} has unknown profiles, costs or adaptations in {DIRECTORY}/{name}")
            # One such rule makes Zircolite read every event of a run.
            if name == "windows.json" and (not rule["channel"] or rule["schema_version"] == 3):
                raise ValueError(f"{rule['id']} would switch off the event filter for {DIRECTORY}/{name}")
            seen[directory_identity(rule)] += 1
    if repeated := [rule_id for (rule_id, *_), count in seen.items() if count > 1]:
        raise ValueError(f"{repeated[0]} is published twice in {DIRECTORY}/")
    return files


def unpublished(release, sources):
    """Current sources missing from `sources`. One that failed may never have been converted for rulesets/."""
    return sorted(name for name, details in release["sources"].items()
                  if details["status"] == "current" and name not in sources)


def kept_as_is(source, release, directory, changed):
    """Whether rulesets/ holds what converting this source again would publish there.

    It does not when a source publishing some of the same rules has changed
    since: that one may have dropped a rule which this one left to it.
    """
    details = directory["sources"].get(source)
    return details is not None and details["revision"] == release["sources"][source].get("revision") and not any(
        owner in changed or release["sources"].get(owner, {}).get("revision") != revision
        for owner, revision in details["yields_to"].items())


def source_rules(files):
    """The published rules of each source, to keep those of sources that were not converted again."""
    result = {}
    for rules in files.values():
        for rule in rules:
            result.setdefault(rule["source"], []).append(rule)
    return result


def directory_files(release, rules, yielded=None, measured=None):
    """The files of rulesets/ for each source's rules, SigmaHQ's first wherever two sources publish the same one.

    The other sources' copies of a rule SigmaHQ publishes are left out even when
    they differ: they have its ID, and are most often older versions of it.
    `yielded` holds the recorded `yields_to` of sources whose rules come from
    the published files, which no longer contain the rules they left out.
    `measured` holds the costs of the rules over the budget, by SQL.
    """
    ordered = sorted(rules, key=lambda source: (source != "sigmahq", source))
    official = {rule["id"] for rule in rules.get("sigmahq", [])}
    owner, yields, kept = {}, {source: {} for source in ordered}, []
    for source in ordered:
        for rule in rules[source]:
            first = "sigmahq" if rule["id"] in official else owner.setdefault(directory_identity(rule), source)
            if first == source:
                kept.append(rule)
            else:
                yields[source][first] = release["sources"][first].get("revision")
    grouped = {}
    for rule in deduplicate(kept, directory_identity):
        rule = with_measured(rule, measured or {})
        grouped.setdefault(file_name(rule), []).append(rule)
    files = {name: rule_lines(entries) for name, entries in sorted(grouped.items())}
    counts = {source: {} for source in ordered}
    for name, entries in sorted(grouped.items()):
        for source, count in sorted(Counter(rule["source"] for rule in entries).items()):
            counts[source][name] = count
    manifest = {
        "layout": LAYOUT,
        "files": {name: {"sha256": digest(files[name]), "rules": len(grouped[name])} for name in files},
        "families": FAMILIES, "costs": COSTS, "adaptations": ADAPTATIONS,
        "sources": {source: {
            **{key: release["sources"][source].get(key) for key in ("repository", "revision", "status", "license", "tools")},
            "license_file": f"licenses/{source}.txt", "rules": counts[source],
            # The sources, at these revisions, that publish some of the same rules instead of this one.
            "yields_to": {**yields[source], **(yielded or {}).get(source, {})}} for source in sorted(rules)},
    }
    return {**{f"{DIRECTORY}/{name}": raw for name, raw in files.items()},
            MANIFEST: (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()}
