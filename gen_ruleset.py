"""Generate independently validated, reproducible Zircolite rulesets."""

import argparse
import importlib.metadata
import json
import multiprocessing
import os
import platform
import re
import shutil
import sqlite3
import sys
import tempfile
from concurrent.futures import BrokenExecutor, ProcessPoolExecutor, ThreadPoolExecutor
from contextlib import nullcontext
from copy import deepcopy
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from exclusion_records import check_exclusions
from rule_budget import check_costs, measured_costs
from rule_bundles import windows_all_files
from rule_conversion import (artifact_name, artifact_rules, finish_source, retired_artifacts, start_source,
                             without_channel)
from rule_directory import DIRECTORY, directory_files, kept_as_is, read_directory, source_rules, unpublished
from rule_sources import digest, fetch_source, json_bytes, local_revision, resolve_revision
from ruleset_stats import update_readme_stats, verify_release

ROOT = Path(__file__).resolve().parent
PACKAGES = ("pysigma", "pysigma-backend-sqlite", "pysigma-pipeline-sysmon", "pysigma-pipeline-windows")
# A source failed and kept its previous rules. Distinct from 1, which an
# uncaught exception also exits with, so CI can tell the two apart.
SOURCES_FAILED = 3
DOWNLOADS = 8  # sources fetched at the same time
# The code that decides what a source publishes.
GENERATOR = ("gen_ruleset.py", "exclusion_records.py", "rule_bounds.py", "rule_budget.py", "rule_conversion.py",
             "rule_cost.py", "rule_directory.py", "rule_families.py", "rule_recovery.py", "rule_sources.py")


def read_json(path, default):
    return json.loads(path.read_text()) if path.exists() else default


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_bytes(json_bytes(value))
    temporary.replace(path)


def promote(output, files, previous):
    """Stage a complete source, then replace it, rolling back on an I/O failure."""
    paths = set(files) | set(previous)
    for name in paths:
        if Path(name).is_absolute() or ".." in Path(name).parts:
            raise ValueError("Unsafe artifact path")
    before = {name: (output / name).read_bytes() if (output / name).exists() else None for name in paths}
    with tempfile.TemporaryDirectory(prefix=".rules-stage-", dir=output) as temporary:
        staging = Path(temporary)
        for name, data in files.items():
            destination = staging / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(data)
        try:
            for name in sorted(paths):
                destination = output / name
                if name in files:
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    os.replace(staging / name, destination)
                elif destination.exists():
                    destination.unlink()
        except Exception:
            for name, data in before.items():
                destination = output / name
                if data is None:
                    destination.unlink(missing_ok=True)
                else:
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    destination.write_bytes(data)
            raise


def existing_official(output, manifest):
    official, hashes = {}, {}
    details = manifest["sources"].get("sigmahq")
    for profile in ("sysmon", "generic", "linux"):
        official[profile] = {}
        for kind in ("events", "correlations"):
            name = artifact_name("sigmahq", profile, kind)
            official[profile][kind] = []
            if details is not None and name not in details.get("artifacts", {}):
                continue
            path = output / name
            if details is None and not path.exists():
                continue
            raw = path.read_bytes()
            hashes[name] = digest(raw)
            if details is not None and hashes[name] != details["artifacts"][name]:
                raise ValueError(f"Official baseline artifact hash mismatch: {name}")
            official[profile][kind] = json.loads(raw)
    return official, {"repository": (details or {}).get("repository", "SigmaHQ/sigma"),
                      "revision": (details or {}).get("revision"), "artifacts": hashes}


def rebuild_windows_all(output):
    """Atomically publish the bundle and its lineage after source promotions."""
    manifest = read_json(output / "release-manifest.json", {"sources": {}})
    files, details = windows_all_files(output, manifest)
    previous = manifest.get("aggregates", {}).get("windows_all", {})
    if details is None and not previous:
        return
    if details is None:
        del manifest["aggregates"]["windows_all"]
    else:
        manifest.setdefault("aggregates", {})["windows_all"] = details
    promote(output, {**files, "release-manifest.json": json_bytes(manifest)}, previous.get("artifacts", {}))


def worker_pool(jobs):
    """Processes that convert parts of sources, or None to convert them in this one."""
    if jobs < 2:
        return nullcontext()
    if "forkserver" not in multiprocessing.get_all_start_methods():
        return ProcessPoolExecutor(jobs)
    context = multiprocessing.get_context("forkserver")
    # Import pySigma once rather than in every worker.
    context.set_forkserver_preload(["rule_conversion"])
    return ProcessPoolExecutor(jobs, mp_context=context)


@dataclass
class Attempt:
    """A source fetched and converting ahead of its turn to be promoted."""
    revision: str | None = None
    license: bytes = b""
    started: tuple | None = None
    error: Exception | None = None


def attempt_source(source, spec, cache, local_root, revision, pool):
    attempt = Attempt()
    try:
        if local_root is not None:
            root = Path(local_root).resolve()
            attempt.revision = local_revision(root, spec)
        else:
            root, attempt.revision = fetch_source(spec, cache / source, revision)
        attempt.license = (root / spec["license_file"]).read_bytes()
        if not attempt.license.strip():
            raise ValueError("Source license is empty")
        attempt.started = start_source(source, spec, root, pool)
    except Exception as exc:
        # Raised again on the source's turn, where a failure keeps its previous rules.
        attempt.error = exc
    return attempt


def environment():
    """The code and packages that turn a source into published files."""
    return {"python": platform.python_version(), "sqlite": sqlite3.sqlite_version,
            "packages": sorted({f"{package.name}=={package.version}" for package in importlib.metadata.distributions()}),
            "generator": {name: digest((ROOT / name).read_bytes()) for name in GENERATOR}}


def inputs_digest(spec, revision, exclusions, baseline, tools):
    """Identifies everything a source's published files depend on."""
    return digest(json_bytes({"spec": spec, "revision": revision, "exclusions": exclusions,
                              "official_baseline": baseline, "environment": tools}))


def intact(output, source, spec, details):
    """Whether a source's files are exactly those its last validated run published."""
    report = read_json(output / "reports" / f"{source}.json", {})
    return report.get("status") == "validated" and report.get("revision") == details["revision"] and all(
        (output / name).is_file() and digest((output / name).read_bytes()) == expected
        for name, expected in details["artifacts"].items()
    ) and not any((output / name).exists() for name in retired_artifacts(source, spec["profiles"]))


def unchanged_sources(registry, sources, output, manifest, exclusions, local_roots, revisions, tools):
    """Sources that would publish the same files again, and the revisions read to find out."""
    published = {source: details for source in sources if (details := manifest["sources"].get(source, {})).get(
        "status") == "current" and details.get("inputs_digest")}

    def current_revision(source):
        try:
            if source in local_roots:
                return local_revision(Path(local_roots[source]).resolve(), registry[source])
            return revisions.get(source) or resolve_revision(registry[source]["repository"], registry[source]["branch"])
        except Exception:
            return None  # The source is fetched, and reports the error on its turn.

    with ThreadPoolExecutor(DOWNLOADS) as threads:
        found = dict(zip(published, threads.map(current_revision, published), strict=True))
    found = {source: revision for source, revision in found.items() if revision}

    def unchanged(source, baseline):
        return source in found and intact(output, source, registry[source], published[source]) and published[source][
            "inputs_digest"] == inputs_digest(registry[source], found[source], exclusions, baseline, tools)

    result = set()
    # Every other source is compared with the official rules, so new ones rebuild them all.
    if "sigmahq" not in sources or unchanged("sigmahq", None):
        result = {"sigmahq"} & set(sources)
        try:
            _, baseline = existing_official(output, manifest)
            result |= {source for source in found if source != "sigmahq" and unchanged(source, baseline)}
        except (OSError, ValueError):
            pass
    directory, _ = published_directory(output)
    if directory is None:
        result = set()
    changed = set(sources) - result
    result = {source for source in result if kept_as_is(source, manifest, directory, changed)}
    return result, {source: revision for source, revision in found.items() if source not in local_roots}


def published_directory(output):
    """The verified manifest and files of rulesets/, or (None, {}) when they have to be built from every source."""
    try:
        return read_directory(output)
    except (OSError, ValueError, KeyError) as exc:
        print(f"rulesets/ cannot be reused: {exc}", file=sys.stderr, flush=True)
        return None, {}


def rebuild_directory(output, converted, costs=()):
    """Publish rulesets/ from the sources converted in this run and the published rules of the others.

    The measured costs apply here to all of them, so a change to costs.json converts nothing again.
    """
    release = read_json(output / "release-manifest.json", {"sources": {}})
    directory, files = published_directory(output)
    published = {source: details["yields_to"] for source, details in (directory or {"sources": {}})["sources"].items()
                 if source in release["sources"] and source not in converted}
    if missing := unpublished(release, {*converted, *published}):
        print(f"rulesets/ is not updated: it also needs {', '.join(missing)}. Run without --sources.",
              file=sys.stderr, flush=True)
        return
    rules = {**converted, **{source: source_rules(files).get(source, []) for source in published}}
    if not any(rules.values()):
        return
    promote(output, directory_files(release, rules, published, measured_costs(costs)),
            [path.relative_to(output).as_posix() for path in (output / DIRECTORY).glob("*.json")])


def generate(registry, sources, output, cache, exclusions, local_roots=None, revisions=None, audit=False,
             jobs=1, full=False, costs=()):
    """Publish each source, or keep its files when it would publish the same ones again."""
    output.mkdir(parents=True, exist_ok=True)
    manifest_path = output / "release-manifest.json"
    manifest = read_json(manifest_path, {"schema_version": 1, "sources": {}})
    tools = {package: importlib.metadata.version(package) for package in PACKAGES}
    tools.update(python=platform.python_version(), sqlite=sqlite3.sqlite_version)
    local_roots, revisions, built_with = local_roots or {}, revisions or {}, environment()
    # Official output is the comparison baseline, including during a source-only run.
    ordered = sorted(sources, key=lambda name: (name != "sigmahq", name))
    unchanged = set()
    if not (audit or full):
        unchanged, found = unchanged_sources(
            registry, ordered, output, manifest, exclusions, local_roots, revisions, built_with)
        revisions = {**found, **revisions}
        for source in sorted(unchanged):
            print(f"[{source}] Unchanged since its last validated run; published files kept", flush=True)
    changed = [source for source in ordered if source not in unchanged]
    with worker_pool(jobs if changed else 1) as pool, ThreadPoolExecutor(DOWNLOADS) as threads:
        attempts = {source: threads.submit(attempt_source, source, registry[source], cache, local_roots.get(source),
                                           revisions.get(source), pool) for source in changed}
        failed, converted = publish_sources(registry, attempts, output, manifest, exclusions, tools, built_with, audit)
    if not audit:
        rebuild_windows_all(output)
        rebuild_directory(output, converted, costs)
        if (output / "README.md").exists():
            update_readme_stats(output)
    return failed


def publish_sources(registry, attempts, output, manifest, exclusions, tools, built_with, audit):
    """Promote the attempted sources one at a time, so that a failure leaves the others alone.

    Returns the sources that failed, and the rules of the others for rulesets/.
    """
    manifest_path = output / "release-manifest.json"
    official, official_baseline = None, None
    failed, converted = [], {}
    for source, pending in attempts.items():
        spec = registry[source]
        previous = manifest["sources"].get(source, {})
        revision, reported = None, False
        now = datetime.now(UTC).isoformat(timespec="seconds")
        print(f"[{source}] Fetching and validating", flush=True)
        try:
            if source != "sigmahq" and official is None:
                official, official_baseline = existing_official(output, manifest)
            attempt = pending.result()
            revision = attempt.revision
            if attempt.error is not None:
                raise attempt.error
            outputs, report, rules = finish_source(source, spec, exclusions, attempt.started)
            report.update(repository=spec["repository"], revision=revision, tools=tools)
            if source != "sigmahq":
                report["official_baseline"] = official_baseline
            artifacts, overlaps = artifact_rules(source, outputs, {} if source == "sigmahq" else official)
            report["official_duplicates_removed"] = overlaps
            report["artifacts"] = {name: len(rules) for name, rules in artifacts.items()}
            if report["status"] != "validated":
                write_json(output / "reports" / f"{source}.json", report)
                reported = True
                reason = report.get("error") or f"{sum(not item['approved'] for item in report['failures'])} unexpected failures"
                raise ValueError(f"{reason}; see reports/{source}.json")
            files = {name: json_bytes(rules) for name, rules in artifacts.items()}
            files[f"licenses/{source}.txt"] = attempt.license
            # The successful report is kept with its rules; the latest attempt is separate.
            # Drift is a pending re-pin, not provenance: re-pinning must not change it.
            files[f"provenance/{source}.json"] = json_bytes({**report, "failures": [
                {key: value for key, value in failure.items() if key != "drifted"} for failure in report["failures"]]})
            hashes = {name: digest(data) for name, data in files.items()}
            if not audit:
                same = previous.get("revision") == revision and previous.get("artifacts") == hashes
                candidate = deepcopy(manifest)
                candidate["sources"][source] = {
                    "status": "current", "repository": spec["repository"], "revision": revision,
                    "license": spec["license"], "tools": tools, "artifacts": hashes,
                    "rule_counts": report["artifacts"],
                    "last_success": previous["last_success"] if same else now,
                    "inputs_digest": inputs_digest(spec, revision, exclusions, report.get("official_baseline"), built_with),
                }
                if unfiltered := without_channel(artifacts):
                    candidate["sources"][source]["without_channel"] = unfiltered
                promote(output, {**files, "release-manifest.json": json_bytes(candidate),
                                 f"reports/{source}.json": json_bytes(report)},
                        set(previous.get("artifacts", {})) | retired_artifacts(source, spec["profiles"]))
                manifest = candidate
                converted[source] = rules
            else:
                write_json(output / "reports" / f"{source}.json", report)
            if source == "sigmahq":
                official = outputs
                official_baseline = {
                    "repository": spec["repository"], "revision": revision,
                    "artifacts": {name: hashes[name] for profile in outputs for kind in outputs[profile]
                                  if (name := artifact_name(source, profile, kind)) in artifacts},
                }
            print(f"[{source}] Validated {sum(p.get('events', 0) for p in report['profiles'].values())} detections and "
                  f"{sum(p.get('correlations', 0) for p in report['profiles'].values())} correlations across profiles, "
                  f"{len(rules)} entries for rulesets/", flush=True)
        except BrokenExecutor:
            # A worker died, which says nothing about this source: stop, as a crash in this process would.
            raise
        except Exception as exc:
            failed.append(source)
            error = str(exc) or type(exc).__name__
            # Keep the detailed report this attempt wrote; replace any older one.
            # Without a revision nothing was fetched, so the previous report
            # still describes the rules on offer.
            if not reported and revision is not None:
                write_json(output / "reports" / f"{source}.json",
                           {"source": source, "status": "failed", "revision": revision, "error": error})
            if not audit:
                manifest["sources"][source] = {
                    **previous, "status": "stale" if previous.get("artifacts") else "unavailable",
                    "repository": spec["repository"], "failed_revision": revision,
                    "last_attempt": now, "error": error,
                }
                write_json(manifest_path, manifest)
            print(f"[{source}] FAILED: {error}; previous rules retained", file=sys.stderr, flush=True)
    return failed, converted


def manifest_revisions(path):
    """Published Git revisions, so a run can reproduce a release's inputs."""
    sources = json.loads(Path(path).read_bytes()).get("sources", {})
    return {name: details["revision"] for name, details in sources.items()
            if re.fullmatch(r"[0-9a-f]{40}", details.get("revision") or "")}


def prune_cache(cache, manifest):
    """Remove snapshots the manifest no longer records as published or failed."""
    keep = {details.get(key) for details in manifest.get("sources", {}).values()
            for key in ("revision", "failed_revision")}
    removed = []
    for snapshot in sorted(cache.glob("*/*")):
        if snapshot.is_dir() and re.fullmatch(r"[0-9a-f]{40}", snapshot.name) and snapshot.name not in keep:
            shutil.rmtree(snapshot)
            removed.append(snapshot.relative_to(cache).as_posix())
    return removed


def assignments(values):
    result = {}
    for value in values:
        name, separator, content = value.partition("=")
        if not separator or not name or not content:
            raise ValueError("Expected SOURCE=VALUE")
        result[name] = content
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sources", nargs="+", help="Registry source names; default: all")
    parser.add_argument("--output-dir", type=Path, default=ROOT)
    parser.add_argument("--cache-dir", type=Path, default=ROOT / ".cache" / "rule-sources")
    parser.add_argument("--registry", type=Path, default=ROOT / "sources.json")
    parser.add_argument("--exclusions", type=Path, default=ROOT / "exclusions.json")
    parser.add_argument("--costs", type=Path, default=ROOT / "costs.json")
    parser.add_argument("--source-root", action="append", default=[], metavar="SOURCE=PATH",
                        help="Explicit local input override, recorded with a content hash")
    parser.add_argument("--revision", action="append", default=[], metavar="SOURCE=SHA",
                        help="Fetch an immutable revision instead of resolving the branch")
    parser.add_argument("--revisions-from", type=Path, metavar="MANIFEST",
                        help="Fetch the revisions a release manifest records; default sources: those pinned")
    parser.add_argument("--jobs", type=int, default=min(8, os.process_cpu_count() or 1), metavar="N",
                        help="Processes that convert rules (default: one per CPU, at most 8)")
    parser.add_argument("--full", action="store_true",
                        help="Regenerate sources whose published files are up to date as well")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--audit", action="store_true", help="Write validation reports only; never publish rules")
    mode.add_argument("--verify-release", action="store_true", help="Verify published hashes, counts, and README statistics and exit")
    mode.add_argument("--update-readme-stats", action="store_true", help="Refresh the README summary and docs/dashboard.md from verified local artifacts and exit")
    mode.add_argument("--prune-cache", action="store_true", help="Remove cached snapshots the release manifest no longer uses and exit")
    args = parser.parse_args()
    if args.verify_release:
        verify_release(args.output_dir.resolve())
        return 0
    if args.update_readme_stats:
        update_readme_stats(args.output_dir.resolve())
        return 0
    if args.prune_cache:
        manifest = read_json(args.output_dir.resolve() / "release-manifest.json", {"sources": {}})
        for name in prune_cache(args.cache_dir.resolve(), manifest):
            print(f"Removed cached snapshot {name}")
        return 0
    registry = read_json(args.registry, {})
    roots, revisions = assignments(args.source_root), assignments(args.revision)
    if args.revisions_from:
        pinned = {name: revision for name, revision in manifest_revisions(args.revisions_from).items()
                  if name in registry and name not in roots}
        revisions = {**pinned, **revisions}
    selected = args.sources or [name for name in registry
                                if not args.revisions_from or name in revisions or name in roots]
    unknown = (set(selected) | roots.keys() | revisions.keys()) - registry.keys()
    if unknown:
        parser.error("Unknown sources: " + ", ".join(sorted(unknown)))
    if roots.keys() & revisions.keys():
        parser.error("Use either a local root or a remote revision for each source")
    # A malformed record must stop the run, not quietly approve or block a source.
    exclusions = read_json(args.exclusions, [])
    check_exclusions(exclusions)
    costs = read_json(args.costs, [])
    check_costs(costs)
    failed = generate(registry, selected, args.output_dir.resolve(), args.cache_dir.resolve(),
                      exclusions, roots, revisions, args.audit, jobs=args.jobs, full=args.full, costs=costs)
    return SOURCES_FAILED if failed else 0


if __name__ == "__main__":
    sys.exit(main())
