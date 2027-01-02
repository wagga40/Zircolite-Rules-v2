# Maintenance

## Toolchain

Conversion uses pySigma-backend-sqlite 2.3.0 on pySigma 2.1.2, with the Windows and Sysmon pipelines 3.0.0, and Python 3.14. Versions are locked in `pdm.lock`, and the versions behind each source are recorded in `release-manifest.json`.

In the generic profile, pipeline-windows 3.0 maps registry rules to Security event 4657. A rule that needs `EventType`, `NewName` or `User`, which 4657 lacks, is excluded there by the `audit-4657-unmapped-fields` class record and still publishes in the Sysmon profile.

```bash
pdm sync --no-self -G test
pdm run check      # the tests, then --verify-release; set SQLITE_MIN_BINARY to a SQLite 3.38 CLI for its tests
pdm run generate   # fetch, validate, and publish every source that changed
```

## Commands

`pdm run --list` shows every shortcut. Arguments after one are appended, as in `pdm run audit --sources tsale`.

| Task | Command |
|---|---|
| Report on the published revisions without publishing | `pdm run audit` |
| Propose exclusion updates from that report, or draft records for its new failures | `pdm run baseline`, `pdm run draft` |
| Reproduce the published inputs into `build/repro` | `pdm run repro` |
| Compare the release with `build/repro` rule by rule | `pdm run diff` |
| Refresh the README summary, dashboard, and figures | `pdm run stats` |
| Update one source | `pdm run generate --sources hayabusa` |
| Regenerate sources that are up to date as well | `pdm run generate --full` |
| Convert in one process, for example to debug | `pdm run generate --full --jobs 1` |
| Use a pinned revision | `pdm run generate --sources tsale --revision tsale=<40-character SHA>` |
| Use a local checkout | `pdm run generate --sources sigmahq --source-root sigmahq=./sigma --output-dir build/local` |
| Remove unused cached snapshots | `pdm run prune-cache` |

With unchanged tools, `--revisions-from` reproduces the published rulesets byte for byte. A diff against that output therefore isolates the effect of a code or dependency change.

The figures in `docs/assets/` are animated SVGs that `ruleset_charts.py` renders from the verified release, in light and dark variants: the overview, source status, pipeline, ruleset families, tactics, and log sources. They animate once, except for the status dots and the pipeline's flow, and stay still for readers who prefer reduced motion. `--verify-release` fails when a page shows a figure no release renders.

## Validation and release

Each source goes through the same pipeline:

1. Fetch an immutable snapshot: `git ls-remote` resolves the branch, which needs no GitHub API quota, and the commit's archive is downloaded, retrying server errors.
2. Adapt metadata.
3. Resolve correlation references.
4. Select rules per profile.
5. Convert, and leave out rules whose Channel or EventID values contradict each other.
6. Prepare every query in a fresh SQLite database with its declared fields. Regexes and ATT&CK tags are checked, and correlation plans are executed.

Sources are fetched at the same time, and worker processes convert them in parts of 200 documents. A source's correlations share a part with the rules they refer to, and results return to source order, so neither the parts nor the number of processes change the output. Sources are then published one at a time. A worker that dies stops the run like any crash.

A source keeps its files without being downloaded when nothing they depend on has changed: its revision and registry entry, `exclusions.json`, the SigmaHQ rules it is compared with, the generator's code, and every installed package. The manifest records these as `inputs_digest`. A new SigmaHQ revision, or any code change, therefore rebuilds every source.

`rulesets/` is then built from the rules of the converted sources and, for the others, from its own published files. When two sources publish the same rule, only the first has it there, and the other's `yields_to` in `rulesets/manifest.json` records which source that was and at which revision. A source is converted again when one it yields to has changed, and every source is when the directory is missing or does not match its manifest.

A source is published only when every failure has a reviewed exclusion. Otherwise its previous files stay, the manifest marks it `stale`, and `gen_ruleset.py` exits with status 3. A fetch error also keeps the previous report. An uncaught error exits with 1.

### Exclusions

[exclusions.json](../exclusions.json) holds two kinds of reviewed record:

- A **rule record** names one failure: source, path, content hash, document, stage, profile (`*` for every profile), and error. Line, column, and character positions in the error are ignored.
- A **class record** approves every failure at the `parse` or `convert` stage whose error matches its `error_pattern`. Each covers a capability the backend or Zircolite lacks, such as legacy aggregations or regexes RE2 rejects, so a new rule that needs it stays out without a record of its own.

| Failure | Outcome |
|---|---|
| Matches a record | The rule stays out and the source publishes. |
| Matches a rule record except for the hash: an upstream edit that fails as reviewed | The rule stays out, the source publishes, and the publish run re-pins the record. Never for a collection action such as `action: global`, which shapes sibling documents that do publish. |
| Anything else | The source keeps its previous rules until the conversion is fixed or a record is reviewed. |

For sources validated in that run, the publish run also drops rule records whose rule no longer fails, at most 10 at a time. It refuses any change that would approve or unapprove a failure. On a pull request, the job summary lists the published failures that a change to `exclusions.json` approves or no longer approves.

`exclusion_baseline.py <reports> --draft-new` appends a draft record for each new failure. A draft approves nothing until it has a `reason`, and the tests reject drafts, so none merges unreviewed.

| File | Contents |
|---|---|
| `release-manifest.json` | Status, revision, tool versions, hashes, counts, and inputs digest per source, plus the lineage of `rules_windows_all.json` |
| `rulesets/manifest.json` | The same for `rulesets/`. The release manifest never lists those files, because Zircolite 4.12 and older install what it lists |
| `reports/<source>.json` | Latest attempt: failures, exclusions, and counts per profile |
| `provenance/<source>.json` | The report for the published files, with metadata adaptations and the SigmaHQ baseline used to remove duplicates |
| `licenses/<source>.txt` | License text at the published revision |

Validation proves that the SQL runs, not that each rule detects what it intends on every log schema.

### Measured costs

Some rules are only known to be costly once they run. Every week, `rule-cost.yml` runs the published Windows rules over the logs of three computers with normal activity, from [evtx-baseline](https://github.com/NextronSystems/evtx-baseline) (Apache 2.0), with a pinned Zircolite release. Per million events, a rule may match 5,000 of them and take SQLite 50 million steps. A rule over either limit on any computer gets a record in [costs.json](../costs.json), which moves it to `rulesets/windows-extended.json`. The workflow proposes changes to the records in a pull request, so no rule moves without a review.

- The limits count work instead of time, so a measurement gives the same result on any machine. On these logs, matched events and steps explain 95 to 98% of the differences in time between rules. Time spent inside a regular expression is not counted.
- A record names a rule by its SQL. An upstream edit puts the rule back in the default file until the next measurement.
- The limits are in `rule_budget.py`. A change to them or to `costs.json` converts no source again.

To measure a local change, use the environment of a Zircolite checkout:

```bash
../Zircolite/.venv/bin/python measure_costs.py --zircolite ../Zircolite --logs <one directory per computer> --output costs.json
```

The workflow also checks that the published rules still detect the sample logs SigmaHQ keeps with its rules, at the published revision. It fails when one is missed.

## Adding a source

1. Add the source to `sources.json`, including its license file. Set `rulesets_only` unless Zircolite 4.12 and older should get its rules too.
2. Run `pdm run audit --sources <name>` and read `build/audit/reports/<name>.json`.
3. Handle the failures: add reviewed records to `exclusions.json` (`pdm run draft` drafts them), or `exclude` patterns for non-rule YAML.
4. If it has rules for a product that `rule_families.py` does not know, add the product to `CLOUD` or `NETWORK`; otherwise they go to `web.json`.
5. Add the source to the table in [Sources](sources.md). The dashboard updates itself.

## Upgrading dependencies

The daily run never upgrades dependencies. The weekly canary opens a pull request for an upgrade that changes no test, exclusion, or rule; anything else stays in its issue for a deliberate update:

1. Move the pin in `pyproject.toml`, then update the lock, for example with `pdm update pysigma-backend-sqlite`.
2. Audit at the published revisions, then re-baseline exclusions whose error text changed:

   ```bash
   pdm run audit
   pdm run baseline           # review the proposals
   pdm run baseline --apply   # update messages and hashes, keep reasons
   ```

   A rule record is updated only when exactly one field changed: the error at the same content, or the hash with the same error. Class records are never changed. New failures need a written reason.
3. Run `pdm run repro` and attach the output of `pdm run diff` to the pull request.

Do not commit regenerated rulesets: the daily update also commits them, and CI publishes after merge.

## Documentation site

[wagga40.github.io/Zircolite-Rules-v2](https://wagga40.github.io/Zircolite-Rules-v2/) shows the README, `docs/`, `experimental/README.md`, and `licenses/README.md` with a sidebar and search. Docsify renders the markdown in the browser from `index.html`, configured in `site.js`. The page's Content-Security-Policy refuses inline scripts, because the dashboard carries upstream text that GitHub sanitizes and Docsify does not. `_sidebar.md` lists the pages by their path from the repository root. Links to other files open them on GitHub; the rulesets are not copied to the site.

`pdm run preview` serves the repository at http://127.0.0.1:8000 to check a change. `pages.yml` deploys it on pushes to `main` that change these pages, and after every `Update.yml` run on `main`, because a commit pushed with the workflow token starts no workflow.

## CI

| Workflow | Runs | Does |
|---|---|---|
| `Update.yml` | Daily at 01:23 UTC, on pushes that change generation files, and on demand | Tests and generates side by side in read-only jobs. Once both succeed, a third job publishes changed sources, re-pinned exclusions, the README summary, the dashboard, and its figures |
| `Update.yml` | Pull requests, and runs on other branches | Tests and `--verify-release`; only `main` publishes |
| `dependency-canary.yml` | Weekly and on demand | Regenerates the published revisions twice: with the locked dependencies as a control, then with the newest allowed ones. Keeps a *Dependency canary* issue open while versions, tests, exclusions, or rules differ from the control, and proposes a drop-in upgrade on the `deps/canary-upgrade` branch. |
| `rule-cost.yml` | Weekly and on demand | Measures the published Windows rules on logs of normal activity, checks them against SigmaHQ's sample logs, and proposes changes to `costs.json` on the `costs/measured` branch |
| `pages.yml` | Pushes to `main` that change the documentation, after every `Update.yml` run on `main`, and on demand | Copies the pages and figures and deploys the documentation site |

A publish run:

- adds a rule diff, the failures, and the exclusion baseline to the job summary;
- leaves a failing source at its previous rules, with a warning, and keeps a *Rule source validation failures* issue open, commenting when the failures change;
- fails only when generation crashes, the release does not pass its checks, the issue cannot be updated, or no source validated, in which case it commits nothing.

Security measures:

- Actions are pinned to commit SHAs, and Dependabot keeps the pins current.
- The SQLite 3.38 test build is checked against its published SHA3-256.
- The generate job never restores an Actions cache.
- The converter and its packages run in jobs without write permissions. The job that pushes installs nothing: it applies the generated changes as a patch, and the standard-library `release_check.py` refuses anything but regular published files whose hashes match the manifests.
- `rule-cost.yml` runs Zircolite at a pinned commit, on logs pinned by SHA-256, in a job without write permissions. The job that opens its pull request runs only the standard-library `rule_budget.py`, which refuses records of anything but published rules.
- The canary runs new packages in a job without write permissions. The job that opens its pull request runs only the standard-library `dependency_upgrade.py` with the runner's Python; it refuses any change beyond pinned versions or a package from outside the index, and skips a lock it already proposed or that was rejected. Pull requests made with the workflow token start no workflow, so it dispatches the checks on the branch, where publishing is disabled.
