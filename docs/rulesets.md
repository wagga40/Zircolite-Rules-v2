# Rulesets

Current counts are on the [dashboard](dashboard.md).

## Names and profiles

Files are named `rules_[<source>_]<platform>[_<profile>].json`; SigmaHQ files have no source prefix. A profile describes how Sigma log sources are mapped, not which channels a file reads.

| Profile | Mapping |
|---|---|
| `sysmon` | Sigma categories mapped to Sysmon events, plus Windows service rules |
| `generic` | Sigma categories mapped to Windows audit events (process creation becomes Security 4688), plus Windows service rules |
| `merged` | `sysmon` and `generic` together; when a rule has both variants, titles end in ` - Sysmon` or ` - Generic` |
| `native` | Rules that already select Windows channels and event IDs (Hayabusa) |
| `linux` | Linux rules with Sigma field names |

A source has no file for a profile it has no rules for. Every file contains all severity levels. Severity is the upstream author's rating and is not comparable across sources.

## The combined Windows file

`rules_windows_all.json` merges each source's `merged` file, or its `sysmon`, `generic`, and `native` files, into one Windows ruleset.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/families-dark.svg">
  <img alt="Sysmon and Generic entries merge per source, keeping identical SQL once; with the native entries they form rules_windows_all.json, without duplicates across sources. Linux rules and experimental correlations stay in their own files." src="assets/families-light.svg" width="100%">
</picture>

- It drops exact duplicates (same ID and SQL), keeping SigmaHQ first and then sources in name order. Different SQL variants of one rule remain.
- It excludes Linux rules and correlations.
- It excludes the few rules that name no channel, which stay in their source's own files. Zircolite skips events no rule can match, but one such rule makes it read every event.
- It is rebuilt after every update from each source's published files; its inputs are recorded in `provenance/windows_all.json`.

## Rule fields

Entries use the SQLite backend's schema version 2:

- `rule` holds the SQL queries.
- `required_fields` lists the columns those queries use.
- `result_type` is `event` or `correlation`.
- The usual Sigma metadata comes along. Line breaks in it become single spaces.

Backend 2.2.0 and later follow the Sigma 2.1 specification for modifiers. `windash` tries every Windows dash spelling at each dash of a value. `gt`, `gte`, `lt` and `lte` compare numeric text by value. `re|startswith` and `re|endswith` stay within the field. `channel` and `eventid` list the shortest Channel and EventID values the query requires.

This repository adds three fields:

- `filename`: the rule's path in its source repository.
- `source`: the source name used on the dashboard.
- `license`: the source's SPDX license.

## Filtering

Zircolite 4.1 or newer loads only the rules at a level and above with `--min-level`. To drop a source or a license, filter a copy with `jq`:

```bash
# Without one source: LOLRMM also matches legitimate remote-management use
jq '[.[] | select(.source != "lolrmm")]' rules_windows_all.json > no_rmm.json

# Without GPL-licensed rules
jq '[.[] | select(.license != "GPL-3.0")]' rules_windows_all.json > no_gpl.json

# High and critical only, for tools without --min-level
jq '[.[] | select(.level == "high" or .level == "critical")]' rules_windows_all.json > high_plus.json
```

## Rulesets after Zircolite 4.12

`rulesets/` is for the next Zircolite version; no released version reads it yet. Zircolite 4.12 and older keep using the files above, and `-U` does not install this directory there.

It holds the same rules and more: macOS, web, cloud and network rules, keyword rules, four more [sources](sources.md), and [rewritten rules](sources.md#rules-rewritten-for-rulesets). Each log source family has one file, with a rule on each line:

| File | Rules |
|---|---|
| `windows.json` | Windows event logs, with Sysmon or without |
| `linux.json` | Sysmon for Linux, auditd, and other Linux logs |
| `web.json` | Web servers, proxies, DNS, antivirus, firewalls, databases, and applications |
| `cloud.json` | Azure, Microsoft 365, AWS, Google Cloud, Okta, GitHub, Kubernetes, and other services |
| `network.json` | Zeek, intrusion detection, honeypots, and network appliances |
| `macos.json` | macOS process and file events |
| `<family>-extended.json` | The family's rules that cost more to run |
| `correlations.json` | Correlations of every family |
| `manifest.json` | Hashes, counts, and the sources with their revisions and licenses |

A rule is published once, whichever profiles it is for. Entries have these fields in addition to those [above](#rule-fields):

- `family`: the file it belongs to.
- `profiles`: the mappings that give this SQL: `sysmon`, `generic`, `native`, `linux_sysmon` (Sysmon for Linux), `linux` (Sigma field names), or `other` (every other family, also with Sigma field names).
- `field_paths`: for columns read from nested fields, the path in the event, such as `{"userIdentity_type": "userIdentity.type"}`. The parts of the path are joined with `_`, so `file.path` and `FilePath` stay apart. Other columns are the field's letters and digits.
- `adapted`: for a rule whose logic or log source was rewritten, [how](sources.md#rules-rewritten-for-rulesets).
- `cost`: in `-extended` files only, why the rule is there.

| Cost | The rule |
|---|---|
| `any-event` | counts on its log source to select events, for example any process with a path in the XProtect log. Zircolite does not check the log source, so run the rule on that log only |
| `keywords` | searches the text of whole events, which Zircolite must store a second time. It uses schema version 3, and its SQL reads the `_sigma_fulltext` column |
| `no-channel` | names no Windows channel, so Zircolite reads every event |
| `regex` | runs a regular expression on events that neither an event ID nor fixed text of 3 or more characters has narrowed down |
| `noisy` | matched more than 0.5% of the events of a computer with normal activity. Most log every event of a kind, such as each registry change |
| `slow` | took SQLite more than 50 steps per event there |
| `unbound` | is a Linux rule without a channel. Its variant for Sysmon for Linux is in `linux.json`; use this one for logs from another tool with the same field names |

Every rule in `windows.json` names a channel and none searches keywords, so Zircolite's event filter stays on. `noisy` and `slow` are [measured](maintenance.md#measured-costs), for Windows rules only.

`correlations.json` turns the event filter off. The time a counting correlation takes also grows with the square of the events that one group has within its time frame: 8,000 in a window take about 30 seconds, and hundreds of thousands do not finish. Run it on logs you have narrowed down.

```bash
# SigmaHQ only, for hosts without Sysmon
jq '[.[] | select(.source == "sigmahq" and (.profiles | index("generic")))]' rulesets/windows.json > sigmahq_generic.json
```

## Experimental correlations

`experimental/*_correlation.json` holds Sigma correlation rules: event counts, value counts, and temporal sequences.

- They are not default rulesets. Zircolite 4.1 or newer runs them and reports alerts with their evidence; older versions report the alert rows as ordinary events.
- They need SQLite 3.38 or newer with JSON functions.

See [experimental/README.md](../experimental/README.md).
