# Rules, Sigma and YARA

## Rules Engine v2

The `Rules` UI is now designed as a `Sigma-first` flow.

Common engine for:

- `Sigma` over normalized events
- `YARA` over accessible evidence files
- builtin detections

The important product-level separation is:

- `Sigma`
  - runs over `indexed events`
- `YARA`
  - runs over `preserved files`
- `Heuristics`
  - automatic internal detections

These must not be mixed visually in the UI.

## Sigma

### What it supports

- YAML rule validation
- execution per case, evidence, host or time window
- mapping of common fields to the normalized schema
- creation of detections linked to events

### Which records a Windows rule reads

A Windows rule (`product: windows`) reads every Windows event log record, whatever view the ingest
files it under: process creation (Security 4688, Sysmon 1) is stored as `process`, script blocks
(4104) as `powershell`, Sysmon registry events (12/13/14) as `registry_event`, Defender detections
as `detection`. Those records keep their event log channel, which is what marks them as event log
records. A process from a memory listing or a CSV export has no channel and is not read by Windows
rules.

### Fields Kairon has no field of its own for

Sigma names Windows fields after the event's EventData values: `LogonType`, `PipeName`,
`TargetImage`, `CallTrace`, `ShareName`, `RelativeTargetName`... When Kairon has no normalized field
for one, a Windows rule reads it from the record's own EventData (`windows.event_data`), where the
EVTX parsers keep those values under the same names. The comparison is the same as for any other
field: without case, with the rule's modifiers.

A few names are not EventData values in Kairon's records, and a rule that uses them is still
reported as not runnable instead of running and never firing: `Data` (classic PowerShell events
keep their unnamed values as `Data1`, `Data2`...), `Message`, `Level`, `Keywords` and
`GrandParentImage`.

The rule's log source still decides which records it reads. Sysmon categories read only their own
event id (`process_access` Sysmon 10, `create_remote_thread` 8, `pipe_created` 17/18, `dns_query`
22...), because EventData names repeat across Sysmon events: `TargetImage` is in both 8 and 10.

### How a run picks the events it tests

A run never tests a rule against the whole case. For each rule it first asks the index for
candidates, then applies the rule exactly, in memory, to each candidate:

- the run's scope: case, and the evidence, host and time window if the run has them;
- the rule's log source: record types, event ids and channels (`process_creation` reads Sysmon 1
  and Security 4688 records, `ps_script` the PowerShell Operational log, and so on);
- the rule's own values, when the index can find all of them: every value of a list, without
  case. Command lines are searched in `search_text`, which holds the whole command line. Other
  free-text fields (script blocks, registry values, messages) cannot be searched that way; for a
  rule on them, the log source filters alone choose the candidates. EventData values are not
  indexed one by one, but the ingest copies each value of up to 512 characters into
  `search_text`, so fields Windows keeps short (names, accounts, addresses, codes, flags, paths)
  are searched there too. A field that can hold longer values (`CallTrace`, `TaskContent`,
  `ContextInfo`...) leaves the rule to its log source filters.

The candidate search may return more than the rule matches, never less. One search returns at
most the index's result window (10,000 events by default): a rule with more candidates tests the
first 10,000 and the run's warnings say so. In `fast_triage` mode a rule with more than 5,000
candidates is skipped as too broad. Narrow the run by evidence, host or time window.

### Correct import

- `Import Sigma rule`
  - a single `.yml` or `.yaml` file
- `Import Sigma rule pack`
  - a `ZIP/TAR/7z` with several Sigma rules

If a compressed collection doesn't match a specialized format, it must fall back to generic ingest without forcing the user to understand the internal technology.

### Useful output

Each Sigma detection must expose:

- rule
- linked event
- matching fields
- condition summary
- severity
- confidence
- tags / MITRE if present

## YARA

### What it supports

- rule validation and compilation
- execution over preserved files or selected paths
- truncated and safe `matched_strings`
- deduplication and persistent state on rerun

### Correct import

- `Import YARA rule`
  - a single `.yar` or `.yara` file
- `Import YARA rule pack`
  - a `ZIP/TAR/7z` with several YARA files

The UI must make it clear that YARA does not run over indexed logs.

### Security limits

- do not follow symlink escapes
- do not leave allowed roots
- skip files that are too large according to configuration
- do not launch a massive full scan by default

### Operational recommendation

- start with a small scope
- use `selected paths` or specific evidence
- avoid the whole collection unless clearly necessary

## Detections

All rule executions land here first.

States:

- `new`
- `reviewed`
- `confirmed`
- `dismissed`

Actions:

- open detail
- open related event or file
- pivot to Search
- open Timeline
- open Process Graph if process context exists
- promote to Finding

## Debug reports

The debug pack can include:

- `rules_run_report.json`
- `detections_report.json`
- `sigma_matches.jsonl`
- `yara_matches.jsonl`

## Usage recommendation

- start with controlled/builtin Sigma
- add YARA once you already have a clear scope
- use `Rule Runs` to check status, volume and errors
- open `Detections` filtered by `source=sigma|yara` after each run
- use `Search` with queries like `detection.source:sigma` or `detection.source:yara`
- don't promote weak detections to high-severity findings without additional context

## Operations v2

The `Rule Library` tab now allows bulk operations over imported rules:

- multi-selection by rule or pack
- `Enable selected`
- `Disable selected`
- `Delete selected`
- `Delete all matching`
- `Delete all imported rules`

Protections:

- builtin heuristics must not be deleted by `delete imported rules`
- destructive bulk deletions require typing `DELETE RULES`
- deleting rules or packs does not remove detections already created

`Rule Runs` adds operational control:

- `Cancel run`
- `Mark failed/stale`
- `Retry run`
- `Delete run record`
- bulk actions for selected runs

What `stale` means:

- the run is still marked as `queued` or `running` in persistence
- but there is no recent worker `heartbeat`
- the UI surfaces it as an operational warning so the analyst can cancel it, mark it as failed, or retry it
