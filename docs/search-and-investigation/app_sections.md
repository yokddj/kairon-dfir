# Application sections

The side menu of an open case has four groups, with no submenus: **Case**, **Explore**, **Activity** and **Report**. A page appears only when the case has the data it needs. For example, Execution Stories and Memory appear in a case with Windows or memory evidence, and are absent from a macOS-only case. The account menu at the bottom holds the instance pages (System, Users, Service Tokens, AI Assistant, S3 Source, Azure Blob Source, Docs, Investigation Guide).

## Cases

- **What it's for**: creating, opening, archiving and deleting cases. Case actions live here only, not inside the case.
- **What to look at first**: which case is active and how much evidence it holds.

## Case

### Overview

- **What it shows**: the case's figures first, then the next actions that apply to the platforms of the case (no PowerShell search or Defender notice in a case without Windows). Secondary actions are folded under **More actions**.
- **Host identity notices**: when evidence names its machine differently from the host it was assigned to, or two hosts look like the same machine (short name vs FQDN), an amber notice offers to review it (see Host Information below).

### Evidence

- **What it shows**: one table with every piece of evidence of the case and its processing state, in the same place as the processing queue (old `?tab=processing` links land here). A memory image opens its memory analysis; other evidence opens its evidence page.
- **Evidence page**: one status, one main action and a **⋯** menu; a single progress block for the current run (Prepare, Parse, Index, Finish); **What was found** by artifact family; failures only when there are some; empty results as a note; technical details folded. When the stored file is no longer on disk, the page says so and hides *Re-index* and *Verify integrity*. EZ Tools re-parsing (LNK, Jump Lists, Amcache, Shimcache) is a card on this page.
- **Adding evidence**: the upload wizard shows the host on one line, *Host: X · detected in the evidence as Y*; a new host is pre-filled with the detected name, with a warning if another name is typed. The confirmation step shows only failed checks; classification, partitions, pipeline and resource checks are under **Technical details**. See [Unified evidence ingestion](../evidence/unified-evidence-ingestion.md).

### Host Information

- **What it shows**: what the evidence says about each host (identity, OS, users, network), with its source. See [Host Information](../evidence/host-information.md).
- **Host identity**: evidence that names itself differently from its host (UAC header, Linux inventory, collection or EVTX metadata, or the name most of its records carry) and pairs of hosts that look like one machine raise a notice here, in **Manage hosts** and on the Overview. The actions are **Merge** (choosing the name), **Add alias**, or **Different machines** (recorded, and not raised again).

## Explore

### Search

- **What it's for**: searching and browsing every artifact type of the case, disk and memory, from one page.
- **What it shows**: category cards (Execution, Persistence, Logons & accounts, Browsers & downloads, System logs, Files, Devices, network & cloud, System & registry, Memory) and one **Artifact type** list; with one type chosen, that type's own columns. **Predefined searches** holds ready-made searches per platform; **Search syntax** lists the operators. See [Search](search.md).
- **Empty columns**: a column with no value on any row of the current page is hidden automatically; the **Columns** menu marks such columns "Empty on this page" (or "Mostly empty") and shows or hides any column.
- **Create findings**: select events and use *Create Finding from selected events*.
- The former **Artifact Views** page is part of Search now; its links open Search on the same type.

### Timeline

- **What it's for**: the case's events in time order, to rebuild the sequence and see what happened before and after an event.
- **Create findings**: select events and turn them into a finding.

### Source Tables

- **What it's for**: the tables a tool produced as they are (EZ Tools CSVs, MemProcFS tables...), with their own columns. See [Source tables](source-tables.md).

### Files

- **What it's for**: one entry for the case's file views. When the case has more than one, they are tabs: **Browse** (the extracted file tree), **File listing** (a UAC bodyfile, searched on demand) and **File changes** (macOS FSEvents, searched on demand).

## Activity

- **Command History**: commands from PowerShell, shells, scheduled tasks, services and memory, with the account behind each one.
- **Execution Stories** (Windows): each program with its process creation, Prefetch, Amcache and Shimcache evidence together.
- **Lateral Movement**: remote logons (Windows logon types 3/8/10, Linux SSH) between hosts of the case; routine accounts hidden by default.
- **Memory** (when the case has a memory image): the memory analysis of each image.
  - **Current status**: stable since 2026-10-25. Running Volatility 3 needs `MEMORY_ANALYSIS_ENABLED=true` and the `memory-worker`; MemProcFS runs Find Evil.
  - **Recommended flow**: *Memory → Add memory image*, which shows capability, privacy, authorization and progress more clearly than the generic upload.
  - **Where else memory shows**: the case Timeline, Search (under the Memory category, with a Memory badge), Command History, Persistence and the report's Memory Analysis section. In Detections, only the event log records and Amcache entries MemProcFS recovers appear.
  - **Legal rule**: use only your own RAM evidence, authorized evidence, or lab evidence created for that purpose.

## Report

- **Incident Timeline**: the curated, reportable story of the case, with editable phases.
- **Detections**: automatic signals (built-in, Sigma, heuristics, YARA). *Create finding*, *Create finding from selected detections* and *Promote to finding* turn them into findings.
- **Findings**: what the analyst promoted or confirmed. A detection is an automatic signal; a finding is the analyst's. Findings are created from Search, Timeline, Detections, memory rows and by hand.
- **Reports**: the case report, with optional *Draft with AI*. See [Timeline and reports](timeline_reports.md).

## Account menu

- **System**: resource status, workers and queues; **Updates** (newer commits on the followed branch, and *Update now* with the optional host agent) and **Instance settings**. See [Updates and settings](../operations/updates-and-settings.md).
- **Users**, **Service Tokens**: accounts and machine tokens.
- **AI Assistant**, **S3 Source**, **Azure Blob Source**: optional integrations, configured by an administrator.
- **Docs**: this manual inside the app.
- **Investigation Guide**: one card per common question (what ran, persistence, logons, lateral movement, PowerShell, USB devices, deleted files, browsing, Linux logins, sudo, cron, web attacks…), with ready searches that run on the active case and buttons to the right page. No result does not prove the activity did not happen: the log may be off or not collected.

## Pages reached by link

- **SIEM** (`/siem`): Query Builder, Field Explorer and saved queries, for field-level queries Search does not cover.
- **Activity** (`/activity`): the platform's own jobs, imports, rule runs and errors.
