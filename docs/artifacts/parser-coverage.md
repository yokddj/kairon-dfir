# Parser Coverage Matrix

Kairon supports a growing set of Windows, Linux, macOS (UAC collections) and memory artifacts. This page describes exact parser coverage. It is not a promise of complete forensic coverage. This is the canonical reference for parser/artifact status — other documents should link here rather than maintaining their own copy.

The structured source of truth is [`docs/data/parser-coverage.json`](../data/parser-coverage.json). Evidence upload also records platform selection; see [Evidence Platform Selection](../evidence/evidence-platforms.md).

## Status Meanings

| Status | Meaning |
| --- | --- |
| `stable` | Recognized and ingested in normal workflows or explicit supported actions. |
| `partial` | A parser or normalization path exists, but coverage is scoped, source-dependent, or not complete. |
| `experimental` | Works for specific cases and may change. Treat output as analyst-assistive. |
| `planned` | Documented intent, not implemented. |
| `unsupported` | Do not expect parsed results. Detection, if any, is only a placeholder or inventory signal. |
| `deprecated` | Avoid using; kept only for historical reference. |

## General Matrix

| Family | Status | Input formats | Source tools | Main views | Key limitations |
| --- | --- | --- | --- | --- | --- |
| Windows Event Logs / EVTX | stable | EVTX, CSV, JSON, JSONL | EvtxECmd, Velociraptor, KAPE | Search, Timeline, Detections, Command History, Process Graph | Field richness depends on event payload and audit policy. |
| $MFT / MFTECmd | stable | CSV, JSON, JSONL, raw $MFT inventory | MFTECmd, KAPE, Velociraptor | Search, Timeline, Detections | Full indexing is explicit because volume can be high. A copy without the `$` (`MFT`, `MFT.bin`) is recognised by its `FILE` signature. `SI<FN` (possible timestomping) raises a detection; it is a lead, not proof. |
| USN Journal | stable | raw `$J`, CSV, JSON, JSONL | MFTECmd (raw `$J` on the Linux worker), MFTECmd parsed output | Search, Timeline, Detections | Raw `$J` is read by the USN Journal indexing step; without the volume's `$MFT` records have no folder. Only what the journal has not overwritten. |
| Prefetch | stable | PF, CSV | native raw parser, PECmd CSV, other prefetch CSVs (`Executable`, `RunCount`) | Search, Timeline | Prefetch has no parent process or command line; raw PECmd rebuild is disabled on Linux (Windows decompression dependency). |
| Registry / RECmd | partial | CSV, raw hives | RECmd, KAPE, Velociraptor | Search, Timeline | Not every registry key has a semantic parser. |
| Windows Error Reporting | experimental | Report.wer, EVTX 1000/1001/1002 | native raw parser, EVTX normalizers | Search, Timeline | Crash dumps are kept, not analysed; localized signature names are read by position for known report types only. |
| LNK | stable | LNK, CSV | native raw parser, LECmd | Search, Timeline | LNK interaction is not guaranteed execution. |
| Jump Lists | stable | automaticDestinations, customDestinations, CSV | native raw parser, JLECmd | Search, Timeline | Recent-item activity is not direct execution proof. |
| Amcache | stable | Amcache.hve, CSV | native raw parser, AmcacheParser | Search, Timeline | Inventory/presence context, not proof of execution. SHA-1 comes from `FileId`/`DriverId`. |
| Shimcache / AppCompat | stable | CSV, registry-derived rows | AppCompatCacheParser, ShimCacheParser | Search, Timeline | Execution semantics are cautious and OS-dependent. |
| Scheduled Tasks | stable | XML, CSV, JSON, JSONL | Task Scheduler XML, KAPE, Velociraptor | Search, Timeline, Detections | Presence requires context. |
| Services | stable | CSV, registry-derived rows | Velociraptor, RECmd, KAPE | Search, Timeline, Detections | Not every service is malicious. |
| Autoruns / ASEP | partial | CSV, TSV, XML, JSON, JSONL | Sysinternals Autoruns, KAPE | Search, Timeline, Detections | Some ASEP sources are inventory-only. |
| Defender | stable | EVTX, CSV, JSON, JSONL, LOG, DetectionHistory | Defender logs, KAPE, Velociraptor | Search, Timeline, Detections | No-data is common and is not parser failure. |
| PowerShell | stable | EVTX, CSV, JSON, JSONL, TXT, PS1 | EvtxECmd, KAPE, Velociraptor | Search, Timeline, Command History, Process Graph | PSReadLine often lacks reliable forensic timestamp. |
| Browser | stable | SQLite, CSV, JSON, JSONL | native SQLite parser, KAPE, Velociraptor | Search, Timeline | Credential and cookie stores are intentionally not parsed. |
| Recycle Bin | stable | $I raw, CSV, JSON, JSONL | native $I parser, RBCmd | Search, Timeline | $I/$R pairing depends on available files. |
| USB | partial | SetupAPI log, CSV, JSON, JSONL, TXT, registry rows | KAPE, Velociraptor | Search, Timeline | USB presence does not prove exfiltration. |
| BITS | partial | CSV, JSON, JSONL, TXT, qmgr inventory | bitsadmin output, KAPE | Search, Timeline, Detections | Raw qmgr support may be inventory-only. |
| Network / DNS / WLAN | partial | CSV, JSON, JSONL, TXT, XML, hosts file | Velociraptor, netsh, ipconfig | Search, Timeline | Many outputs are configuration/context, not events. |
| Cloud Sync | partial | CSV, JSON, JSONL, LOG, TXT, INI | KAPE, Velociraptor, manual collections | Search, Timeline | Does not prove exfiltration by itself. |
| WMI | partial | CSV, JSON, JSONL, EVTX, registry rows | Autoruns, Velociraptor, KAPE | Search, Timeline, Detections | Raw WMI repository parsing is incomplete. |
| Persistence checks | experimental | Windows and Linux system folders (collections, disk images) | PyrsistenceSniper (MIT) in its own environment on the worker | Persistence, Search, Timeline | 166 checks; verified signer, hash and change time per finding. See [Persistence checks](persistence_checks.md). |
| Shellbags | stable | raw hive, CSV | SBECmd (raw `NTUSER.DAT`/`UsrClass.dat` on the Linux worker) and SBECmd output | Search, Timeline | Shell namespace paths mapped to drive and UNC paths; namespace-only items (known folders, GUID folders) keep their shell path. |
| SRUM | stable | raw `SRUDB.dat`, CSV, JSON, JSONL | native ESE reader (dissect.esedb) and SrumECmd output | Search, Timeline | SrumECmd itself cannot run on Linux; the native reader writes SrumECmd's columns. Wi-Fi profile names are not resolved and pending ESE log records are not replayed. |
| Email | experimental | EML, MBOX, Windows Mail store.vol, PST/OST and HxStore.hxd inventory | manual collections, KAPE, Velociraptor | Search | PST/OST and the Windows Mail Hx store (HxStore.hxd) are listed, not parsed. Windows Mail store.vol messages not yet seen on a real store with mail. |
| Windows UI local DBs | partial | CSV, raw `wpndatabase.db` (notifications), raw DB inventory | manual collections, KAPE, Velociraptor | Search, Timeline | `wpndatabase.db` is parsed with its WAL ([windows_notifications.md](windows_notifications.md)); other raw DBs (ActivitiesCache, Windows.edb...) are preserved but not parsed. |
| Memory | stable | RAW, DMP, VMEM, LIME, AFF4 | MemProcFS (Windows default) and Volatility 3, in the optional memory-worker image | Memory views, Process Graph, Timeline, Search, Command History, Persistence, Findings, Reports | Detections and SIEM export do not read the memory index (processes, Find Evil, network); event log records and Amcache entries MemProcFS recovers do get Sigma and built-in detections. Linux images need a symbol file for the exact kernel. See Memory Analysis Backends below. |
| macOS (UAC collections) | experimental | UAC `full` / `ir_triage` archives (also run by Velociraptor): plists, SQLite, logs, tracev3, `.fseventsd`, bodyfile | UAC | Search, Timeline, macOS workbench, File Changes (FSEvents), File Listing (bodyfile) | Closed list of artifacts; FSEvents and the bodyfile are searched on demand, not indexed; Unified Logs filtered to forensic subsystems by default; no ASL, Biome or APFS images. Validated on one real collection. See [macOS Support](../macos/macos-support.md). |
| PCAP / network captures | experimental | PCAP, PCAPNG, Zeek-style outputs | manual collections, Zeek outputs | Search | Not complete PCAP forensic coverage. |
| Sigma/YARA rule files | stable | YAML, YML, YAR, YARA | manual rule upload | Detections, Rules | Rule files are detection content, not evidence artifacts. |

## Backend Modules and Common Source Filenames

Quick reference for locating the parser code and recognizing typical input filenames for each family. Forensic interpretation (what each family contributes to an investigation, and how it correlates with others) lives in each family's own document under `docs/artifacts/`.

| Family | Common source filenames | Backend module |
| --- | --- | --- |
| EVTX | `*_EvtxECmd_Output.csv` | `backend/app/ingest/eztools/evtxecmd.py` |
| Prefetch | `*_PECmd_Output.csv`, raw `*.pf` | `backend/app/ingest/eztools/pecmd.py`, `backend/app/ingest/raw_parsers/prefetch_parser.py` |
| Windows Error Reporting | raw `Report.wer`, Application log 1000/1001/1002 | `backend/app/ingest/windows/wer.py`, `backend/app/ingest/raw_parsers/wer_parser.py` |
| LNK | `*_LECmd_Output.csv`, raw `*.lnk` | `backend/app/ingest/eztools/lecmd.py`, `backend/app/ingest/raw_parsers/lnk_parser.py` |
| Jump Lists | `*_JLECmd_Output.csv`, raw `automaticDestinations`/`customDestinations` | `backend/app/ingest/jumplists/*` |
| Registry | `*_RECmd_Output.csv`, RECmd Batch outputs | `backend/app/ingest/eztools/recmd.py` |
| MFT | `*_MFTECmd_Output.csv` | `backend/app/ingest/eztools/mftecmd.py` |
| USN Journal | CSVs of `$J`/`UsnJrnl` parsed by MFTECmd, raw `$UsnJrnl:$J` / `$J` / `UsnJrnl_J` | `backend/app/ingest/eztools/mftecmd.py`, `backend/app/ingest/raw_parsers/usn_backend.py` |
| SRUM | raw `SRUDB.dat`, `*_SrumECmd_Output.csv`, `*NetworkUsage*.csv`, `*ApplicationResourceUsage*.csv` | `backend/app/ingest/raw_parsers/srum_esedb.py`, `backend/app/ingest/eztools/srumecmd.py` |
| Scheduled Tasks | raw Task Scheduler XML, `*ScheduledTasks*.csv`, `*TaskScheduler*.csv` | `backend/app/ingest/scheduled_tasks/*` |
| Defender | `DetectionHistory`, `MPLog*.log`, `*Defender*.csv/json` | `backend/app/ingest/defender/*` |
| PowerShell (non-EVTX) | `ConsoleHost_history.txt`, `PowerShell_transcript*.txt`, `*.ps1` | `backend/app/ingest/powershell/*` |
| Recycle Bin | `*_RBCmd_Output.csv`, raw `$I`/`$R` | `backend/app/ingest/recycle_bin/*` |
| Browser | parsed CSV/JSON, raw `History`/`places.sqlite` | `backend/app/ingest/browser/*` |
| Amcache | `*Amcache*.csv`, `AmcacheParser_Output.csv` | normalizer: `normalize_amcache_row` |
| Shimcache / AppCompat | `*ShimCache*.csv`, `*AppCompatCache*.csv`, `*RecentFileCache*.csv` | normalizer: `normalize_shimcache_row` |
| Persistence checks | folder holding `Windows/System32/config` or a Linux `etc/` | `backend/app/ingest/raw_parsers/persistence_sniper.py` |
| Shellbags | `*_SBECmd_Output.csv`, raw `NTUSER.DAT`/`UsrClass.dat` | `backend/app/ingest/raw_parsers/sbecmd_backend.py`, `backend/app/ingest/shellbags/*` |
| USB | `setupapi.dev.log`, `*USB*.csv`, `*USBSTOR*.csv`, `*MountedDevices*.csv` | `backend/app/ingest/usb/*` |
| BITS | `*BITS*.csv/json`, `*bitsadmin*.txt`, `qmgr*.dat`, `qmgr.db` | `backend/app/ingest/bits/*` |
| WMI | `*WMI*.csv/json`, `OBJECTS.DATA`, `INDEX.BTR`, `MAPPING*.MAP`, WMI-Activity EVTX/CSV | `backend/app/ingest/wmi/*` |
| Autoruns / ASEP | `Autoruns.csv/tsv/xml`, startup folder files, hive/Task XML/WMI raw candidates | `backend/app/ingest/autoruns/*` |
| Cloud Sync | OneDrive/Dropbox/Google Drive/DriveFS/MEGAsync/iCloud/Box paths, `*Cloud*.csv/json` | `backend/app/ingest/cloud_sync/*` |
| Network / WLAN / DNS | WLAN profile XML, `hosts`, `*DNS*.csv/json`, `*netstat*.txt`, `*arp*.txt` | `backend/app/ingest/network/*` |

## Format Matrix

| Format | Typical supported families |
| --- | --- |
| EVTX | Windows Event Logs, Defender, PowerShell, WMI Activity, USB/PNP when exported as event rows. |
| CSV / JSON / JSONL | Most parsed Windows artifacts when columns match known collectors or Kairon detectors. |
| SQLite | Browser history/downloads for Chromium and Firefox style stores. |
| XML | Scheduled Tasks and WLAN profiles. |
| Raw registry hives | Scoped user activity and selected registry-derived families only. |
| RAW / DMP / VMEM / LIME / AFF4 | Memory workflow only. |
| PCAP / PCAPNG | Experimental network-capture handling only. |

## Linux Artifact Support

Linux artifacts are supported with partial parser coverage. Evidence from Linux triage collections and disk images is ingested and searchable: system and authentication logs, the systemd journal (text and binary), web servers, databases, mail, VPN gateways, containers and Kubernetes audit, persistence and system configuration, plus a generic reader for other text logs. See [Linux Support](../linux/linux-support.md) for detailed per-family documentation and collection layout.

## Collector Compatibility

Kairon documents compatible outputs, but does not redistribute third-party collector binaries. Users are responsible for obtaining and using third-party tools according to their licenses.

| Collector / Tool | Compatibility notes |
| --- | --- |
| KAPE | Good source for EZ Tools CSV output and common Windows artifacts. Coverage depends on selected targets/modules. |
| Velociraptor | Supported for ZIP discovery, selected artifact outputs, browser SQLite and several Windows triage outputs. |
| Eric Zimmerman tools | EvtxECmd, MFTECmd and RECmd are primary supported parsed-output paths. LECmd, JLECmd, AmcacheParser and AppCompatCacheParser are advanced or compatible-output paths. SBECmd runs on the Linux worker for raw hives; SrumECmd does not (raw SRUM is read natively instead). |
| Hayabusa | Detection-style output may be recognized as EVTX/detection context when exported to compatible structured rows. It is not a replacement for raw EVTX parsing. |
| Chainsaw | Not documented as a stable parser family. Compatible outputs may be searchable if exported as generic CSV/JSON with recognizable fields, but no first-class support is claimed. |
| SIFT | Kairon does not integrate SIFT as a collector. Files exported from SIFT workflows may be ingested if they match supported formats. |
| Manual ZIP collections | Supported when files match recognized filenames, extensions or headers: loose Prefetch, LNK, Jump Lists, `Amcache.hve` and `SYSTEM`/`SAM`/`SOFTWARE` hives are read without a Windows tree (see [Loose Windows artifacts in a ZIP](../evidence/ingestion.md#loose-windows-artifacts-in-a-zip)). Unsupported files are preserved/detected but may not generate artifacts. |

## Memory Analysis Backends

These backends are not in the repository: the optional `memory-worker` image installs pinned releases at build time. Do not add memory dumps, third-party memory-forensics outputs, symbol packs, malware samples, credentials, Volatility plugins, or MemProcFS binaries to the repository; the optional memory-worker image downloads pinned releases at build time.

| Backend | Distribution | Readiness detection | Evidence execution |
| --- | --- | --- | --- |
| Volatility 3 | installed from PyPI (pinned version) in the optional `memory-worker` image | executable detection and a harmless help/version check | Linux images (with a symbol file for the exact kernel), and Windows analyses on request (**With Volatility**, code-injection regions and file objects); a fixed set of read-only plugins (see [Memory Analysis](../memory/memory_analysis.md)) |
| MemProcFS | installed in the optional `memory-worker` image (pinned release, SHA-256 checked) | library present in the worker | default engine for Windows images: one forensic scan per image, reused by every analysis (system info, processes, network, DLLs, handles, modules and drivers, console, registry, timelines, Find Evil) |

Readiness detection does not supply a memory-image path, run plugins, mount devices, create artifacts, create MemoryScanRun rows, or write OpenSearch documents.

Memory analysis execution (Volatility 3 and MemProcFS) is disabled by default and controlled by administrator configuration. Kairon builds a fixed `shell=False` argv from named profiles and never accepts plugin names or command arguments from API/UI requests. Analysis results go to the isolated `dfir-memory-{case_id}` index; dated events (Volatility's timeline, MemProcFS's timelines) and the event logs and Amcache MemProcFS recovers are indexed as events of the memory evidence in the case events index, so Timeline, Search and detections read them.

The optional `memory-worker` Compose profile builds an isolated worker image with pinned Volatility 3 (from official PyPI) and MemProcFS. Kairon does not commit or publish Volatility source, wheels, binaries, symbol packs, plugins, or prebuilt memory-worker images.

## Advanced Backend Search Behavior

Advanced EZ Tool rebuilds (LECmd, JLECmd, AmcacheParser, AppCompatCacheParser) do not replace default artifact results automatically. Search keeps default/internal results unless the analyst selects an advanced backend filter such as:

- `backend_variant=advanced`
- `backend_variant=all`
- `parser_backend=amcacheparser_csv`

This avoids duplicate-looking results in normal Search while preserving the richer advanced output for comparison. Advanced docs are hidden from default Search unless one of these filters is selected.

## Evidence and Processing Status

Optional parser failure, `tooling_missing` conditions, unsupported artifacts, or no-data results should not mark an evidence item failed when other searchable data exists. Kairon uses, instead of a blanket `failed`:

- `completed_with_warnings`
- `investigation_ready=true`
- parser-specific status metadata

When interpreting Processing Queue results:

- `parser failed`: a parser was applicable but recorded an error. Review Processing details and parser error text.
- `parser not applicable`: the evidence did not contain a recognized artifact for that parser family.
- `unsupported format`: Kairon may preserve or inventory the file, but no parsed results should be expected.
- `no artifacts found`: the parser or source can be valid but legitimately empty — this is not failure.
- `partial support`: some fields/views are available, but full forensic semantics are not guaranteed.

## Not Supported Yet

- macOS: only UAC collections, and only the artifacts listed in [macOS Support](../macos/macos-support.md); FSEvents and the bodyfile are searched on demand, not indexed; no ASL, Biome or APFS disk images.
- Full PCAP forensics is not claimed.
- Browser credential/cookie stores are intentionally not parsed.
