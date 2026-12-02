# Persistence checks (PyrsistenceSniper)

## What the app supports

The **Persistence checks** step of recommended indexing runs on its own after ingest. For an
evidence indexed before it existed, or to scan again, use **Run** / **Rebuild** on the
*Persistence checks (PyrsistenceSniper)* row of the evidence page's **Indexed on demand**
section (or `POST /api/evidences/{id}/persistence-checks-index`). The step runs
[PyrsistenceSniper](https://github.com/Hexastrike/PyrsistenceSniper) (MIT,
Hexastrike) over each Windows or Linux system folder of the evidence:

- the folder that holds `Windows/System32/config` with a `SYSTEM` or `SOFTWARE`
  hive (KAPE and Velociraptor collections, uploaded folders, disk images);
- the folder that holds a Linux `etc/` (UAC collections, disk images). A macOS
  collection is not scanned.

The folder is looked for under the evidence's unpacked files. When a ZIP or 7z
collection was ingested without unpacking its system folders, only the files the
Windows checks read (system and user hives with their transaction logs, task XMLs,
the WMI repository, Group Policy scripts, startup folders, PowerShell profiles,
Office startup folders, the BITS queue, `$MFT` and four event logs) are unpacked into
`derived/pyrsistencesniper/tree`, never the whole archive.

The tool runs from its own virtual environment in the worker image
(`/opt/pyrsistencesniper`, version pinned in `backend/pyrsistencesniper.lock`), as a
separate program; Kairon reads its CSV report
(`backend/app/ingest/raw_parsers/persistence_sniper.py`). It has 125 Windows checks
(Run keys, services, COM hijacks, LSA packages and password filters, Winlogon, IFEO,
WMI subscriptions, Office add-ins and templates, print monitors, time providers, AMSI
and netsh helpers, .NET profilers, ...) and 41 Linux checks (cron, at, anacron,
systemd services, timers and generators, shell startup files, SSH keys and commands,
PAM, sudoers and doas, udev, kernel modules, XDG autostart, polkit, APT hooks, ...).

## What each finding gives

Documents are `artifact.type = persistence_sniper`, `artifact.parser =
pyrsistencesniper`, `event.type = persistence_check_finding`:

- `persistence.location` (registry value or file the entry was read from) and
  `persistence.command` (what it runs);
- `persistence.technique`, `persistence.check_id` and `threat.technique.id` (MITRE
  ATT&CK);
- `persistence.signer`: the Authenticode signer of the file it runs (Windows), set
  only when the signature verifies against the file or a catalog in the collection
  lists the file's hash. Empty when the binary was not collected;
- `persistence.sha256`, `persistence.exists` (whether the file is in the
  collection: triage collections often leave binaries out), `persistence.lolbin` and
  `persistence.launcher` (LOLBAS on Windows, GTFOBins on Linux);
- `persistence.last_change` and the event time: when the mechanism last changed,
  only from evidence a copy cannot rewrite (`$MFT` record, task and service event log
  records, Sysmon 13, a Linux bodyfile). Otherwise the event has no time and stays off
  the Timeline; `persistence.change_evidence` says why.

## Severity

What the tool reports at MEDIUM or HIGH is indexed. LOW and INFO are entries its allow
rules matched (1,200-1,500 per Windows host, nearly all operating system and vendor
defaults) and are left out, except one Kairon's own Persistence rules flag: a
user-writable path, or PowerShell run hidden, encoded or bypassing the execution policy.
Those rules exist because the allow rules can match on a name alone: a scheduled task
named like a vendor updater that ran PowerShell with `-ep bypass` from a profile folder
was reported LOW. Such an entry scores 40 (`kairon_rule_over_tool_allow`). HIGH (a block rule matched) scores 80. MEDIUM means no rule matched either
way: it is a candidate to review, scored by Kairon's own Persistence rules (user
writable path, script, LOLBin, encoded PowerShell...), not an alert.

## Where it shows

- **Startup & Persistence** (source *Persistence checks (PyrsistenceSniper)*). A
  finding for an entry another source already lists (same host and command) is folded
  into that item, which then shows "Also reported by pyrsistencesniper" with the
  signer, hash and change time.
- **Search** (Persistence category, artifact type *Persistence checks (PyrsistenceSniper)*),
  and the Timeline when the change time is known. The number of findings on the evidence
  page's row links to Search with that evidence and type.

In Search, Startup & Persistence applies the query, host, evidence, parser and risk range
chosen above it; picking the parser `pyrsistencesniper` lists only these findings (command
history and memory inventories are not parser output and drop out). Source file, user,
analyst markings and sort do not apply to that view.

What the scan could not read is listed under the row on the evidence page: a source the
collection did not include ("Not in the collection, so not checked: DEFAULT" means the
`Windows\System32\config\DEFAULT` hive, the logon screen's profile, was not collected) and
any other gap ("Not read: ..."). Caveats about sources it did read
(uncommitted hive transactions) stay on the run record
(`metadata.persistence_sniper.roots[].gaps`). None of it is shown as a finding.

## Limitations

- Triage collections usually do not include the binaries entries point at, so
  signer and hash are often empty and `exists` is false; that is not a sign of
  tampering.
- The LOLBin column depends on the LOLBAS and GTFOBins lists fetched when the image
  is built; an image built without network leaves it empty.
- Checked on one Windows KAPE-style collection and one Linux disk image; macOS is not
  supported by the tool.
