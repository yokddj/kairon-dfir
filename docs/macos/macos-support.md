# macOS Support (UAC collections)

**Status: Experimental.** Kairon parses macOS from **UAC collections** only, and from them only the
artifacts listed on this page. Disk images of a Mac (APFS) and other macOS collectors are not
supported.

## Accepted collections

A UAC ([Unix-like Artifacts Collector](https://github.com/tclahr/uac)) run on the Mac, uploaded as the
`.tar.gz` UAC writes (or a ZIP or folder holding its output):

```bash
sudo ./uac -p ir_triage /Volumes/USB/output   # triage
sudo ./uac -p full /Volumes/USB/output        # full
```

Run UAC as root and, where possible, from a terminal with **Full Disk Access**: without it macOS
withholds some files from any process (Safari's history, the per-user TCC database, Mail), and the
collection simply lacks them.

### How a UAC collection is recognised

Kairon looks for UAC's own `uac.log` beside its output folders (`[root]/`, `live_response/`,
`bodyfile/`, `hash_executables/`) and reads the header UAC writes there: operating system, host
name, time zone, architecture, UAC version and profile. The command line is not kept (it holds the
output path of the machine that ran UAC). The wizard's preflight reads the same header, also from a `.tar.gz`
(only the first members of the stream, not the whole archive), and shows the platform before the
upload.

- `Operating system: macos` makes the evidence a macOS collection whatever its file name, and its
  platform macOS (a Mac's `/private/var/log/` looks like Linux's `/var/log/` to path markers).
- `Operating system: linux` makes it a Linux collection, read by the Linux parsers; see
  [Linux Support](../linux/linux-support.md). UAC's live-response output is parsed on both (below).
- The host name UAC recorded is a host candidate, and its time zone is used for the times UAC's
  command output prints without one.

Selecting **macOS (UAC)** as the evidence platform in the wizard has the same effect on a collection
whose `uac.log` is missing.

#### UAC run by Velociraptor

Velociraptor's UAC artifacts (`Generic.Collection.UAC` and custom variants) run UAC on the client
and upload its archive, so the collection ZIP holds `uploads/.../uac-<host>-<os>-<time>.tar.gz`
(and the `.log` UAC writes beside it) plus Velociraptor's own files: the artifact's `results/`
(UAC's console output), `log.json`, `uploads.json`, `requests.json`, `client_info.json` and
`collection_context.json`. When the ZIP holds nothing else and the archive is UAC's (its `uac.log`
and output folders among its first members; the name is not trusted), it is not sent to
Velociraptor's artifact selection, which knows Windows artifacts only: it is read as an archive
holding a UAC collection, extracted, and its `uac.log` decides the platform as above. Velociraptor's
own files and the `.log` copy of `uac.log` are left out of the ingest; the evidence lists them under
`velociraptor_uac_collection`. A Velociraptor collection with other artifacts as well keeps
Velociraptor's selection.

## What is parsed: a closed list

UAC's `full` profile also copies every `*.log`, `*.csv`, `*.json`... it finds on the disk —
documents, other tools' data, even other evidence. None of that is a macOS artifact, and reading it
with filename heuristics produced Windows and Linux events from files that only shared a name. So in
a macOS collection **only the artifacts below are read**; every other file stays in the evidence and
is counted (`macos_collection_summary.files_not_parsed` in the evidence metadata), not indexed.

### macOS artifacts

| Artifact | Location | What you get | Family |
| --- | --- | --- | --- |
| LaunchAgents / LaunchDaemons | `/Library/LaunchAgents`, `/Library/LaunchDaemons`, `~/Library/LaunchAgents` | One row per job: label, program and arguments, triggers (at load, kept alive, interval, calendar, watched paths), user, disabled flag. Timed by the plist's modification time. | `macos_launchd` |
| Quarantine events | `~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2` | Files marked as downloaded: the app that saved them, when, data and origin URLs when the app recorded them. | `macos_quarantine` |
| KnowledgeC | `~/Library/Application Support/Knowledge/knowledgeC.db`, `/private/var/db/CoreDuet/Knowledge/knowledgeC.db` | App usage (bundle id, start, end, duration), web and media usage (URL), app intents, display on/off, device locked, Bluetooth connections, notifications. | `macos_knowledgec` |
| TCC | `/Library/Application Support/com.apple.TCC/TCC.db`, `~/Library/Application Support/com.apple.TCC/TCC.db` | Privacy permissions per app (Full Disk Access, Accessibility, Screen Recording, camera, microphone...): allowed, denied or limited, why, and when last changed. | `macos_tcc` |
| Local accounts and groups | `/private/var/db/dslocal/nodes/Default/users/*.plist`, `groups/*.plist` | Name, UID, primary GID, home, shell, real name; creation, last password change and last failed login from `accountPolicyData`; group members (who is in `admin`). Password hashes (`ShadowHashData`) are never read. | `macos_accounts` |
| Shared file lists | `~/Library/Application Support/com.apple.sharedfilelist/*.sfl2`, `.sfl3`, `.sfl4` (also `ApplicationRecentDocuments/<bundle id>.sfl*`) | Recent documents and applications, per-application recent documents, recent servers and hosts, Finder favourites: the item's name and the path, volume and creation date its bookmark keeps, in list order. Items have no time of their own; the list file's modification time is `macos.list_modified`. | `macos_recent_items` |
| System version | `/System/Library/CoreServices/SystemVersion.plist` | Product name, version and build, as Host Facts. | `macos_system_info` |
| install.log | `/private/var/log/install.log` and rotated copies | Every line with its own UTC offset; finished installations (`Installed "Name" (version)`) and package receipts marked. | `macos_logs` |
| wifi.log | `/private/var/log/wifi.log` and rotated `.bz2` copies | Lines with the year and time zone resolved from the host. Repeats folded (below). | `macos_logs` |
| launchd.log | `/private/var/log/com.apple.xpc.launchd/launchd.log*` | launchd's own log with its levels; local times converted to UTC with the host's zone (`/private/etc/localtime`, or the zone UAC recorded). Repeats folded (below). | `macos_logs` |

launchd.log and wifi.log are mostly the same few messages repeated thousands of times. Lines that
differ only in their numbers (PIDs, counters, addresses, per-instance UUIDs) within the same hour are folded into the
first one, which keeps its exact text and time and gains `macos.repeat_count` and
`macos.last_seen` (and "[repeated N times until HH:MM:SS UTC]" in its message). Every distinct
message stays; only the repeats' numbers are lost. On a test Mac this took 165,000 launchd lines
to 56,000 rows and 100,000 wifi lines to 8,700.

Each job launchd runs also writes a dozen lines of its state machine (`internal event: WILL_SPAWN`,
`service state: running`, `uncorking ...`, `exited due to exit(0)`...). They stay searchable but
are left off the Timeline, where they made most of every minute of a busy Mac. The line naming what
was started (`Successfully spawned X because ...`), abnormal exits (a signal, a non-zero code) and
every warning or error stay on it.

### Unified Logs

The main log of a modern Mac (`/private/var/db/diagnostics/*.tracev3` with
`/private/var/db/uuidtext`), decoded by Mandiant's
[`unifiedlog_iterator`](https://github.com/mandiant/macos-UnifiedLogs) (Apache-2.0, a pinned
release binary in the worker image). A Mac writes tens of millions of entries, so by default only
the subsystems and processes of forensic value are indexed (`macos_unified_logs`):

- subsystems: `com.apple.loginwindow*`, `com.apple.authd*`, `com.apple.Authorization*`,
  `com.apple.opendirectoryd*`, `com.apple.syspolicy*` (Gatekeeper), `com.apple.xprotect*`,
  `com.apple.XProtectFramework*`, `com.apple.MRT*`, `com.apple.DiskArbitration*`,
  `com.apple.install*`, `com.apple.packagekit*`, `com.apple.screensharing*`, `com.apple.kext*`;
- processes, for their lines without a subsystem (a process's lines under another subsystem are
  its libraries talking): `sudo`, `su`, `sshd`, `sshd-session`, `screensharingd`, `loginwindow`, `authd`,
  `opendirectoryd`, `installer`, `installd`, `system_installd`, `syspolicyd`, `XProtect`,
  `XprotectService`, `MRT`, `kextload`, `kmutil`, `diskarbitrationd`.

Kept entries are split by topic, each its own family, view in Search (the "macOS
Artifacts" panel) and type in Search and the Timeline:

| Family | View | From |
| --- | --- | --- |
| `macos_ul_sessions` | Sessions & screen | loginwindow: logins, logouts, screen lock and unlock |
| `macos_ul_app_execution` | App execution (Gatekeeper, XProtect) | syspolicy, XProtect, MRT |
| `macos_ul_installs` | Installations | install*, packagekit, installer/installd |
| `macos_ul_disks` | Disks & USB | DiskArbitration: mounts and unmounts |
| `macos_ul_accounts` | Accounts & authorization | authd, Authorization, opendirectoryd |
| `macos_ul_remote_access` | sudo, SSH & screen sharing | sudo, su, sshd, screensharing |
| `macos_ul_kernel_extensions` | Kernel extensions | kext, kextload, kmutil |

`macos_ul_other` holds everything else, only in mode `all`. The evidence's artifact row stays
`macos_unified_logs` (the source).

On the test Mac, decoding its 42.5 million entries took about 12 minutes of the ingest. Each row
keeps the time (UTC), subsystem, category, process and its path, PID, effective UID,
log type (Fault entries are medium severity, Error low) and the tracev3 file. Repeats are folded as
in launchd.log. TCC's own log is left out (it is very verbose; `TCC.db` already gives the
decisions). `MACOS_UNIFIED_LOGS_MODE=all` indexes every entry instead, held in memory while
parsed -- only on a worker with memory to spare. The tool's own warnings ("Unknown number size
support", "Failed to read UUIDText") are expected on real data.

### FSEvents (staging hunted at ingest, searched on demand)

Each volume's change journal (`/.fseventsd`, `/System/Volumes/Data/.fseventsd`): files and folders
created, removed, renamed or modified, including files that no longer exist. A Mac holds millions
of records (17 million on the test Mac), so they are **not indexed**: **File Changes (FSEvents)**
in the side menu (shown when the case has macOS evidence) searches them on demand by path text, change kind and item
type, newest first (about 6-11 seconds over 17 million records). The evidence lists one
`macos_fsevents` artifact per journal.

At ingest each journal is also **hunted** for an infostealer's staging folder: a temporary or
hidden folder where credential files (browser stores, keychains, SSH keys, wallets) were created
in a short burst, usually deleted after the upload. Each becomes one event and an **Infostealer
Staging Folder** detection that lists what was put there by category and whether the folder was
removed (see [builtin rules](../rules/builtin_rules.md), 1c). About 40 seconds for 25 million
records. With UAC's bodyfile in the collection, the time is narrowed with the birth times of the
files created around it that still exist (an estimate with both bounds, in the message).

- Pages of versions 1, 2 and 3 (`1SLD`, `2SLD`, `3SLD`) are read.
- Records have no time of their own. They are ordered by event id; the **page written** time is
  the modification time of the page file, the latest moment the change can have happened.
- Flags: the item-type bits were checked on a real Mac (every directory record had 0x01000000,
  every file record 0x00800000); the change bits follow the on-disk order documented by
  FSEventsParser. A bit outside that list is shown by its hex value, never named.
- API: `GET /api/cases/{case}/evidences/{evidence}/macos/fsevents?path_contains=...&changes=removed&item_type=file`
  and `.../macos/fsevents/summary`.

### File listing (UAC bodyfile, searched on demand)

UAC's `bodyfile/bodyfile.txt` lists every file and folder of the collected system with its
access, modification, metadata change and creation times (mactime format): the counterpart of an
NTFS MFT listing, for macOS **and Linux** UAC collections. It has millions of lines (3.1 million on
the test Mac), so it is not indexed: **File Listing (bodyfile)** in the side menu (shown when the
case has macOS or Linux evidence) searches it by path text, newest first by the time chosen
(about 2 seconds for 3.1 million lines). Times are UTC; a time the file system does not record
(0) is left empty. Names containing `|` are read correctly (the last nine fields are fixed).
API: `GET /api/cases/{case}/evidences/{evidence}/uac/bodyfile?path_contains=...&sort=mtime`.

At ingest the bodyfile is also **hunted** for the few lines that are evidence on their own: browser
credential stores and extension storage copied into a temporary or hidden folder (infostealer
staging), dot-named programs in `/tmp` and programs inside hidden folders of
`~/Library/Application Support`. Each becomes an event (family `uac_bodyfile`) and a detection
(Browser Credential Store Staged, Hidden Program In Staging Folder).

### Unix artifacts at their macOS locations

These share their format with Linux and are read by the Linux parsers, so they appear in the same
views (Command History, persistence, SSH, sudoers); their events are marked as macOS (`os.type:
macos`), and the user of a home-directory file comes from `/Users/<name>`.

| Artifact | Location | Family |
| --- | --- | --- |
| Shell histories | `~/.zsh_history`, `~/.bash_history`, `~/.sh_history`, `~/.zsh_sessions/*.history` (also root's, `/var/root`) | `linux_shell_history` |
| Shell start-up files | `~/.zshrc`, `~/.zprofile`, `~/.bash_profile`..., `/etc/zshrc`, `/etc/profile`... | `linux_persistence` |
| PAM | `/etc/pam.d/*` | `linux_persistence` |
| sudoers | `/etc/sudoers`, `/etc/sudoers.d/*` | `linux_sudoers` |
| SSH | `/etc/ssh/sshd_config`, `ssh_config`, `~/.ssh/known_hosts`, `authorized_keys`, `config` | `linux_ssh` |
| Cron | `/private/var/at/tabs/*`, `/usr/lib/cron/tabs/*`, `/etc/crontab` | `linux_cron` |
| Hosts and time zone | `/etc/hosts`, `/etc/localtime` | `linux_network`, `linux_timezone` |
| system.log | `/private/var/log/system.log*` | `linux_generic_log` |

`/etc`, `/var` and `/tmp` are links to `/private/...` on macOS; a file collected under both paths is
read once.

### Browsers

Chromium-based browsers (Chrome, Brave, Edge, Chromium, Vivaldi, Arc, Opera) `History`, Firefox
`places.sqlite` and Safari `History.db` (visits, titles, search terms), in the Browser view. Cookie
and password stores are never parsed.

### UAC live response (macOS and Linux)

UAC saves the output of the commands it runs under `live_response/`, named after each command. The
outputs below are parsed on every UAC collection, macOS or Linux, into the `uac_live_response`
family; everything else under `live_response/`, plus `bodyfile/`, `hash_executables/` and the
find-based listings under `system/`, is kept in the evidence as *detected, not parsed*; the
bodyfile is searched on demand (see File listing).

| Output | What you get |
| --- | --- |
| `process/ps_*lstart*.txt` | Running processes: PID, parent PID, user, terminal, state, command line, and the start time (in the host's time zone, converted to UTC). |
| `network/netstat_-an*.txt` | Connections and listening sockets (BSD/macOS and Linux address formats; PID and program when `netstat -p` printed them). |
| `network/lsof_-*i*.txt` | Network files with the process and UID that held them (macOS). |
| `system/launchctl_list.txt` | Jobs launchd had loaded: label, PID if running, last exit status. |
| `system/last*.txt` | Login sessions, reboots and shutdowns; the year `last` does not print is inferred backwards from the collection date. |
| `packages/softwareupdate_--history*.txt` | macOS updates installed, with their date. |
| `packages/brew_list_*.txt`, `pkgutil_--packages.txt` | Installed Homebrew formulae and casks, installer packages. |
| `system/uname_-a.txt`, `system/sw_vers.txt` | Kernel, architecture, product name and version, as Host Facts. |
| `uac.log` (UAC's own) | Host name, FQDN and time zone UAC recorded, as Host Facts (`/etc/localtime` is a link in UAC's tar, which is not followed). |

All of it is a snapshot of the moment UAC ran. Connections, loaded jobs and installed packages are
timed by the start of the collection (`timestamp_status: collection_time`) and stay off the
Timeline; process start times and logins are real events and appear on it.

## Where the results go

- **Search and Timeline**, filterable by family (`macos_launchd`, `macos_knowledgec`...) and by
  `macos.*` / `uac.*` fields.
- **Search**: each macOS family present in the case (and the shared Unix families) is listed
  under its category in the artifact-type list, with its own columns when chosen.
- **macOS workbench** (`/cases/<id>/mac`): Command History, App & Device Usage (KnowledgeC),
  LaunchAgents & LaunchDaemons, Downloads (Quarantine), Recent Items, Privacy Permissions (TCC),
  File System Events (FSEvents, searched on demand), Live Response.
- **Host Information**: product name and version, kernel, architecture and time zone as Host Facts;
  local accounts from dslocal, with group membership (including `admin`), in the host's users.
- **Sigma**: Linux rules run on the shared Unix families as they do on Linux. There are no macOS
  process-creation events (those come from the Endpoint Security framework, not collected by UAC),
  so macOS `process_creation` rules have nothing to match.

## Review leads

Flags are leads for an analyst; the ones below say when they also become a detection:

- A launchd job whose program is in a temporary or shared location (`/tmp`, `/private/tmp`,
  `/var/folders`, `/Users/Shared`), in a hidden directory, that runs a shell or script interpreter
  with inline code (`bash -c`, `osascript -e`, `python -c`...) or on a script kept in a hidden or
  temporary folder is raised to medium; a job with an Apple-looking label (`com.apple.*`) running
  something Apple does not ship, a hidden script or a program in a temporary folder is raised to
  high. Either becomes a **Suspicious Persistence Entry** detection.
- Shell history commands are classified like any command line (see
  [builtin rules](../rules/builtin_rules.md)): a ClickFix lure pasted into Terminal becomes
  **Encoded Payload Executed** with the decoded command in its reasons. zsh's own character
  encoding is decoded (accents and emoji read correctly) and commands typed over several lines are
  one event.
- A TCC grant of Full Disk Access, Accessibility, Screen Recording, Input Monitoring, synthetic
  input, Endpoint Security or Remote Desktop carries the tag `sensitive_permission`, without a
  higher severity (many legitimate tools need them).
- Accounts with a UID below 500 are the system's own, created with the OS: searchable, kept off
  the Timeline.

## Not parsed

- **ASL** binary logs, **Biome** and **SEGB** streams, Spotlight, Keychains, Mail and Messages: kept in the evidence, not read.
- UAC's hash lists: kept, not indexed (the bodyfile is searched on demand, above).
- LaunchAgents and LaunchDaemons under `/System/Library` and `/Library/Apple`: Apple's own, on the
  sealed system volume, not listed.
- Disk images of a Mac (APFS) and collections from tools other than UAC.
- Group membership (who is in `admin`) needs `/private/var/db/dslocal/nodes/Default/groups/`; UAC 3.4.0's `full` profile did not collect it on the collection tested, so the host's users may show no groups.

## Validation

Validated on one UAC 3.4.0 `full` collection of a recent macOS release on Apple silicon, and with
synthetic files in the tests. Not yet checked on real data: Intel Macs and older macOS releases
(KnowledgeC and TCC columns change between releases; the parsers read the columns that exist),
Safari's `History.db`, Firefox on macOS, a per-user `TCC.db`, the `ir_triage` profile, and the
live-response output of a Linux UAC collection (its formats are covered by synthetic tests only).
