# Search

`Search` is the main investigation workspace: every artifact type of the case, disk and memory, is searched and browsed from here. `Search Timeline` is a Search view for exploring results filtered by time; `Incident Timeline` is the curated/reportable story of the case.

The separate **Artifact Views** page is gone: its per-type columns now appear in Search when one artifact type is chosen, and old `/cases/<id>/artifacts?...` links open Search on the same type.

![Search: category cards with record counts, the Processes artifact type chosen under Execution, and its own columns.](../assets/screenshots/search.png)

## What it supports

- category cards and one **Artifact type** list (below).
- **Predefined searches** for common questions, per platform.
- free text and IOC-aware search.
- command flags and Windows paths as phrases.
- filters by case, evidence, host, time, artifact type, parser, backend variant, markings and risk.
- include/exclude filters.
- facets and quick filters.
- event detail with pivots.
- links to Command History, Execution Story, Search Timeline, Findings and Reports.

## Case time window

The time range is one window per case, shared by Search, Timeline, Command History, Linux Authentication and the memory Shell History tab (where it filters by process start time): set it on any of them and it still applies after moving to another. While it is set, the top bar shows it as a `Time: … → …` chip; its ✕ clears it everywhere. *Clear time* and *Clear filters* clear it too.

- It is kept per case (a window from one incident means nothing in another) and survives a reload.
- A link that carries `time_from`/`time_to` (for example *events around this one*) replaces the window; a link without them keeps it.
- The From/To inputs are read and shown in the timezone selected in the top bar (user, case or UTC), the same one result timestamps use; the API always receives UTC.
- An upper bound typed to the minute (`10:45`) covers the whole minute (up to `10:45:59`).
- Documents without a valid forensic timestamp are excluded while a window is set.

## Text match modes

Search, Timeline and Command History use the same text engine, with the same three modes (`search_mode` in the API):

| Mode | Matches | Example |
| --- | --- | --- |
| **Smart** (default) | words in any order; detects hashes, IPs, domains, paths, SIDs and commands; a bare stem also matches inside longer values; supports the field syntax below | `comsvcs` finds `comsvcs.dll` |
| **Contains** | the whole text as a case-insensitive substring (128 characters max); field syntax is taken literally | `invoke-webrequest http` |
| **Exact** | the whole text as an exact phrase, or an exact hash / IP / SID / GUID | `powershell -enc` |

A bare Windows event ID (`4624`) is always matched as an event ID.

## Categories, artifact types and disk or memory

Above the results, cards group the case's artifact types: **All**, **Execution**, **Persistence**, **Logons & accounts**, **Browsers & downloads**, **System logs**, **Files**, **Devices, network & cloud**, **System & registry** and **Memory**, each with the number of records the case holds. A category the case has nothing in stays dimmed with *none*.

- Choosing a card narrows the search to its types; the **Artifact type** list then offers only those types, with their counts.
- Choosing one type (or several that share a layout) shows that type's own columns, the ones the former Artifact Views page had (Prefetch run count and last run, MFT timestamps, Defender threat and action...). Startup & Persistence, MOTW, email and MFT keep their dedicated view inside Search.
- When the case has both disk and memory evidence, a **Disk + memory / Disk / Memory** switch narrows by origin. Each result carries a **Disk** or **Memory** badge (the parser or plugin is in its tooltip). Timelines recovered from a memory image (MemProcFS, Volatility) count as Memory.
- A search held to a category or type returns only records of those types: findings are not mixed in unless *Finding* is one of them.

Memory families are listed as their own types (Processes, Network connections, DLLs and modules, Handles, Injected code, MemProcFS timelines...), so they never collide with disk types of the same name.

## Predefined searches

**Predefined searches** opens a catalogue of ready-made searches for Windows, Linux, macOS and memory (high-risk events, programs that ran, process creation, PowerShell activity, services, scheduled tasks, logons, browser history, downloads, logs cleared, Defender detections...). The catalogue opens on the platforms the case has. A search the case cannot answer stays listed, dimmed, with the reason (for example *not collected in this case*). Running one replaces the category and origin chosen before, so it searches exactly what it says.

## Sorting

Clicking a column header sorts on the server, over all matches, not just the page shown (`sort=<field>:<asc|desc>` in the API). Columns stored as one exact value sort: time, severity, host, user, program, artifact, event ID, file name, path and size, MFT timestamps, addresses and ports. Free-text columns (message, command line) and columns that combine several fields (Prefetch run count and last run, the execution path) do not sort; their header is not a button.

## Search syntax help

The **Search syntax** link under the query box lists the operators and shortcuts below as examples; clicking one fills the box.

## Quick filters

| Quick filter | Matches |
| --- | --- |
| Downloads | browser downloads, BITS transfers (job database and BITS-Client log), interrupted/started downloads and Zone.Identifier (MOTW) marks |
| Process executions | process creation (4688, Sysmon 1) and execution evidence (Prefetch run times) |
| PowerShell activity | PowerShell's own logs (4103/4104/400/800, PSReadLine history) **or** any event of `powershell.exe`/`pwsh.exe`, written into the query box as field syntax so it stays visible and editable |

Applying a quick filter replaces the previous one; the query text you typed yourself is kept.

## Command and path queries

Search treats command flags as literal text. These examples should search for text/technical fields, not negative operators:

- `powershell -ep bypass`
- `"powershell -ep bypass"`
- `-ep`
- `-nop`
- `-w hidden`
- `NoExit`
- `script.ps1`
- `C:\Users\Public\script.ps1`
- `/c C:\Users\Public\remote-admin.exe`
- `C:\Users\Public\remote-admin.exe`
- `example-control.test`

To exclude results, use:

- `does not contain` filters
- `exclude_q`
- negative artifact/host/parser/source filters
- `NOT` syntax documented in advanced mode

Do not use `-term` expecting implicit exclusion.

## Fields searched by `q`

Search prioritizes:

- `process.command_line`
- parent process command line
- command / normalized command
- `key_entity`
- `file.path`
- `object.name`
- `defender.path`
- `threat.name`

It also searches in:

- event message / summary
- registry path
- DNS / URL / domain fields
- source file
- MFT path/name
- RecentDocs / OpenSaveMRU paths
- Defender threat/action/path
- Command History command/launcher/family
- LNK/Jumplist targets
- Amcache/Shimcache paths

## Path matching

Windows paths are matched through:

- raw full path
- slash/backslash variants
- lowercase variants
- basename expansion
- selected wildcard fields

Example: `C:\Users\Public\remote-admin.exe` can match a full path or `remote-admin.exe`.

## Host filtering

Host filters are alias-aware. Filtering by `HOST-A` can match documents observed as:

- `HOST-A`
- `host-a`
- `host-a.example.local`

The original observed host remains visible in details.

## Search Timeline as Search view

Search Timeline preserves Search context:

- case
- evidence
- host
- query
- time range
- artifact filters

MFT/filesystem documents are excluded by default from Search Timeline because full MFT can add hundreds of thousands of timestamped rows. Include them with:

- `artifact_type=mft` (choosing the MFT type in Search)
- `include_filesystem_timeline=true`

## Hiding routine system activity

*Hide routine system activity* (Search and Timeline, off by default, `hide_routine=true` in the API) hides the process starts the operating system makes on its own. A process start is hidden only when three facts on the event match a known-good baseline: the process name is a core system process (svchost.exe, services.exe, lsass.exe, WmiPrvSE.exe, .NET ngen workers, systemd daemons...), its image lives in the directory it always runs from, and its parent is the process that always starts it. An event missing the path or the parent is never hidden. A svchost.exe started from another folder or by another parent stays visible: that is the masquerading this baseline exists to expose. Tools an attacker also uses (wevtutil, schtasks, rundll32, PowerShell, cmd, conhost, sshd...) are never in the baseline. Other events from these processes (network, file) are not affected. Memory process rows carry no parent name and are never hidden. The baseline lives in `backend/app/services/routine_activity.py`.

## Advanced backend filters

EZ Tool advanced rebuilds can produce additional docs for LNK, Jumplist, Amcache and Shimcache.

Default Search hides advanced variants to avoid duplicate-looking results. Use:

- `backend_variant=advanced`
- `backend_variant=all`
- `parser_backend=<backend>`

when comparing or explicitly investigating advanced parser output.

## Field syntax

Search accepts an allowlisted subset of a query language. It is not full KQL or Lucene; anything it does not understand returns a clear error with examples instead of a wrong result.

| Syntax | Example |
| --- | --- |
| field and value | `process.name:powershell.exe`, `file.name:"invoice.docm"` |
| several terms (AND is implicit) | `eventid:4624 logontype:10` |
| `OR` and parentheses | `(eventid:4624 OR eventid:4625) user:admin` |
| `NOT` | `NOT artifact.type:mft` |
| numeric comparison | `risk_score>=70` |
| field present | `has:file.path` |
| wildcard | `provider:*Sysmon*`, `package:openssh*` |

A leading wildcard (`*value`) is accepted only on fields where it is useful (paths, command lines, channels, providers, service and task names, file names); elsewhere use a prefix (`value*`). There are limits on the number of `OR` and wildcard clauses so one query cannot overload the index.

### Shortcuts

Short names that expand to the full field(s):

| Shortcut | Searches | Example |
| --- | --- | --- |
| `host:` `user:` | host name, user name (Windows and Linux) | `user:root` |
| `process:` `command:` `exe:` | process name, command line, executable path | `process:sshd` |
| `file:` `path:` `hash:` | file path/name, any path, SHA-256/SHA-1/MD5 | `hash:<sha256>` |
| `ip:` `port:` `proto:` | source/destination address, port, protocol | `ip:203.0.113.9` |
| `domain:` `url:` | DNS, URL and e-mail domains; full URL | `url:*example.test*` |
| `type:` `artifact:` `parser:` `source:` | event type, artifact type, parser, detection source | `type:logon_failed` |
| `risk:` `severity:` `status:` | risk score, severity, status | `risk>=70` |
| `rule:` | rule name, title or id | `rule:mimikatz` |

Windows event logs:

| Shortcut | Field | Example |
| --- | --- | --- |
| `eventid:` | event ID | `eventid:4688` |
| `channel:` | log channel | `channel:Security` |
| `provider:` | event provider | `provider:*Sysmon*` |
| `logontype:` | logon type (2 interactive, 3 network, 10 remote desktop…) | `logontype:10` |
| `service:` | service name (7045, 4697) | `service:*remote*` |
| `task:` | scheduled task name (4698-4702) | `task:*Update*` |

Event IDs are reused by different logs (4104 is PowerShell, but also other providers): add `channel:` or `provider:` when an ID is ambiguous.

Linux:

| Shortcut | Field | Example |
| --- | --- | --- |
| `action:` | event action (login, sudo, ban…) | `jail:sshd action:fail2ban_ban` |
| `runas:` | target user of sudo/su | `runas:root` |
| `package:` `pkgaction:` | package name, install/remove/upgrade | `package:openssh* pkgaction:install` |
| `indicator:` | suspicious-pattern flags on commands, web requests and containers (`reverse_shell`, `embedded_base64`, `ip_port_reference`, `privileged_container`, `secret_access`…) | `indicator:reverse_shell` |
| `timequality:` | how the timestamp was resolved (see [Linux support](../linux/linux-support.md)) | `timequality:inferred_year` |
| `verdict:` `jail:` | firewall verdict, fail2ban jail | `verdict:block` |
| `webserver:` `xff:` | web server, X-Forwarded-For | `webserver:nginx` |
| `library:` `pam:` | preloaded library, PAM module | `pam:pam_exec.so` |
| `audit:` `auditkey:` `sysmon:` | auditd type and key, Sysmon for Linux event ID | `auditkey:passwd_changes` |
| `dbengine:` `database:` `dbcommand:` `sql:` `dbstatus:` `dberror:` | database logs | `sql:*DROP*` |
| `vpn:` `vpnstatus:` `vpnip:` `vpnconn:` | VPN logs | `vpn:openvpn` |
| `sender:` `recipient:` `queue:` `mailstatus:` `mailservice:` `relay:` | mail logs | `mailstatus:bounced` |
| `container:` `image:` `pod:` `stream:` | container logs | `container:web` |
| `verb:` `resource:` `subresource:` `namespace:` `k8sobject:` `decision:` | Kubernetes audit | `verb:create resource:secrets` |
| `logformat:` | text log format detected | `logformat:syslog` |

Any `linux.*` field can also be searched by its full name.

Windows Error Reporting (crash and hang reports, see [WER](../artifacts/wer.md)):

| Field | Example |
| --- | --- |
| `wer.exception_code` | `wer.exception_code:c0000005` |
| `wer.module_name` | `wer.module_name:ntdll.dll` |
| `wer.app_path`, `wer.module_path` | `wer.app_path:*\\Temp\\*` |
| `wer.loaded_modules` | `wer.loaded_modules:*\\Users\\Public\\*` |
| `wer.event_type`, `wer.app_name`, `wer.report_id` | `wer.event_type:BEX64` |

The **Investigation Guide** page in the app (sidebar, under Docs) has ready-made searches per question (persistence, logons, lateral movement, sudo…) that run on the active case.

## Result window

Search pages through the first 10,000 results of a query, which is the index's result window. The total is still counted exactly; when a page would go past 10,000 the pager says so instead of failing. Narrow the query (time range, host, artifact) to reach the rest, or sort the other way to see the oldest results first.
