<p align="center">
  <img src="frontend/public/brand/kairon-dfir-logo-horizontal.svg" alt="Kairon DFIR" width="520" />
</p>

<h1 align="center">Kairon DFIR</h1>

<p align="center">
  <strong>Local-first DFIR investigation platform for centralizing artifacts, reducing noise, and reconstructing incidents.</strong>
</p>

<p align="center">
  <img src="docs/assets/screenshots/hero.png" alt="Kairon DFIR case Overview, showing the side menu, the case figures and the investigation progress." width="900" />
</p>

<p align="center">
  <img alt="Beta" src="https://img.shields.io/badge/status-beta-7dd3fc" />
  <img alt="License: AGPL v3" src="https://img.shields.io/badge/license-AGPL--3.0-blue" />
  <img alt="Local-first" src="https://img.shields.io/badge/deployment-local--first-8fd694" />
  <img alt="Docker" src="https://img.shields.io/badge/runtime-docker-2496ed" />
  <img alt="Python and TypeScript" src="https://img.shields.io/badge/stack-python%20%2B%20typescript-111827" />
</p>

<p align="center">
  <a href="https://yokddj.github.io/kairon-dfir/"><strong>📖 Documentation</strong></a>
  &nbsp;·&nbsp;
  <a href="https://yokddj.github.io/kairon-dfir/getting-started/quickstart/">Quick start</a>
  &nbsp;·&nbsp;
  <a href="https://yokddj.github.io/kairon-dfir/getting-started/user_guide/">User guide</a>
</p>

## What Kairon DFIR Is

Kairon DFIR is a self-hosted, case-centric digital forensics and incident response platform. It ingests Windows, Linux, macOS (UAC collections), disk-image, and memory evidence into a single investigation workspace, normalizes it into a common searchable model, and supports the analyst through Search (with columns for each artifact type), Timeline, detections, findings, and reporting — without replacing analyst judgment.

Kairon DFIR is intended for trusted labs and controlled, self-hosted deployments, not as a hosted SaaS. Evidence can contain highly sensitive data; see [SECURITY.md](SECURITY.md) before exposing any deployment beyond your own machine.

![Kairon DFIR walkthrough: Overview, Search, Host Information, Timeline, Execution Story, Findings and Reports.](docs/assets/screenshots/demo.gif)

## Key Capabilities

- Guided evidence intake (upload, disk image, folder, or existing path) with a preflight pipeline preview before anything runs. See [docs/evidence/unified-evidence-ingestion.md](docs/evidence/unified-evidence-ingestion.md).
- Read-only disk image ingestion: RAW, EWF, VMDK, VHD/VHDX, QCOW/QCOW2, VDI. See [docs/evidence/disk-image-ingestion.md](docs/evidence/disk-image-ingestion.md).
- A growing set of normalized Windows, Linux and macOS (UAC) artifacts feeding Search, Timeline, detections, findings, and reports. See [docs/artifacts/parser-coverage.md](docs/artifacts/parser-coverage.md) for exact status per family.
- Per-host Host Facts (host name, OS, kernel, architecture, time zone, from Linux, Windows, macOS, UAC and memory evidence) and a cross-platform Local Accounts inventory (Linux passwd/shadow/group, Windows SAM accounts corroborated by ProfileList, macOS dslocal). See [docs/evidence/host-information.md](docs/evidence/host-information.md).
- Case-scoped Search, Timeline, Command History, Execution Story, Incident Timeline, Findings, and reports in Markdown and PDF. Search is one page for every artifact type, disk and memory: category cards, an artifact type list with that type's own columns, predefined searches per platform and server-side sorting. See [docs/search-and-investigation/search.md](docs/search-and-investigation/search.md).
- Host identity checks: evidence that names a different machine than the host it was filed under, or two hosts that look like one machine, raise a notice to merge, alias or keep apart. See [docs/evidence/host-information.md](docs/evidence/host-information.md).
- Windows crash and hang reports (`Report.wer` and the Application log's WER records) as execution evidence, and email from EML/MBOX files and Windows Mail's `store.vol`. See [docs/artifacts/wer.md](docs/artifacts/wer.md) and [docs/artifacts/email.md](docs/artifacts/email.md).
- Update check and instance settings in the web UI, with an optional host agent for *Update now*. See [docs/operations/updates-and-settings.md](docs/operations/updates-and-settings.md).
- Persistence checks with [PyrsistenceSniper](https://github.com/Hexastrike/PyrsistenceSniper) (125 Windows and 41 Linux checks) over each system folder of an evidence, shown in Startup & Persistence. See [docs/artifacts/persistence_checks.md](docs/artifacts/persistence_checks.md).
- Sigma and YARA detections, analyst-triggered rather than an always-on background scan, plus built-in detections created at the end of each ingest. See [docs/rules/rules_sigma_yara.md](docs/rules/rules_sigma_yara.md).
- An optional AI assistant, scoped to the open case, that answers questions with read-only lookups over the same data the analyst can open; it is off until an administrator configures a model provider. See [docs/operations/ai-assistant.md](docs/operations/ai-assistant.md).
- An optional MCP server so any MCP-compatible client (an IDE, a desktop assistant...) can look at a case read-only with the same tools as the AI assistant. See [docs/operations/mcp-server.md](docs/operations/mcp-server.md).
- A Memory Analysis capability for authorized RAM evidence, with its own worker, run tables and memory index; what it finds reaches the case Timeline (Volatility's dated events and MemProcFS's timelines), Search, Command History and Persistence (MemProcFS's scheduled tasks and services); findings can be created from Find Evil, process, network and suspicious-memory rows, and the report has a Memory Analysis section; Sigma and built-in detections run on the event log records and Amcache entries MemProcFS recovers; the rest of the memory results do not reach Detections or SIEM export. Actual Volatility/MemProcFS analysis execution is opt-in per deployment. See [docs/memory/memory_analysis.md](docs/memory/memory_analysis.md).
- Evidence SHA-256, integrity checks, and custody events. See [docs/evidence/evidence-integrity.md](docs/evidence/evidence-integrity.md).

## Linux Support

Kairon ingests Linux triage collections (manual ZIP/TAR or Velociraptor) and
disk images, and normalizes them into Search and Timeline:
authentication and system logs, the systemd journal (including binary
`.journal` files), audit logs, Apache and nginx, MySQL/MariaDB and PostgreSQL,
Postfix/Dovecot/Exim mail, OpenVPN and strongSwan, firewalls and fail2ban,
Docker/Kubernetes logs and audit, Sysmon for Linux, shell history, cron,
systemd units, SSH, sudoers, packages, persistence hooks and OS identity.
Linux Sigma rules (including the web-server rules) run against these logs.
Linux memory images are analyzed with Volatility 3 (processes, network, open
files, kernel modules, suspicious memory, bash history, page-cache files and a
Linux Find Evil) once a symbol file for the exact kernel is provided.
See [docs/linux/linux-support.md](docs/linux/linux-support.md) for exact
coverage and known gaps.

## macOS Support (experimental)

Kairon reads macOS from UAC collections (`uac -p full` or `-p ir_triage`), and
from them only a fixed list of artifacts: LaunchAgents and LaunchDaemons,
quarantine events, KnowledgeC, TCC permissions, local accounts and groups,
recent items, install.log, wifi.log and launchd.log, the Unified Logs (the
subsystems of forensic value by default), shell histories and the other Unix
files macOS shares with Linux, browser history including Safari, and UAC's
live-response output (processes, connections, logins, packages; also parsed for
Linux UAC collections). FSEvents and the UAC bodyfile are too large to index:
they are searched on demand, and hunted for infostealer staging at ingest. ASL,
Biome and APFS disk images are not supported. See
[docs/macos/macos-support.md](docs/macos/macos-support.md).

## Architecture

Kairon DFIR is organized around a **Core Platform** (case/evidence/host substrate, artifact and platform registries, generic ingestion pipeline, Search/Timeline, Findings/Reports) that every capability builds on without shaping it, plus **Core DFIR Capabilities** (Windows, Linux, Memory Analysis, Rules Engine) that depend on the Core Platform but never the other way around.

The stack itself is three planes: a React/TypeScript frontend, a FastAPI/Python backend with Redis-queued workers, and PostgreSQL + OpenSearch + filesystem storage for metadata, search, and evidence.

See [docs/roadmap.md](docs/roadmap.md) for capability maturity [docs/architecture/overview.md](docs/architecture/overview.md) for the full architecture writeup, and [docs/architecture/codebase-map.md](docs/architecture/codebase-map.md) for where each part lives in the code.

## Installation

Requirements:

- **Linux** (Ubuntu/Debian recommended) with Docker and Docker Compose v2.
- **macOS** with Docker Desktop (best-effort).
- **Windows** via WSL2 (Ubuntu) — see [docs/getting-started/windows-wsl.md](docs/getting-started/windows-wsl.md). Native PowerShell is not supported.
- 4 CPU cores / 16 GB RAM minimum (8+ cores / 32 GB preferred for multi-host or large-MFT evidence).
- Persistent disk sized for uploaded evidence plus extracted/indexed data.

```bash
git clone https://github.com/yokddj/kairon-dfir.git
cd kairon-dfir
./scripts/setup.sh
```

The setup wizard generates configuration, builds Docker images, and starts all services. Configuration defaults are documented in `.env.example`. See [docs/deployment/deployment.md](docs/deployment/deployment.md) for the full deployment reference (environment variables, volumes, health checks, upgrades) and [docs/deployment/deployment-modes.md](docs/deployment/deployment-modes.md) for `localhost` / `lan` / `https` modes.

## Quick Start

Open the URL the setup wizard prints at the end — the first-run wizard creates your admin account directly in the browser. See [docs/getting-started/first-run.md](docs/getting-started/first-run.md) for the full first-run flow and troubleshooting, and [docs/getting-started/roles-and-permissions.md](docs/getting-started/roles-and-permissions.md) for the two-role model (Administrator / Standard user).

## Investigation Workflow

1. **Create a case** — open Kairon DFIR, go to Cases, create a case with a name and timezone.
2. **Add evidence** — open the case, go to Evidence & Ingest, upload a supported evidence archive or collection.
3. **Index evidence for investigation** — use recommended indexing for the normal path, or index selected artifact types for a focused parse.
4. **Capture findings and notes** — create draft notes or confirmed findings from Evidence Detail, Search, Timeline, Detections or Memory.
5. **Triage** — work through Investigation Home, Search (predefined searches per OS), and Command History.
6. **Build findings** — promote relevant evidence into Findings and add key events to the Incident Timeline.
7. **Generate a report** — export a Markdown report once evidence and findings exist.

Kairon DFIR assists the analyst; final interpretation remains the analyst's responsibility. See [docs/getting-started/user_guide.md](docs/getting-started/user_guide.md) for the full walkthrough.

## Documentation

Read it at **https://yokddj.github.io/kairon-dfir/** (searchable, with screenshots), or start at the [documentation index](docs/index.md) in the repository, for the full, organized set of guides — getting started, architecture, evidence intake, per-artifact parser reference, Linux support, Memory Analysis, search and investigation, rules, deployment, and operations.

## License

Kairon DFIR is licensed under the GNU Affero General Public License v3.0 (AGPL-3.0) — see [LICENSE](LICENSE). Third-party tools and dependencies retain their own licenses and are not covered by this project's license grant; see [NOTICE](NOTICE) and [SECURITY.md](SECURITY.md#third-party-tools) for detail, in particular on Eric Zimmerman Tools, which are downloaded at Docker build time and not vendored in this repository.

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for how to build, test, and submit changes, and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) for community expectations.

## Author and maintainer

Kairon DFIR was created and is maintained by Alejandro Gómez Román.
