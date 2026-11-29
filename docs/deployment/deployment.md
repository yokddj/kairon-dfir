# Deployment Guide

This guide describes a controlled, self-hosted deployment of Kairon DFIR. It is not a guide for exposing the stack directly to the public Internet — see [`/SECURITY.md`](https://github.com/yokddj/kairon-dfir/blob/main/SECURITY.md) for the deployment security boundary.

## Scope

The stack runs:

- `frontend` on port `5173`
- `backend` on port `8000`
- `worker`
- `postgres`
- `redis`
- `opensearch`

Rules, reports, parser rebuilds and SRUM Windows-worker parsing are not part of initial evidence indexing. They remain explicit analyst actions.

## Requirements

- Docker and Docker Compose plugin.
- 4 CPU cores minimum for small deployments; 8+ preferred for multi-host evidence.
- 16 GB RAM minimum; 32 GB preferred when using full MFT and OpenSearch.
- Persistent disk sized for evidence plus indexed data. For validation or training evidence, size storage according to the dataset owner's guidance.
- Private network access only. Do not expose the stack directly to the Internet.

If your user cannot run `docker` without `sudo` (not a member of the `docker` group), add it
once instead of prefixing every command with `sudo`:

```bash
sudo usermod -aG docker "$USER"
# log out and back in (or `newgrp docker`) for the group change to take effect
```

Always run `scripts/setup.sh`/`scripts/upgrade.sh` and `docker compose` the same way every time
(either always with `sudo`, or never). Mixing the two makes `.env` (written `chmod 600`, owner-only)
unreadable to whichever one you ran it without: the file is still there, but `sudo cat .env` works
while a plain `cat .env` reports "permission denied", or vice versa, depending on which run created
it last.

## First-Time Setup

1. Run the setup script, which generates `.env` with real random secrets
   (session secret, Postgres and OpenSearch passwords) instead of placeholder
   values you'd otherwise have to fill in by hand:

```bash
bash scripts/setup.sh
```

   `.env.example` is a reference of every available key, not a template to
   copy and hand-edit — `scripts/setup.sh` is the supported way to produce
   a working `.env`.

2. Keep these defaults unless you have a reason to change them:

```bash
DFIR_ALLOW_HOST_PATH_IMPORT=false
MAX_PARALLEL_ARTIFACTS=1
MAX_PARALLEL_RULE_RUNS=1
OPENSEARCH_JAVA_HEAP=2g
```

3. `scripts/setup.sh` builds and starts the stack by default. If you ran it
   with `--no-start`, start it now:

```bash
docker compose up -d --build
```

4. Verify health:

```bash
./scripts/dfir-healthcheck.sh
```

Default endpoints once the stack is up:

- frontend: `http://localhost:5173`
- backend docs: `http://localhost:8000/docs`

## Deploy vs upgrade

- **First install, or you intentionally want to reconfigure from scratch** (change deployment
  mode, regenerate secrets, etc.): `bash scripts/setup.sh`. It runs the interactive wizard
  (or `--non-interactive` with flags) and writes a new `.env`.
- **An existing deployment that already has a working `.env`** (new Kairon version, a config
  tweak like `KAIRON_API_PORT`, or just restarting after a host reboot): `./scripts/upgrade.sh`
  instead. It pulls the latest code, preserves the existing `.env` and all its secrets, migrates
  newly added settings into it, then rebuilds and restarts. It does not run the interactive
  wizard and does not touch `KAIRON_DEPLOYMENT_MODE`, `KAIRON_PUBLIC_URL`, or any secret.

Re-running `setup.sh`'s interactive wizard against an existing deployment also works (it detects
the existing `.env` and offers to keep its secrets), but `upgrade.sh` is the more direct,
scriptable path for a deployment that is already configured the way you want it. To change a
single setting (e.g. a port) without going through either wizard, edit `.env` directly and run
`docker compose up -d --build`, or use `./scripts/upgrade.sh` to also pick up any new upstream
settings at the same time. Many settings can also be changed from **System > Instance settings**,
and **System > Updates** says when the followed branch has new commits; see
[Updates and instance settings](../operations/updates-and-settings.md).

## Environment Variables Reference

Every setting an operator may change is in `.env` itself, at the end, commented, with its default
and a short explanation (the "Settings reference" block): uncomment a line to change it, then
apply with `./scripts/upgrade.sh` (or `docker compose up -d`). `setup.sh` writes the block with a
new `.env`; each upgrade appends the settings that release introduced, without touching any line
already there. `scripts/sync-env-reference.sh` does the same by hand. The defaults themselves live
in `config/defaults.env`; a value set in `.env` overrides them.

### Database / queue

- `POSTGRES_DB`
- `POSTGRES_USER`
- `POSTGRES_PASSWORD`
- `POSTGRES_HOST`
- `POSTGRES_PORT`
- `REDIS_URL`

### OpenSearch

- `OPENSEARCH_HOST`
- `OPENSEARCH_PORT`
- `OPENSEARCH_USER`
- `OPENSEARCH_PASSWORD`
- `OPENSEARCH_INITIAL_ADMIN_PASSWORD`
- `OPENSEARCH_INDEX_PREFIX`
- `OPENSEARCH_JAVA_HEAP`

### Backend / evidence

- `BACKEND_DATA_DIR`
- `BACKEND_TEMP_DIR`
- `BACKEND_MAX_UPLOAD_SIZE`
- `BACKEND_MAX_EXTRACTED_FILES`
- `BACKEND_MAX_EXTRACTED_BYTES`
- `DFIR_ALLOW_HOST_PATH_IMPORT`
- `DFIR_ALLOWED_EVIDENCE_ROOTS`

### Performance / ingest

- `INGEST_BATCH_SIZE`
- `OPENSEARCH_BULK_DOCS`
- `OPENSEARCH_BULK_BYTES`
- `BACKEND_UVICORN_WORKERS`
- `MAX_PARALLEL_ARTIFACTS`
- `MAX_PARALLEL_RULE_RUNS`
- `SEARCH_DEFAULT_PAGE_SIZE`
- `SEARCH_MAX_PAGE_SIZE`

### YARA

- `YARA_SCAN_RAW_EVIDENCE`
- `YARA_SCAN_PARSED_OUTPUTS`
- `YARA_SCAN_ARCHIVES`
- `YARA_SCAN_TEXT_OUTPUTS`
- `YARA_MAX_FILE_SIZE_MB`

### Frontend

- `FRONTEND_API_BASE_URL`

The full, authoritative list with defaults is `config/defaults.env` (copied, commented, into `.env`).

## Volumes and Data

Persistent Docker volumes:

- `postgres_data`: cases, evidence metadata, findings, reports, rules, timeline metadata.
- `opensearch_data`: indexed events and search data.

Repository data directory:

- `./data`: uploaded evidence staging, extracted evidence data, generated artifacts, temporary files.

Read-only external evidence mounts:

- `./data/local-mounts/mnt-evidence:/mnt/evidence:ro`
- `./data/local-mounts/data-evidence:/data/evidence:ro`
- `./data/local-mounts/cases:/cases:ro`

These paths are the expected bases for `server-mounted path` selection when `DFIR_ALLOW_HOST_PATH_IMPORT=true`.

Do not store secrets in repository files. `.env` is local deployment state.

### Why doesn't my local path work?

If you type a path into the UI such as:

- `C:\Users\analyst\Desktop\Evidence`
- `/home/user/Evidence`
- `/opt/evidence`

the backend cannot read it just because it exists on your own machine — the backend runs in its own container. You must either:

1. use **Upload file** from the browser, or
2. mount/share that folder on the server under one of the allowed roots above (e.g. `./data/local-mounts/mnt-evidence`).

## Health Checks

Use:

```bash
./scripts/dfir-healthcheck.sh
```

It checks:

- frontend HTTP
- backend docs and `/health`
- OpenSearch cluster status
- Redis/RQ queues
- worker presence
- data directory disk usage
- parser tool availability
- task health warnings

The in-app System page and `/api/system/status` expose the same operational components.

## Operations

Selective restarts:

```bash
docker compose up -d --force-recreate backend
docker compose up -d --force-recreate frontend
docker compose up -d --force-recreate opensearch
docker compose up -d --scale worker=1
```

Checking status:

```bash
docker compose ps
docker compose logs -f backend
docker compose logs -f worker
docker compose logs -f opensearch
curl -I http://localhost:5173
curl -I http://localhost:8000/docs
```

If you change `OPENSEARCH_JAVA_HEAP`, recreate `opensearch`. If you change `BACKEND_UVICORN_WORKERS`, recreate `backend`. To scale workers, use `docker compose up -d --scale worker=<N>`.

## Security Notes

The stack is intended for a trusted private network, VPN, or authenticated reverse proxy.

By default only the UI (`5173`) listens on the network; the API (`8000` by default, override with `KAIRON_API_PORT` if already taken by something else, e.g. Splunk Web) listens on this machine only (`KAIRON_API_BIND`), and OpenSearch, Postgres and Redis are not published at all. Kairon requires its own sign-in; see [Deployment Modes](deployment-modes.md#request-protection) for how requests and sign-in attempts are protected.

Do not expose these ports directly to the public Internet:

- `5173`
- `8000`
- `5601`
- `9200`
- `5432`
- `6379`

If authentication is not configured at the reverse proxy, the deployment is not suitable for exposure beyond a trusted network.

Recommended reverse proxy controls:

- VPN or IP allowlist.
- TLS termination.
- HTTP basic auth or SSO in front of frontend/backend.
- No public access to Postgres, Redis or OpenSearch.

Additional operational hygiene:

- Do not mount `docker.sock` without an explicit, deliberate reason.
- Keep `DFIR_ALLOWED_EVIDENCE_ROOTS` restricted to real evidence roots.
- Do not enable host-path import unless you need it.
- Run YARA scans with size and scope limits.
- Avoid publishing `postgres`, `redis`, and `opensearch` to the host unless necessary.

## Operational Smoke After Deploy

Run:

```bash
./scripts/dfir-healthcheck.sh
```

Then validate in the UI:

- open Case Home
- run Search for a known term from a controlled validation case, if one is loaded
- open Search and choose an artifact type
- preview or export a report
