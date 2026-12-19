#!/usr/bin/env bash
set -euo pipefail

# Kairon DFIR one-command deployment script.
# Usage: bash scripts/setup.sh                 (interactive: configure + build + start)
#        bash scripts/setup.sh --non-interactive --mode lan --url http://192.0.2.10:5173
#        bash scripts/setup.sh --upgrade        (pull + rebuild + restart, preserves data)
#        bash scripts/setup.sh --validate-only
#        bash scripts/setup.sh --no-start       (configure + build only)
#        bash scripts/setup.sh --no-build       (configure + start only, warns about stale images)
#        bash scripts/setup.sh -h

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
# shellcheck source=lib/checkout.sh
source "$SCRIPT_DIR/lib/checkout.sh"

# ---- Platform detection ----
detect_platform() {
  local os
  os="$(uname -s 2>/dev/null || echo "unknown")"

  # Detect Windows native shells (Git Bash, MSYS2, Cygwin)
  if [[ "$os" == MINGW* ]] || [[ "$os" == MSYS* ]] || [[ "$os" == CYGWIN* ]]; then
    cat >&2 <<'EOF'
Windows native shell detected.

Kairon deployment on Windows is supported through WSL2.
Please open Ubuntu/WSL2, clone the repository inside the Linux filesystem,
and run:
    ./scripts/setup.sh

Native PowerShell/CMD deployment is not supported in this beta.
EOF
    exit 3
  fi

  # Detect WSL2
  if grep -qi microsoft /proc/version 2>/dev/null; then
    echo "WSL2 detected."
    if [[ "$ROOT_DIR" == /mnt/* ]]; then
      cat >&2 <<'EOF'
WARNING: Repository is under /mnt (Windows filesystem).
This may cause performance issues, permission errors, and line-ending problems.
Recommended: clone inside the WSL Linux filesystem instead:
    cd ~ && git clone https://github.com/yokddj/kairon-dfir.git
EOF
    fi
    echo "Recommended repository location: ~/kairon-dfir"
    echo ""
    
    if ! docker info >/dev/null 2>&1; then
      cat >&2 <<'EOF'
Docker is installed but not reachable from WSL2.
Enable Docker Desktop WSL integration for this distribution,
or install Docker Engine inside WSL.
EOF
    fi
  fi

  if [[ "$os" == Darwin ]]; then
    echo "macOS detected. Docker Desktop must be installed and running."
    echo "Support is best-effort in this beta."
    echo ""
  fi
}

# ---- Configuration variables ----
DEPLOYMENT_MODE=""
PUBLIC_URL=""
AUTH_ENABLED="true"
ENABLE_MEMORY="${KAIRON_ENABLE_MEMORY:-false}"
# Opt-in to MemProcFS's built-in YARA rules (Elastic Security content) in Find Evil, by accepting
# the Elastic License 2.0 on the operator's behalf -- a separate, non-OSI license from Kairon's
# and MemProcFS's own AGPL-3.0. Only meaningful (and only asked) when memory analysis is enabled.
MEMPROCFS_YARA_ACCEPT_ELASTIC_LICENSE="${KAIRON_MEMPROCFS_YARA_ACCEPT_ELASTIC_LICENSE:-false}"
# Host agent (scripts/kairon-agent.sh): lets an administrator restart or upgrade Kairon from the web
# UI. Asked like memory analysis; installed by scripts/host-agent.sh after the services start.
HOST_AGENT="${KAIRON_HOST_AGENT:-false}"
BOOTSTRAP_ADMIN_USERNAME=""
BOOTSTRAP_ADMIN_EMAIL=""
INTERACTIVE=true
DO_BUILD=true
DO_START=true
DO_UPGRADE=false
FORCE_RECREATE=false
VALIDATE_ONLY=false
SET_MEMORY=""
HEALTH_TIMEOUT="${KAIRON_HEALTH_TIMEOUT_SECONDS:-180}"

usage() {
  cat <<'EOF'
Kairon DFIR setup — configure, build and start all services.

Usage: bash scripts/setup.sh [OPTIONS]

  Run without options for interactive mode.

Options:
  --non-interactive        Run without prompts (requires --mode and --url).
  --mode MODE              Deployment mode: localhost, lan, https.
  --url URL                Public URL (e.g. http://localhost:5173).
  --memory                 Enable memory analysis feature.
  --host-agent             Install the host agent (restart/upgrade from the web UI).
  --admin-user USERNAME    Bootstrap admin username.
  --admin-email EMAIL      Bootstrap admin email.
  --no-build               Skip Docker image build (warns about stale images).
  --no-start               Generate .env and build but do not start services.
  --force-recreate         Pass --force-recreate to docker compose up.
  --upgrade                Pull code, rebuild, restart — preserves all data.
  --set-memory on|off      Turn memory analysis on or off on an existing installation (no
                           code pull): updates .env, builds/starts or stops the memory worker.
  --validate-only          Validate prerequisites and .env, exit without changes.
  --debug                  Write generated secrets to stdout.
  -h, --help               Show this message.

Deployment modes:
  localhost  Single machine, browser and Kairon on the same host
  lan        Server on a trusted private network, accessed from other machines
  https      Public domain with TLS reverse proxy

Environment variables (non-interactive mode):
  KAIRON_DEPLOYMENT_MODE
  KAIRON_PUBLIC_URL
  KAIRON_ENABLE_MEMORY
  KAIRON_MEMPROCFS_YARA_ACCEPT_ELASTIC_LICENSE
                    Enable MemProcFS's built-in YARA rules in Find Evil by
                    accepting the Elastic License 2.0 on the operator's
                    behalf (default false; only meaningful with memory
                    analysis enabled). See docs/memory/memory_analysis.md.
  KAIRON_API_PORT   Host-side API port, default 8000 (set if already in use,
                    e.g. by Splunk Web; the browser still uses 5173).
EOF
  exit 0
}

generate_secret() {
  openssl rand -hex 32
}

check_prerequisites() {
  local missing=()
  for cmd in git docker openssl curl; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
      missing+=("$cmd")
    fi
  done

  if ! docker compose version >/dev/null 2>&1; then
    missing+=("docker compose (v2)")
  fi

  if [[ "${#missing[@]}" -gt 0 ]]; then
    echo "ERROR: Missing prerequisites: ${missing[*]}" >&2
    echo "Install them and re-run this script." >&2
    exit 1
  fi

  if ! docker info >/dev/null 2>&1; then
    echo "ERROR: Docker daemon is not running or not accessible." >&2
    exit 1
  fi
}

port_in_use() {
  local port="$1"
  ss -tlnp 2>/dev/null | grep -q ":${port} " || lsof -i ":${port}" >/dev/null 2>&1
}

# True if the container currently publishing `port` (if any) is one of this project's own
# compose containers. Checked per port (not "is anything of mine running at all"): one of our
# own containers can already hold its own port (a legitimate restart) while a *different* port
# this same run also needs is held by something unrelated (e.g. Splunk Web on 8000) -- that
# combination previously made setup.sh skip the whole check and let docker compose up fail with
# its own unhelpful "port is already allocated" partway through, after frontend/redis/etc had
# already started.
port_owned_by_this_project() {
  local port="$1"
  local owner_id project_ids
  # --no-trunc on both: `docker ps -q` defaults to short (12-char) IDs while `docker compose
  # ps -q` returns full 64-char IDs, so without this a real match always compares unequal.
  owner_id=$(docker ps --no-trunc -q --filter "publish=${port}" | head -1)
  [[ -z "$owner_id" ]] && return 1  # nothing has it published via Docker (a non-Docker process might still -- port_in_use covers that)
  # --project-directory, not a bare `cd` beforehand: this must not affect the caller's cwd, and
  # setup.sh is documented to run from the repo root anyway (same assumption every other docker
  # compose call in this script already makes), but this specific check is cheap to make robust.
  project_ids=$(docker compose --project-directory "$ROOT_DIR" ps -q 2>/dev/null)
  [[ -z "$project_ids" ]] && return 1
  grep -qx "$owner_id" <<<"$project_ids"
}

check_ports() {
  # 5173 (UI) always needs to be free. The API port is host-side only (see
  # KAIRON_API_BIND/KAIRON_API_PORT in docker-compose.yml) and configurable
  # via KAIRON_API_PORT for a machine where 8000 is already taken by
  # something unrelated to Kairon (e.g. Splunk Web, which also defaults to
  # 8000).
  local api_port="${KAIRON_API_PORT:-8000}"
  if port_in_use 5173 && ! port_owned_by_this_project 5173; then
    cat >&2 <<EOF
ERROR: Port 5173 (UI) is already in use by something other than this Kairon deployment.
It will conflict with Kairon's frontend. Find and stop whatever holds it, e.g.:
    sudo lsof -i :5173
    sudo ss -tlnp | grep :5173
then re-run this command.
EOF
    exit 1
  fi
  if port_in_use "$api_port" && ! port_owned_by_this_project "$api_port"; then
    local env_file="$ROOT_DIR/.env"
    cat >&2 <<EOF
ERROR: Port ${api_port} (API) is already in use by something other than this Kairon deployment.
Find out what holds it first:
    sudo lsof -i :${api_port}
    sudo ss -tlnp | grep :${api_port}
(a common cause: another service on this host, e.g. Splunk Web, also
defaults to port ${api_port}).

This is the backend's host-side port only -- the browser and all internal
traffic go through the frontend's /api proxy on 5173, not this port
directly -- so it is safe to move to a free port instead of stopping the
other service. Pick a free port (check with the commands above) and:
EOF
    if [[ -f "$env_file" ]]; then
      cat >&2 <<EOF

This machine already has a Kairon deployment (${env_file}). Run exactly:
    echo "KAIRON_API_PORT=<free port>" >> ${env_file}
    ./scripts/upgrade.sh
(replace <free port> with the port number you picked, e.g. 8001; do not
re-run setup.sh's interactive wizard for an existing deployment -- see
"Deploy vs upgrade" in docs/deployment/deployment.md).
EOF
    else
      cat >&2 <<EOF

Run exactly (replace 8001 with the port number you picked):
    KAIRON_API_PORT=8001 bash scripts/setup.sh
EOF
    fi
    exit 1
  fi
}

preserve_secrets_from_env() {
  local env_file="$1"
  if [[ ! -f "$env_file" ]]; then
    return 0
  fi

  echo "Existing .env found. Preserving existing secrets..."
  local backup_file="${env_file}.backup-$(date -u +%Y%m%dT%H%M%SZ)"
  cp "$env_file" "$backup_file"
  echo "Backup: $backup_file"
  # One copy per upgrade adds up; keep the five newest (the timestamp sorts by name).
  ls -1 "${env_file}".backup-* 2>/dev/null | sort -r | tail -n +6 | while IFS= read -r old; do
    rm -f -- "$old"
  done || true

  # Read existing secrets
  KAIRON_SESSION_SECRET_EXISTING=$(grep '^KAIRON_SESSION_SECRET=' "$env_file" | sed 's/^KAIRON_SESSION_SECRET=//' || echo "")
  KAIRON_AI_SECRET_KEY_EXISTING=$(grep '^KAIRON_AI_SECRET_KEY=' "$env_file" | sed 's/^KAIRON_AI_SECRET_KEY=//' || echo "")
  POSTGRES_PASSWORD_EXISTING=$(grep '^POSTGRES_PASSWORD=' "$env_file" | sed 's/^POSTGRES_PASSWORD=//' || echo "")
  OPENSEARCH_INITIAL_ADMIN_PASSWORD_EXISTING=$(grep '^OPENSEARCH_INITIAL_ADMIN_PASSWORD=' "$env_file" | sed 's/^OPENSEARCH_INITIAL_ADMIN_PASSWORD=//' || echo "")

  # Read existing feature flags
  ENABLE_MEMORY_EXISTING=$(grep '^KAIRON_ENABLE_MEMORY=' "$env_file" | sed 's/^KAIRON_ENABLE_MEMORY=//' || echo "false")
  MEMPROCFS_YARA_ACCEPT_ELASTIC_LICENSE_EXISTING=$(grep '^MEMPROCFS_YARA_ACCEPT_ELASTIC_LICENSE=' "$env_file" | sed 's/^MEMPROCFS_YARA_ACCEPT_ELASTIC_LICENSE=//' || echo "false")
  HOST_AGENT_EXISTING=$(grep '^KAIRON_HOST_AGENT=' "$env_file" | sed 's/^KAIRON_HOST_AGENT=//' || echo "")

  # Preserved so a machine that needed a non-default API port (e.g. 8000
  # already taken by something else) keeps using it on every re-run, without
  # the caller having to remember and repeat KAIRON_API_PORT= each time.
  KAIRON_API_PORT_EXISTING=$(grep '^KAIRON_API_PORT=' "$env_file" | sed 's/^KAIRON_API_PORT=//' || echo "")

  # Preserved across runs so the host directories' group ownership (set by
  # prepare_memory_storage_permissions.sh) and docker-compose's
  # `group_add:` for the memory containers always agree on the same GID.
  MEMORY_EVIDENCE_SHARED_GID_EXISTING=$(grep '^MEMORY_EVIDENCE_SHARED_GID=' "$env_file" | sed 's/^MEMORY_EVIDENCE_SHARED_GID=//' || echo "")

  export KAIRON_SESSION_SECRET_EXISTING
  export KAIRON_AI_SECRET_KEY_EXISTING
  export POSTGRES_PASSWORD_EXISTING
  export OPENSEARCH_INITIAL_ADMIN_PASSWORD_EXISTING
  export MEMORY_EVIDENCE_SHARED_GID_EXISTING
  [[ -n "$ENABLE_MEMORY_EXISTING" ]] && ENABLE_MEMORY="$ENABLE_MEMORY_EXISTING"
  [[ -n "$MEMPROCFS_YARA_ACCEPT_ELASTIC_LICENSE_EXISTING" ]] && MEMPROCFS_YARA_ACCEPT_ELASTIC_LICENSE="$MEMPROCFS_YARA_ACCEPT_ELASTIC_LICENSE_EXISTING"
  [[ -n "$HOST_AGENT_EXISTING" ]] && HOST_AGENT="$HOST_AGENT_EXISTING" || true
  # An explicit KAIRON_API_PORT in the environment always wins (so a caller
  # fixing a port conflict on this run is never silently overridden by an
  # older value from a previous .env); otherwise reuse the preserved one.
  # Written with `|| true` (not `cond && cond && x=y` as a bare statement):
  # under `set -e`, a function's exit status is that of its last command,
  # so a bare `&&` chain whose final test is false here (KAIRON_API_PORT_EXISTING
  # empty, a perfectly normal case) would silently abort the whole script in
  # the caller, with no error message -- this bit the test suite in exactly
  # this spot.
  if [[ -z "${KAIRON_API_PORT:-}" ]] && [[ -n "$KAIRON_API_PORT_EXISTING" ]]; then
    KAIRON_API_PORT="$KAIRON_API_PORT_EXISTING"
  fi
  true
}

write_env() {
  local env_file="$ROOT_DIR/.env"
  local timestamp
  timestamp="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

  local derived_url="$PUBLIC_URL"
  if [[ -z "$derived_url" ]]; then
    case "$DEPLOYMENT_MODE" in
      localhost) derived_url="http://localhost:5173" ;;
      lan)       derived_url="http://localhost:5173" ;;
      https)     derived_url="https://localhost" ;;
      *)         derived_url="http://localhost:5173" ;;
    esac
  fi

  if [[ "$DEPLOYMENT_MODE" == "https" ]]; then
    derived_url="${derived_url%/}"
    if [[ ! "$derived_url" =~ ^https:// ]]; then
      echo "WARNING: HTTPS mode selected but URL does not start with https://" >&2
    fi
  fi

  # Use preserved secrets if available, otherwise generate new
  local session_secret="${KAIRON_SESSION_SECRET_EXISTING:-$(generate_secret)}"
  # Seals AI provider API keys. Kept distinct from the session secret so
  # rotating sessions does not invalidate the stored provider credentials.
  local ai_secret="${KAIRON_AI_SECRET_KEY_EXISTING:-$(generate_secret)}"
  local postgres_pwd="${POSTGRES_PASSWORD_EXISTING:-$(generate_secret)}"
  local opensearch_pwd="${OPENSEARCH_INITIAL_ADMIN_PASSWORD_EXISTING:-$(generate_secret)}"

  # Resolved once and reused for both the host directory's group (see
  # prepare_memory_storage_permissions.sh) and docker-compose's
  # `group_add:` for the memory containers. Defaults to the current host
  # user's own primary group, which they can always chgrp their own
  # directories to without sudo -- never a hardcoded container-internal
  # GID, which would require elevated privilege to apply on the host.
  # SUDO_GID (set automatically by sudo) takes precedence over `id -g` so
  # that running this whole script with sudo still resolves the real
  # invoking user's group instead of root's.
  local memory_shared_gid="${MEMORY_EVIDENCE_SHARED_GID_EXISTING:-${SUDO_GID:-$(id -g)}}"

  echo "# Kairon DFIR environment — generated by scripts/setup.sh at ${timestamp}" > "$env_file"
  echo "# Deployment mode: ${DEPLOYMENT_MODE}" >> "$env_file"
  echo "" >> "$env_file"

  cat >> "$env_file" <<-ENVEOF
KAIRON_DEPLOYMENT_MODE=${DEPLOYMENT_MODE}
KAIRON_PUBLIC_URL=${derived_url}
KAIRON_AUTH_ENABLED=${AUTH_ENABLED}

# Host-side port for the API container (internal Docker traffic and the
# browser both go through the frontend's /api proxy on 5173, not this port
# directly). Only matters if something else on this machine already uses
# 8000 (e.g. Splunk Web); change and re-run setup.sh if so.
KAIRON_API_PORT=${KAIRON_API_PORT:-8000}

# ---- Secrets ----
KAIRON_SESSION_SECRET=${session_secret}
KAIRON_AI_SECRET_KEY=${ai_secret}
POSTGRES_PASSWORD=${postgres_pwd}
OPENSEARCH_INITIAL_ADMIN_PASSWORD=${opensearch_pwd}

# ---- Optional bootstrap admin (prefer web wizard) ----
KAIRON_BOOTSTRAP_ADMIN_USERNAME=${BOOTSTRAP_ADMIN_USERNAME}
KAIRON_BOOTSTRAP_ADMIN_EMAIL=${BOOTSTRAP_ADMIN_EMAIL}
KAIRON_BOOTSTRAP_ADMIN_PASSWORD=

# ---- Optional features ----
KAIRON_HOST_AGENT=${HOST_AGENT}
KAIRON_ENABLE_MEMORY=${ENABLE_MEMORY}
MEMORY_ANALYSIS_ENABLED=${ENABLE_MEMORY}
MEMORY_ALLOW_EXTERNAL_TOOL_EXECUTION=${ENABLE_MEMORY}
MEMORY_UPLOAD_ENABLED=${ENABLE_MEMORY}
MEMORY_UPLOAD_MIN_FREE_SPACE_BYTES=5368709120
MEMORY_WORKER_MODE=dedicated_worker
MEMORY_EVIDENCE_SHARED_GID=${memory_shared_gid}
MEMORY_PROCESS_PROFILE_ENABLED=${ENABLE_MEMORY}
MEMORY_ALLOWED_PROFILES=metadata_only,processes_basic,processes_extended,network_basic,modules_basic,handles_basic,kernel_basic,suspicious_memory,shell_history_basic,files_basic,find_evil
MEMORY_ALLOWED_PLUGINS=windows.info,windows.pslist,windows.pstree,windows.psscan,windows.cmdline,windows.envars,windows.getsids,windows.privileges,windows.netscan,windows.netstat,windows.dlllist,windows.ldrmodules,windows.handles,windows.modules,windows.driverscan,windows.malfind,windows.vadinfo,windows.consoles,windows.cmdscan,windows.filescan,kairon.findevil,memprocfs.findevil,linux.pslist,linux.pstree,linux.sockstat,linux.bash

# Opt-in: MemProcFS's built-in YARA rules in Find Evil (Elastic Security content), gated behind
# accepting the Elastic License 2.0 -- a separate, non-OSI license from Kairon's and MemProcFS's
# own AGPL-3.0. Off unless explicitly accepted in the setup wizard. See
# docs/memory/memory_analysis.md ("YARA in Find Evil").
MEMPROCFS_YARA_ACCEPT_ELASTIC_LICENSE=${MEMPROCFS_YARA_ACCEPT_ELASTIC_LICENSE:-false}

# ---- Advanced overrides (see config/defaults.env for all defaults) ----
# POSTGRES_HOST=postgres
# REDIS_URL=redis://redis:6379/0
# BACKEND_LOG_LEVEL=INFO
ENVEOF

  bash "$SCRIPT_DIR/sync-env-reference.sh" "$env_file"
  chmod 600 "$env_file"

  echo ""
  echo "=== .env file written ==="
  echo "  Path:  $env_file"
  echo "  Mode:  $DEPLOYMENT_MODE"
  echo "  URL:   $derived_url"
  echo "  Auth:  $AUTH_ENABLED"
  echo "  Memory:  $ENABLE_MEMORY"
  if [[ "$ENABLE_MEMORY" == true ]]; then
    echo "  MemProcFS YARA (Elastic License 2.0): $MEMPROCFS_YARA_ACCEPT_ELASTIC_LICENSE"
  fi
}

build_and_start() {
  echo ""
  echo "=== Building Docker images ==="
  local compose_args=()
  [[ "$ENABLE_MEMORY" == true ]] && compose_args+=(--profile memory)

  if [[ "$ENABLE_MEMORY" == true ]]; then
    echo "Preparing memory storage permissions..."
    # Read back the exact GID write_env() just resolved and wrote to
    # .env, so this never derives its own (potentially different) value
    # -- it must match what docker-compose's group_add: will use.
    local shared_gid
    shared_gid=$(grep '^MEMORY_EVIDENCE_SHARED_GID=' "$ROOT_DIR/.env" | sed 's/^MEMORY_EVIDENCE_SHARED_GID=//')
    MEMORY_EVIDENCE_SHARED_GID="$shared_gid" \
      MEMORY_EVIDENCE_HOST_ROOT="$ROOT_DIR/data/evidence" \
      MEMORY_OUTPUT_HOST_ROOT="$ROOT_DIR/data/memory-output" \
      MEMORY_SYMBOL_STAGING_HOST_ROOT="$ROOT_DIR/data/linux-symbol-staging" \
      sh "$SCRIPT_DIR/prepare_memory_storage_permissions.sh"
  fi

  # --pull alone (no --no-cache) already keeps this fresh: it always re-checks the base images
  # (python:3.12-slim etc.) against the registry, and Docker's own layer cache is itself keyed
  # on the parent layer's digest, so a changed base image invalidates every layer built on top
  # of it automatically -- there is no stale-cache risk --no-cache was protecting against here.
  # What --no-cache did cost: every --upgrade or --force-recreate re-ran every RUN step from
  # scratch (apt-get install, pip install, the MemProcFS download...) even when nothing in the
  # Dockerfile or its build context had changed, which is the bulk of a normal patch-version
  # upgrade. On a machine with slow/flaky network to Debian's mirrors this alone has taken
  # 900+ seconds (see PROJECT_CONTEXT.md); --pull-only reproduces the exact same build in ~2s
  # when truly nothing relevant changed (verified manually), while still rebuilding exactly the
  # affected layers (and everything after them) when something does -- e.g. a new Dockerfile
  # line, an updated requirements.lock, or a genuinely new base image digest.
  # The images record the commit they are built from (System > Updates compares it with the
  # branch on GitHub); docker-compose.yml passes these as build arguments.
  if [[ -z "${KAIRON_COMMIT:-}" || "${KAIRON_COMMIT}" == unknown ]]; then
    KAIRON_COMMIT="$(checkout_git rev-parse HEAD 2>/dev/null || echo unknown)"
  fi
  BUILD_DATE="${BUILD_DATE:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}"
  export KAIRON_COMMIT BUILD_DATE
  # Mounted by the backend only (docker-compose.yml); created here so it belongs to this user and
  # not to root, which docker would use for a missing bind-mount source.
  mkdir -p "$ROOT_DIR/agent/requests" "$ROOT_DIR/agent/status" "$ROOT_DIR/agent/logs"
  local build_args=(--pull)
  docker compose ${compose_args[@]+"${compose_args[@]}"} build "${build_args[@]}"
  echo "Build complete."

  if [[ "$DO_START" != true ]]; then
    echo "Services not started (--no-start)."
    return
  fi

  echo ""
  echo "=== Starting services ==="
  local up_args=(-d)
  if [[ "$FORCE_RECREATE" == true ]] || [[ "$DO_UPGRADE" == true ]]; then
    up_args+=(--force-recreate)
  fi
  docker compose ${compose_args[@]+"${compose_args[@]}"} up "${up_args[@]}"

  wait_for_health
  # Installs or removes the host agent as KAIRON_HOST_AGENT in .env says (a no-op inside an upgrade
  # the agent itself runs). A failure here never fails the deployment.
  bash "$SCRIPT_DIR/host-agent.sh" configure || echo "WARNING: the host agent could not be configured; see above. Kairon itself is running."
}

wait_for_health() {
  local deadline=$((SECONDS + HEALTH_TIMEOUT))
  local backend_ok=false
  local frontend_ok=false
  local version=""

  echo ""
  echo "=== Waiting for services (timeout: ${HEALTH_TIMEOUT}s) ==="
  
  while [[ $SECONDS -lt $deadline ]]; do
    if [[ "$backend_ok" != true ]]; then
      if version=$(curl -s -m 5 "http://localhost:${KAIRON_API_PORT:-8000}/api/system/version" 2>/dev/null); then
        echo "Backend: healthy"
        backend_ok=true
      fi
    fi

    if [[ "$frontend_ok" != true ]]; then
      if curl -s -o /dev/null -m 5 http://localhost:5173 2>/dev/null; then
        echo "Frontend: healthy"
        frontend_ok=true
      fi
    fi

    if [[ "$backend_ok" == true ]] && [[ "$frontend_ok" == true ]]; then
      break
    fi
    sleep 3
  done

  if [[ "$backend_ok" != true ]]; then
    echo "WARNING: Backend did not respond in time."
    echo "Check logs: docker compose logs --tail=50 backend"
  fi
  if [[ "$frontend_ok" != true ]]; then
    echo "WARNING: Frontend did not respond in time."
    echo "Check logs: docker compose logs --tail=50 frontend"
  fi
}

show_planned_actions() {
  local env_file="$ROOT_DIR/.env"
  local has_env="no"
  local has_data="unknown"
  [[ -f "$env_file" ]] && has_env="yes"
  if docker compose ps --format '{{.Name}}' 2>/dev/null | grep -q .; then
    has_data="yes (containers running)"
  fi

  local profiles="none"
  [[ "$ENABLE_MEMORY" == true ]] && profiles="memory"
  [[ -z "$profiles" ]] && profiles="none"

  echo ""
  echo "=== Planned actions ==="
  echo "  Write/update .env:      $([[ "$has_env" == no ]] && echo yes || echo 'yes (secrets preserved)')"
  echo "  Build images:           $([[ "$DO_BUILD" == true ]] && echo yes || echo no)"
  echo "  Start services:         $([[ "$DO_START" == true ]] && echo yes || echo no)"
  echo "  Force recreate:         $([[ "$FORCE_RECREATE" == true ]] && echo yes || echo no)"
  echo "  Compose profiles:       $profiles"
  echo "  Public URL:             ${PUBLIC_URL:-auto}"
  if [[ -n "${KAIRON_API_PORT:-}" ]] && [[ "${KAIRON_API_PORT}" != "8000" ]]; then
    echo "  API host port:          ${KAIRON_API_PORT} (default 8000 overridden)"
  fi
  echo "  Existing .env:          $has_env"
  echo "  Existing containers:    $has_data"
  echo "  Destructive actions:    no"
  echo "================================"
  echo ""
}

show_final_output() {
  local derived_url="${PUBLIC_URL:-http://localhost:5173}"
  echo ""
  echo "============================================"
  echo "  Kairon DFIR is running."
  echo "  URL:  $derived_url"
  echo ""

  local needs_setup="unknown"
  if needs_setup=$(curl -s -m 5 "${derived_url}/api/auth/needs-setup" 2>/dev/null); then
    if echo "$needs_setup" | grep -q '"needs_setup":true'; then
      echo "  First administrator wizard: YES"
      echo "  Open the URL in your browser and create the admin account."
      echo ""
    elif echo "$needs_setup" | grep -q '"needs_setup":false'; then
      echo "  Users already exist. Sign in with an existing account."
      echo ""
    fi
  fi

  echo "  Useful commands:"
  echo "    docker compose ps"
  echo "    docker compose logs --tail=100 backend"
  echo "    docker compose logs --tail=100 frontend"

  if [[ "$AUTH_ENABLED" == true ]]; then
    echo "    docker compose exec postgres psql -U dfir -d dfir -c \"SELECT username, is_admin, is_active FROM users;\""
  fi

  if [[ "$ENABLE_MEMORY" == true ]]; then
    echo ""
    echo "  Memory analysis profile:"
    echo "    docker compose --profile memory build --pull"
    echo "    docker compose --profile memory up -d"
  fi

  echo "============================================"
}

interactive_mode() {
  echo "=== Kairon DFIR First-Run Setup ==="
  echo ""

  echo "Select deployment mode:"
  echo "  1) localhost — single developer machine (default)"
  echo "  2) lan — local network access from other machines"
  echo "  3) https — production with HTTPS reverse proxy"
  read -r -p "Choice [1]: " mode_choice
  case "${mode_choice:-1}" in
    1) DEPLOYMENT_MODE="localhost" ;;
    2) DEPLOYMENT_MODE="lan" ;;
    3) DEPLOYMENT_MODE="https" ;;
    *) DEPLOYMENT_MODE="localhost" ;;
  esac
  echo "  Selected: $DEPLOYMENT_MODE"
  echo ""

  local default_url
  case "$DEPLOYMENT_MODE" in
    localhost) default_url="http://localhost:5173" ;;
    lan)       default_url="http://localhost:5173" ;;
    https)     default_url="https://localhost" ;;
  esac
  if [[ "$DEPLOYMENT_MODE" == "lan" ]]; then
    read -r -p "Public URL (e.g. http://192.0.2.10:5173) [$default_url]: " url_input
  else
    read -r -p "Public URL [$default_url]: " url_input
  fi
  PUBLIC_URL="${url_input:-$default_url}"
  echo "  Public URL: $PUBLIC_URL"
  echo ""

  AUTH_ENABLED="true"
  echo "  Authentication: true (required)"
  echo ""

  read -r -p "Enable memory analysis? [y/N]: " mem_input
  case "${mem_input:-n}" in
    [Yy]*) ENABLE_MEMORY="true" ;;
    *)    ENABLE_MEMORY="false" ;;
  esac
  echo "  Memory analysis: $ENABLE_MEMORY"
  echo ""

  if [[ "$ENABLE_MEMORY" == true ]]; then
    echo "Find Evil (memory analysis) can use MemProcFS's built-in YARA rules"
    echo "(a curated set from Elastic Security: trojans, hacktools, ransomware,"
    echo "backdoors, shellcode, rootkits...). This content is already in the"
    echo "downloaded binaries but is disabled until the Elastic License 2.0"
    echo "covering it is accepted (https://www.elastic.co/licensing/elastic-license)."
    echo "This is separate from Kairon's own AGPL-3.0 license."
    read -r -p "Enable MemProcFS's built-in YARA rules (accept Elastic License 2.0)? [y/N]: " yara_input
    case "${yara_input:-n}" in
      [Yy]*) MEMPROCFS_YARA_ACCEPT_ELASTIC_LICENSE="true" ;;
      *)    MEMPROCFS_YARA_ACCEPT_ELASTIC_LICENSE="false" ;;
    esac
    echo "  MemProcFS YARA (Elastic License 2.0 accepted): $MEMPROCFS_YARA_ACCEPT_ELASTIC_LICENSE"
    echo ""
  fi

  echo "The host agent is a small service on this machine that lets an administrator restart"
  echo "Kairon or upgrade it (database backup, then upgrade.sh) from the web UI. It only does those"
  echo "two things, never while jobs are running. Without it, the UI shows the commands to run."
  local agent_default="N"
  [[ "$HOST_AGENT" == true ]] && agent_default="Y"
  read -r -p "Enable the host agent? [$( [[ $agent_default == Y ]] && echo 'Y/n' || echo 'y/N')]: " agent_input
  case "${agent_input:-$agent_default}" in
    [Yy]*) HOST_AGENT="true" ;;
    *)    HOST_AGENT="false" ;;
  esac
  echo "  Host agent: $HOST_AGENT"
  echo ""

  echo "=== Configuration summary ==="
  echo "  Mode:  $DEPLOYMENT_MODE"
  echo "  URL:   $PUBLIC_URL"
  echo "  Auth:  $AUTH_ENABLED"
  echo "  Memory: $ENABLE_MEMORY"
  echo "  Host agent: $HOST_AGENT"
  if [[ "$ENABLE_MEMORY" == true ]]; then
    echo "  MemProcFS YARA (Elastic License 2.0): $MEMPROCFS_YARA_ACCEPT_ELASTIC_LICENSE"
  fi
  echo ""

  if [[ "$DEPLOYMENT_MODE" == "lan" ]]; then
    echo "WARNING: LAN mode uses HTTP. Do not expose it to untrusted networks."
    echo ""
  fi

  read -r -p "Build and start services now? [Y/n]: " start_input
  case "${start_input:-y}" in
    [Nn]*) DO_START=false ;;
    *)     DO_START=true ;;
  esac
  echo ""
}

non_interactive_mode() {
  if [[ -z "$DEPLOYMENT_MODE" ]]; then
    echo "ERROR: --mode is required in non-interactive mode." >&2
    echo "Valid modes: localhost, lan, https" >&2
    exit 2
  fi

  case "$DEPLOYMENT_MODE" in
    localhost|lan|https) ;;
    *)
      echo "ERROR: Invalid deployment mode '$DEPLOYMENT_MODE'." >&2
      exit 2
      ;;
  esac
}

check_existing_env() {
  local env_file="$ROOT_DIR/.env"
  if [[ -f "$env_file" ]]; then
    echo "NOTE: $env_file already exists. Secrets will be preserved."
    if [[ "$INTERACTIVE" == true ]]; then
      read -r -p "Regenerate configuration? [y/N]: " regen
      case "${regen:-n}" in
        [Yy]*) 
          echo "WARNING: Regenerating configuration will create new secrets."
          read -r -p "Type 'REGENERATE' to confirm: " confirm
          if [[ "$confirm" != "REGENERATE" ]]; then
            echo "Keeping existing secrets. Configuration updated."
            preserve_secrets_from_env "$env_file"
            return 0
          fi
          ;;
        *) 
          preserve_secrets_from_env "$env_file"
          return 0
          ;;
      esac
    else
      preserve_secrets_from_env "$env_file"
    fi
  fi
}

# New memory analyses are added to the allowlists in .env only when those lines are still exactly
# what an earlier setup.sh wrote; an operator who edited them keeps their own lists.
migrate_memory_allowlists() {
  local env_file="$1"
  [[ -f "$env_file" ]] || return 0
  local old_profiles="metadata_only,processes_basic,processes_extended,network_basic,modules_basic,handles_basic,kernel_basic,suspicious_memory,shell_history_basic,files_basic"
  local new_profiles="metadata_only,processes_basic,processes_extended,network_basic,modules_basic,handles_basic,kernel_basic,suspicious_memory,shell_history_basic,files_basic,find_evil"
  local old_plugins="windows.info,windows.pslist,windows.pstree,windows.psscan,windows.cmdline,windows.envars,windows.getsids,windows.privileges,windows.netscan,windows.netstat,windows.dlllist,windows.ldrmodules,windows.handles,windows.modules,windows.driverscan,windows.malfind,windows.vadinfo,windows.consoles,windows.filescan,linux.pslist,linux.pstree,linux.sockstat,linux.bash"
  local previous_plugins="windows.info,windows.pslist,windows.pstree,windows.psscan,windows.cmdline,windows.envars,windows.getsids,windows.privileges,windows.netscan,windows.netstat,windows.dlllist,windows.ldrmodules,windows.handles,windows.modules,windows.driverscan,windows.malfind,windows.vadinfo,windows.consoles,windows.filescan,memprocfs.findevil,linux.pslist,linux.pstree,linux.sockstat,linux.bash"
  local new_plugins="windows.info,windows.pslist,windows.pstree,windows.psscan,windows.cmdline,windows.envars,windows.getsids,windows.privileges,windows.netscan,windows.netstat,windows.dlllist,windows.ldrmodules,windows.handles,windows.modules,windows.driverscan,windows.malfind,windows.vadinfo,windows.consoles,windows.cmdscan,windows.filescan,kairon.findevil,memprocfs.findevil,linux.pslist,linux.pstree,linux.sockstat,linux.bash"
  local changed=false
  local tmp
  tmp="$(mktemp)"
  while IFS= read -r line || [[ -n "$line" ]]; do
    if [[ "$line" == "MEMORY_ALLOWED_PROFILES=$old_profiles" ]]; then
      line="MEMORY_ALLOWED_PROFILES=$new_profiles"; changed=true
    elif [[ "$line" == "MEMORY_ALLOWED_PLUGINS=$old_plugins" || "$line" == "MEMORY_ALLOWED_PLUGINS=$previous_plugins" ]]; then
      line="MEMORY_ALLOWED_PLUGINS=$new_plugins"; changed=true
    fi
    printf '%s\n' "$line"
  done < "$env_file" > "$tmp"
  if [[ "$changed" == true ]]; then
    cat "$tmp" > "$env_file"
    echo "Memory analysis: enabled the new memory analyses in .env."
  fi
  rm -f "$tmp"
  # Here, not in do_upgrade: an upgrade runs the do_upgrade of the setup.sh from before the pull and
  # takes only this function from the new one. Lists the settings a release added, commented.
  local reference
  reference="$(cd "$(dirname "$env_file")" && pwd)/scripts/sync-env-reference.sh"
  if [[ -f "$reference" ]]; then
    bash "$reference" "$env_file" && echo "Settings reference in .env: up to date."
  fi
}

do_upgrade() {
  echo "=== Kairon DFIR Upgrade ==="
  echo ""
  
  if [[ ! -f "$ROOT_DIR/.env" ]]; then
    echo "ERROR: No .env found. Run './scripts/setup.sh' first." >&2
    exit 1
  fi

  preserve_secrets_from_env "$ROOT_DIR/.env"
  check_ports

  echo ""
  echo "Pulling latest code..."
  if ! checkout_git pull 2>&1; then
    # From the web UI nobody reads a warning: an upgrade that pulled nothing is a failure there.
    if [[ "${KAIRON_AGENT_CHILD:-}" == "1" ]]; then
      echo "ERROR: git pull failed; nothing was rebuilt." >&2
      exit 1
    fi
    echo "WARNING: git pull failed. Continuing with local code."
  fi
  echo ""

  # This shell is still running the setup.sh from before the pull; take the .env migration from
  # the pulled one, so a release's new memory analyses are enabled on its first upgrade.
  # (A temporary file, not process substitution: macOS's bash 3.2 cannot source the latter.)
  local migration
  migration="$(mktemp)"
  sed -n '/^migrate_memory_allowlists() {/,/^}/p' "$ROOT_DIR/scripts/setup.sh" > "$migration"
  # shellcheck disable=SC1090
  source "$migration"
  rm -f "$migration"
  migrate_memory_allowlists "$ROOT_DIR/.env"

  echo "Rebuilding and restarting services..."
  FORCE_RECREATE=true
  DO_BUILD=true
  DO_START=true
  build_and_start
  show_final_output
  exit 0
}

# Turns memory analysis on or off on an existing installation, as answering the setup question
# differently would: the memory keys in .env, the memory-worker image and container, and the other
# services recreated so they read the new .env. No code pull. Run by the host agent when an
# administrator asks from System > Instance settings, or by hand.
set_env_key() {
  local file="$1" key="$2" value="$3" tmp
  tmp="$(mktemp)"
  if grep -q "^${key}=" "$file"; then
    awk -v key="$key" -v value="$value" 'index($0, key "=") == 1 { print key "=" value; next } { print }' "$file" > "$tmp"
  else
    cat "$file" > "$tmp"
    printf '%s=%s\n' "$key" "$value" >> "$tmp"
  fi
  # Rewrite in place (cat, not mv) so the file keeps its owner and mode: .env holds secrets.
  cat "$tmp" > "$file"
  rm -f "$tmp"
}

do_set_memory() {
  local env_file="$ROOT_DIR/.env" key
  if [[ ! -f "$env_file" ]]; then
    echo "ERROR: No .env found. Run './scripts/setup.sh' first." >&2
    exit 1
  fi
  case "$SET_MEMORY" in
    on) ENABLE_MEMORY=true ;;
    off) ENABLE_MEMORY=false ;;
    *) echo "ERROR: --set-memory takes on or off." >&2; exit 2 ;;
  esac
  preserve_secrets_from_env "$env_file"
  ENABLE_MEMORY=$([[ "$SET_MEMORY" == on ]] && echo true || echo false)
  echo "=== Memory analysis: $SET_MEMORY ==="
  for key in KAIRON_ENABLE_MEMORY MEMORY_ANALYSIS_ENABLED MEMORY_ALLOW_EXTERNAL_TOOL_EXECUTION MEMORY_UPLOAD_ENABLED MEMORY_PROCESS_PROFILE_ENABLED; do
    set_env_key "$env_file" "$key" "$ENABLE_MEMORY"
  done
  if ! grep -q '^MEMORY_EVIDENCE_SHARED_GID=' "$env_file"; then
    set_env_key "$env_file" MEMORY_EVIDENCE_SHARED_GID "${SUDO_GID:-$(id -g)}"
  fi
  echo "Updated .env."
  if [[ "$DO_START" == true && "$ENABLE_MEMORY" == false ]]; then
    echo "Stopping the memory worker..."
    docker compose --profile memory stop memory-worker || true
    docker compose --profile memory rm -f memory-worker || true
  fi
  if [[ "$DO_BUILD" == true || "$DO_START" == true ]]; then
    FORCE_RECREATE=true
    build_and_start
  fi
  echo "Memory analysis is now $SET_MEMORY."
  exit 0
}

# ---- Argument parsing ----
while [[ $# -gt 0 ]]; do
  case "$1" in
    --non-interactive) INTERACTIVE=false; shift ;;
    --mode) DEPLOYMENT_MODE="$2"; shift 2 ;;
    --url) PUBLIC_URL="$2"; shift 2 ;;
    --no-auth)
      echo "ERROR: authentication is required and cannot be disabled." >&2
      exit 2
      ;;
    --memory) ENABLE_MEMORY="true"; shift ;;
    --host-agent) HOST_AGENT="true"; shift ;;
    --admin-user) BOOTSTRAP_ADMIN_USERNAME="$2"; shift 2 ;;
    --admin-email) BOOTSTRAP_ADMIN_EMAIL="$2"; shift 2 ;;
    --no-build) DO_BUILD=false; shift ;;
    --no-start) DO_START=false; shift ;;
    --force-recreate) FORCE_RECREATE=true; shift ;;
    --upgrade) DO_UPGRADE=true; shift ;;
    --set-memory) SET_MEMORY="${2:-}"; shift 2 || shift ;;
    --validate-only) VALIDATE_ONLY=true; shift ;;
    --debug)
      echo "=== Debug: secrets will NOT be generated ==="
      generate_secret() { echo "DEBUG_SECRET_$(openssl rand -hex 4)"; }
      shift
      ;;
    -h|--help) usage ;;
    *) echo "Unknown argument: $1" >&2; usage; exit 2 ;;
  esac
done

# ---- Platform check ----
detect_platform

# ---- Upgrade path ----
if [[ "$DO_UPGRADE" == true ]]; then
  check_prerequisites
  do_upgrade
fi

# ---- Memory analysis on/off ----
if [[ -n "$SET_MEMORY" ]]; then
  [[ "$DO_BUILD" == true || "$DO_START" == true ]] && check_prerequisites
  do_set_memory
fi

# ---- Validate only ----
if [[ "$VALIDATE_ONLY" == true ]]; then
  check_prerequisites
  if [[ -f "$ROOT_DIR/.env" ]]; then
    echo ".env exists."
    "$SCRIPT_DIR/validate-config.sh" || true
  else
    echo "WARNING: .env not found. Run './scripts/setup.sh' first." >&2
    exit 1
  fi
  echo "Validate-only: no changes made."
  exit 0
fi

# ---- Normal flow ----
check_prerequisites

if [[ "$INTERACTIVE" == true ]]; then
  check_existing_env
  interactive_mode
else
  check_existing_env
  non_interactive_mode
fi

# After interactive_mode/non_interactive_mode, so DO_START reflects the
# user's actual choice (interactive mode only asks "start now?" partway
# through) -- checking ports is pointless, and wrongly blocks a --no-start
# .env-only run or test, if nothing is actually going to be started.
[[ "$DO_START" == true ]] && check_ports

show_planned_actions
write_env

if [[ "$DO_BUILD" != true ]]; then
  if [[ "$DO_UPGRADE" != true ]]; then
    cat >&2 <<'EOF'
WARNING: --no-build may reuse stale Docker images.
Use this only if you know the images are already up to date.
EOF
  fi
fi

if [[ "$DO_BUILD" == true ]] || [[ "$DO_START" == true ]]; then
  build_and_start
  if [[ "$DO_START" == true ]]; then
    show_final_output
  fi
fi
