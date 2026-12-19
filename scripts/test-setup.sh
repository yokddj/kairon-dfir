#!/usr/bin/env bash
# setup.sh smoke tests — verifies flags, idempotency, and safety.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TMPDIR=$(mktemp -d)
trap 'rm -rf "$TMPDIR"' EXIT

# setup.sh derives ROOT_DIR (and therefore where it writes .env) from its
# own script location, not the caller's cwd -- running the real
# scripts/setup.sh directly would write/overwrite this actual checkout's
# .env. Run a copy from inside TMPDIR instead so every invocation below
# is fully isolated from the real repo.
mkdir -p "$TMPDIR/scripts"
cp "$SCRIPT_DIR/setup.sh" "$SCRIPT_DIR/prepare_memory_storage_permissions.sh" "$SCRIPT_DIR/sync-env-reference.sh" "$TMPDIR/scripts/"
cp -R "$SCRIPT_DIR/lib" "$TMPDIR/scripts/"
SETUP_SH="$TMPDIR/scripts/setup.sh"

pass=0
fail=0

assert_contains() {
  local label="$1" file="$2" pattern="$3"
  if grep -q "$pattern" "$file" 2>/dev/null; then
    ((pass++)); echo "PASS: $label"
  else
    ((fail++)); echo "FAIL: $label (missing '$pattern')"
  fi
}

assert_exit() {
  local label="$1" expected="$2" cmd="$3"
  local actual=0
  bash -c "$cmd" >/dev/null 2>&1 || actual=$?
  if [[ "$actual" == "$expected" ]]; then
    ((pass++)); echo "PASS: $label"
  else
    ((fail++)); echo "FAIL: $label (expected exit $expected, got $actual)"
  fi
}

echo "=== setup.sh smoke tests ==="
echo ""

# Test 1: --help exits 0 and shows modes
out="$TMPDIR/help.txt"
bash "$SETUP_SH" --help > "$out" 2>&1 || true
assert_contains "--help works" "$out" "Usage"
assert_contains "--help shows modes" "$out" "non-interactive"
assert_contains "--help shows upgrade" "$out" "upgrade"

# Test 2: --validate-only without .env exits 1 (non-zero)
assert_exit "--validate-only without .env" 1 \
  "cd $TMPDIR && bash '$SETUP_SH' --validate-only 2>/dev/null"

# Test 3: Secret preservation
cd "$TMPDIR"
echo 'KAIRON_SESSION_SECRET=test-secret-value' > .env
echo 'POSTGRES_PASSWORD=test-postgres-pwd' >> .env
echo 'KAIRON_PUBLIC_URL=http://localhost:5173' >> .env
echo 'KAIRON_AUTH_ENABLED=true' >> .env

# --no-build avoids depending on a reachable Docker daemon for what is
# fundamentally a .env-content assertion (DO_BUILD=true alone would still
# invoke `docker compose build`).
bash "$SETUP_SH" --non-interactive --mode localhost --no-build --no-start 2>/dev/null
assert_contains "secrets preserved" "$TMPDIR/.env" "test-secret-value"

# Test 3b: MEMORY_EVIDENCE_SHARED_GID is written (defaults to the caller's
# own primary group, never a hardcoded container-internal GID) and is
# preserved across a second run rather than re-derived.
assert_contains "MEMORY_EVIDENCE_SHARED_GID written" "$TMPDIR/.env" "MEMORY_EVIDENCE_SHARED_GID=$(id -g)"
first_gid="$(grep '^MEMORY_EVIDENCE_SHARED_GID=' "$TMPDIR/.env")"
bash "$SETUP_SH" --non-interactive --mode localhost --no-build --no-start 2>/dev/null
second_gid="$(grep '^MEMORY_EVIDENCE_SHARED_GID=' "$TMPDIR/.env")"
if [[ "$first_gid" == "$second_gid" ]]; then
  ((pass++)); echo "PASS: MEMORY_EVIDENCE_SHARED_GID preserved across reruns"
else
  ((fail++)); echo "FAIL: MEMORY_EVIDENCE_SHARED_GID preserved across reruns ($first_gid vs $second_gid)"
fi

# Test 4: No destructive commands
assert_contains "no down -v" "$SETUP_SH" "docker compose down -v"

# Actually, verify the script does NOT contain destructive compose commands
if grep -q "docker compose down -v" "$SETUP_SH"; then
  ((fail++)); echo "FAIL: setup.sh contains docker compose down -v"
else
  ((pass++)); echo "PASS: no docker compose down -v"
fi

# Test 5: Windows native detection message
assert_contains "windows warning" "$SETUP_SH" "Windows native shell detected"

# Test 6: WSL2 message
assert_contains "wsl2 message" "$SETUP_SH" "WSL2 detected"

# Test 7: Planned actions function
assert_contains "planned actions" "$SETUP_SH" "Planned actions"

# Test 8: Flags use double-dash ASCII not em-dash
if ! grep -P '\xE2\x80\x93' "$SETUP_SH" >/dev/null 2>&1; then
  ((pass++)); echo "PASS: no em-dash in flags"
else
  ((fail++)); echo "FAIL: em-dash found in flags"
fi

# Test 9: --no-build warning
assert_contains "no-build warning" "$SETUP_SH" "reuse stale Docker images"

# Test 10: No secrets printed
if grep -E 'echo.*SECRET|echo.*PASSWORD' "$SETUP_SH" >/dev/null 2>&1; then
  # Check it's just the sed mask, not actual values
  if grep 's/=.*=/\*\*\*\*\*\*/' "$SETUP_SH" >/dev/null 2>&1; then
    ((pass++)); echo "PASS: secrets masked in output"
  else
    ((fail++)); echo "FAIL: secrets may be exposed"
  fi
else
  ((pass++)); echo "PASS: no secret echo lines"
fi

# Test 11: --set-memory on/off rewrites only the memory keys of an existing .env
memdir="$TMPDIR/memtoggle"
mkdir -p "$memdir/scripts"
cp "$SCRIPT_DIR/setup.sh" "$SCRIPT_DIR/sync-env-reference.sh" "$memdir/scripts/"
cp -R "$SCRIPT_DIR/lib" "$memdir/scripts/"
printf 'KAIRON_SESSION_SECRET=keep-me\nKAIRON_ENABLE_MEMORY=false\nMEMORY_ANALYSIS_ENABLED=false\nOTHER=1\n' > "$memdir/.env"
chmod 600 "$memdir/.env"
bash "$memdir/scripts/setup.sh" --set-memory on --no-build --no-start > "$memdir/on.txt" 2>&1 || true
assert_contains "set-memory on: flag" "$memdir/.env" "^KAIRON_ENABLE_MEMORY=true$"
assert_contains "set-memory on: analysis" "$memdir/.env" "^MEMORY_ANALYSIS_ENABLED=true$"
assert_contains "set-memory on: missing key added" "$memdir/.env" "^MEMORY_UPLOAD_ENABLED=true$"
assert_contains "set-memory on: shared gid added" "$memdir/.env" "^MEMORY_EVIDENCE_SHARED_GID=[0-9]"
assert_contains "set-memory keeps secrets" "$memdir/.env" "^KAIRON_SESSION_SECRET=keep-me$"
assert_contains "set-memory keeps other keys" "$memdir/.env" "^OTHER=1$"
if [[ "$(grep -c '^KAIRON_ENABLE_MEMORY=' "$memdir/.env")" == 1 ]]; then ((pass++)); echo "PASS: set-memory writes each key once"; else ((fail++)); echo "FAIL: set-memory duplicated a key"; fi
if [[ "$(stat -c %a "$memdir/.env" 2>/dev/null || stat -f %Lp "$memdir/.env")" == 600 ]]; then ((pass++)); echo "PASS: set-memory keeps .env mode"; else ((fail++)); echo "FAIL: set-memory changed .env mode"; fi
bash "$memdir/scripts/setup.sh" --set-memory off --no-build --no-start > "$memdir/off.txt" 2>&1 || true
assert_contains "set-memory off" "$memdir/.env" "^KAIRON_ENABLE_MEMORY=false$"
assert_contains "set-memory off: uploads" "$memdir/.env" "^MEMORY_UPLOAD_ENABLED=false$"
assert_exit "set-memory rejects other values" 2 "bash '$memdir/scripts/setup.sh' --set-memory maybe --no-build --no-start"

# Test 12: every path that turns Memory on prepares all three shared host
# directories -- data/linux-symbol-staging included, which Docker Engine on
# Linux would otherwise create as root:root, unwritable by the memory-worker.
assert_contains "setup prepares linux-symbol-staging" "$SETUP_SH" 'MEMORY_SYMBOL_STAGING_HOST_ROOT="\$ROOT_DIR/data/linux-symbol-staging"'
prepare_block="$(sed -n '/^build_and_start() {/,/^}/p' "$SETUP_SH")"
if grep -q 'MEMORY_EVIDENCE_HOST_ROOT=' <<<"$prepare_block" && grep -q 'MEMORY_OUTPUT_HOST_ROOT=' <<<"$prepare_block" \
  && grep -q 'MEMORY_SYMBOL_STAGING_HOST_ROOT=' <<<"$prepare_block"; then
  ((pass++)); echo "PASS: build_and_start passes all three memory host roots"
else
  ((fail++)); echo "FAIL: build_and_start passes all three memory host roots"
fi
for fn in do_upgrade do_set_memory; do
  body="$(sed -n "/^${fn}() {/,/^}/p" "$SETUP_SH")"
  if grep -q "build_and_start" <<<"$body"; then
    ((pass++)); echo "PASS: $fn reaches build_and_start (memory storage preparation)"
  else
    ((fail++)); echo "FAIL: $fn reaches build_and_start (memory storage preparation)"
  fi
done

echo ""
echo "=== Results: $pass passed, $fail failed ==="
[[ $fail -eq 0 ]] || exit 1
