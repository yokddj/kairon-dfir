#!/usr/bin/env bash
# Tests scripts/lib/checkout.sh as root, the way the host agent runs as a systemd system service:
# git on a checkout that belongs to another user must work, and must leave nothing owned by root.
# Needs root and a Linux host (CI runs it with sudo). Usage: sudo bash scripts/test-checkout-git.sh
set -euo pipefail

if [[ "$(id -u)" != 0 ]]; then
  echo "SKIP: needs root (sudo bash $0)"
  exit 0
fi

LIB="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/checkout.sh"
OWNER="kairon-checkout-test"
WORK="$(mktemp -d)"
created_user=false
cleanup() {
  rm -rf "$WORK"
  if [[ "$created_user" == true ]]; then userdel "$OWNER" >/dev/null 2>&1 || true; fi
}
trap cleanup EXIT
if ! id "$OWNER" >/dev/null 2>&1; then
  useradd --no-create-home --home-dir "$WORK/home" "$OWNER"
  created_user=true
fi
mkdir -p "$WORK/home"
chmod 755 "$WORK"
chown "$OWNER" "$WORK" "$WORK/home"

fail() { echo "FAIL: $*"; exit 1; }
as_owner() { runuser -u "$OWNER" -- env HOME="$WORK/home" "$@"; }

# A remote with one commit, and the owner's checkout of it.
as_owner git -c init.defaultBranch=main init -q --bare "$WORK/remote.git"
as_owner git clone -q "$WORK/remote.git" "$WORK/seed" 2>/dev/null
as_owner git -C "$WORK/seed" -c user.name=t -c user.email=t@example.invalid commit -q --allow-empty -m one
as_owner git -C "$WORK/seed" push -q origin HEAD:main
as_owner git clone -q -b main "$WORK/remote.git" "$WORK/kairon"
ROOT="$WORK/kairon"

# What a pull run as root (sudo) leaves behind, plus the containers' own data.
mkdir -p "$ROOT/.git/objects/zz" "$ROOT/scripts" "$ROOT/data/opensearch"
echo stray > "$ROOT/.git/objects/zz/root-object"
echo tracked > "$ROOT/scripts/root-file.sh"
echo db > "$ROOT/data/opensearch/segment"
chown root:root "$ROOT/.git/objects/zz" "$ROOT/.git/objects/zz/root-object" "$ROOT/scripts" "$ROOT/scripts/root-file.sh" "$ROOT/data/opensearch/segment"

# A new commit upstream for the pull to fetch.
as_owner git -C "$WORK/seed" -c user.name=t -c user.email=t@example.invalid commit -q --allow-empty -m two
as_owner git -C "$WORK/seed" push -q origin HEAD:main
expected="$(as_owner git -C "$WORK/seed" rev-parse HEAD)"

# Plain git as root, as a systemd service runs it (no sudo variables), refuses this checkout.
if env -u SUDO_UID -u SUDO_USER git -C "$ROOT" rev-parse HEAD >/dev/null 2>&1; then
  echo "NOTE: this git ($(git --version)) lets root read another user's checkout"
else
  echo "PASS: reproduced the failure: plain git as root refuses the checkout"
fi

ROOT_DIR="$ROOT"
unset HOME
# shellcheck source=lib/checkout.sh
source "$LIB"
ensure_home
[[ -n "${HOME:-}" ]] || fail "ensure_home left HOME empty"

checkout_git pull -q || fail "checkout_git pull failed as root"
[[ "$(checkout_git rev-parse HEAD)" == "$expected" ]] || fail "rev-parse does not show the pulled commit"
echo "PASS: root pulls and reads the commit of a checkout owned by $OWNER"

left="$(find "$ROOT" -path "$ROOT/data" -prune -o -user 0 -print)"
[[ -z "$left" ]] || fail "root still owns: $left"
echo "PASS: nothing in the checkout is left owned by root"

[[ "$(stat -c %U "$ROOT/data/opensearch/segment")" == root ]] || fail "data/ was changed"
echo "PASS: data/ is left alone"

as_owner git -C "$ROOT" fetch -q || fail "the owner cannot use git afterwards"
echo "PASS: the owner's own git keeps working"
