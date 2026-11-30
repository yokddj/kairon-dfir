# shellcheck shell=bash
# Git on the Kairon checkout, always as the user who owns it. Sourced (needs ROOT_DIR) by
# scripts/setup.sh, scripts/kairon-agent.sh and scripts/host-agent.sh.
#
# Kairon may run as root: setup.sh started with sudo, or the host agent installed as a systemd
# system service. Git refuses to work as root in a checkout that belongs to another user
# ("detected dubious ownership"), so an upgrade pulled nothing and the build could not record its
# commit; and where git does work as root (under sudo) it leaves root-owned objects in .git that
# later break the owner's own "git pull" ("insufficient permission for adding an object").
# So as root, git runs as the owner of the checkout, after handing back to the owner what root
# left in it. data/ (the containers' files) and agent/ (the agent's own files) are not touched.

checkout_owner() { stat -c %U "$ROOT_DIR" 2>/dev/null || stat -f %Su "$ROOT_DIR" 2>/dev/null; }

checkout_group() { stat -c %G "$ROOT_DIR" 2>/dev/null || stat -f %Sg "$ROOT_DIR" 2>/dev/null; }

user_home() {
  local user="$1" home=""
  if command -v getent >/dev/null 2>&1; then
    home="$(getent passwd "$user" | cut -d: -f6)"
  elif command -v dscl >/dev/null 2>&1; then
    home="$(dscl . -read "/Users/$user" NFSHomeDirectory 2>/dev/null | awk '{print $2}')"
  fi
  printf '%s' "${home:-/}"
}

# A systemd system service starts without HOME; scripts run with `set -u` need it.
ensure_home() {
  if [[ -z "${HOME:-}" ]]; then
    HOME="$(user_home "$(id -un)")"
    export HOME
  fi
}

# Root-owned files in the checkout (outside data/ and agent/) go back to its owner.
reclaim_checkout() {
  local owner="$1" group
  group="$(checkout_group)"
  find "$ROOT_DIR" \( -path "$ROOT_DIR/data" -o -path "$ROOT_DIR/agent" \) -prune \
    -o -user 0 -exec chown -h "$owner:$group" {} + 2>/dev/null || true
}

checkout_git() {
  local owner
  owner="$(checkout_owner)"
  if [[ "$(id -u)" != 0 || -z "$owner" || "$owner" == root ]]; then
    git -C "$ROOT_DIR" "$@"
    return
  fi
  reclaim_checkout "$owner"
  local home
  home="$(user_home "$owner")"
  if command -v runuser >/dev/null 2>&1; then
    runuser -u "$owner" -- env HOME="$home" git -C "$ROOT_DIR" "$@"
  else
    sudo -u "$owner" env HOME="$home" git -C "$ROOT_DIR" "$@"
  fi
}
