"""Files where an infostealer leaves them: credential stores copied out of the browser, payloads
hidden in temporary folders.

Stealers on every platform (AMOS, Poseidon, Odyssey on macOS; RedLine, Lumma, Vidar on Windows;
their Linux ports) work the same way: copy the browser's credential databases (``Login Data``,
``Cookies``, ``Web Data``, ``Local State``, Firefox's ``key4.db`` and ``logins.json``) and wallet
extension storage into a staging folder, zip it and upload it. The copies outlive the theft in the
file system listing (UAC's bodyfile, an MFT) long after the malware is gone, and say exactly what
was taken. The browser keeps these files in its profile and nowhere else, so finding them in a
temporary or hidden folder is the signal.

The same goes for the payload itself: a program whose name starts with a dot, in /tmp or in a
hidden folder under ``~/Library/Application Support``, is how macOS loaders and persistence hide.
"""
from __future__ import annotations

import re

# Browser files that hold or unlock credentials, sessions, autofill and cards.
CREDENTIAL_STORE_NAMES = frozenset({
    "login data", "login data for account", "cookies", "web data", "account web data", "local state",
    "key4.db", "key3.db", "logins.json", "cookies.sqlite", "formhistory.sqlite", "signons.sqlite",
    "cookies.binarycookies", "login.keychain-db", "login.keychain",
})
_EXTENSION_ID_RE = re.compile(r"/(?:local extension settings|indexeddb|ext|extensions?)/[^/]*?([a-p]{32})(?:[/_]|$)")

# Temporary and shared folders at the root of a Unix file system (a "tmp" folder anywhere else is
# just a folder) and their Windows counterparts, which can sit under any drive letter.
_POSIX_STAGING_ROOTS = (
    "/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/", "/dev/shm/", "/users/shared/",
    "/var/folders/", "/private/var/folders/",
)
_WINDOWS_STAGING_MARKERS = ("/appdata/local/temp/", "/windows/temp/", "/users/public/", "/$recycle.bin/")
# Hidden folders that legitimately hold browser data or tool state.
_ALLOWED_HIDDEN = frozenset({
    ".config", ".mozilla", ".var", ".local", ".cache", ".pki", ".thunderbird", ".waterfox", ".librewolf",
    ".vscode", ".cursor", ".npm", ".nvm", ".git", ".trash", ".docker", ".lima", ".colima", ".snapshots",
})
# Tooling that copies browser profiles on purpose (test suites, the browser's own updater).
# A "[root]/" inside the path is another collection extracted on this machine (a forensic
# workstation holds other people's evidence), not this host's own files.
_BENIGN_MARKERS = ("/pytest-of-", "/com.google.chrome.code_sign_clone/", "/com.brave.browser.code_sign_clone/", "/.kairon-", "/[root]/")


def _in_staging_folder(normalized: str) -> bool:
    return normalized.startswith(_POSIX_STAGING_ROOTS) or any(marker in normalized for marker in _WINDOWS_STAGING_MARKERS)


def _normalized(path: str) -> str:
    return "/" + str(path or "").replace("\\", "/").lstrip("/").lower()


def _hidden_components(normalized: str) -> list[str]:
    return [part for part in normalized.split("/")[:-1] if part.startswith(".") and part not in {".", ".."}]


def in_staging_location(path: str) -> bool:
    """A temporary, shared or hidden folder: where staged copies and loaders live."""
    normalized = _normalized(path)
    if any(marker in normalized for marker in _BENIGN_MARKERS):
        return False
    if _in_staging_folder(normalized):
        return True
    return any(part not in _ALLOWED_HIDDEN for part in _hidden_components(normalized))


def staged_credential_store(path: str) -> str | None:
    """The credential file's name when a copy of it sits in a staging location, else None."""
    name = str(path or "").replace("\\", "/").rsplit("/", 1)[-1]
    if name.lower() not in CREDENTIAL_STORE_NAMES:
        return None
    return name if in_staging_location(path) else None


def staged_extension_id(path: str) -> str | None:
    """The browser-extension ID whose storage was copied into a staging location (wallets...)."""
    normalized = _normalized(path)
    if not in_staging_location(path):
        return None
    match = _EXTENSION_ID_RE.search(normalized)
    if not match:
        # Stealers often flatten it: <staging>/ext/<browser>_<profile>/<extension id>/...
        match = re.search(r"/([a-p]{32})(?:/|$)", normalized)
        if not match or "/ext" not in normalized and "extension" not in normalized:
            return None
    return match.group(1)


def hidden_program(path: str, *, size: int | None, executable: bool) -> str | None:
    """Why a file looks like a hidden payload, or None.

    A dot-named file in a temporary folder, or any program in a hidden folder under Application
    Support, either marked executable or too large to be a lock or state file.
    """
    normalized = _normalized(path)
    if any(marker in normalized for marker in _BENIGN_MARKERS):
        return None
    name = normalized.rsplit("/", 1)[-1]
    # A binary has no extension; databases, logs and caches that happen to be large do.
    extensionless = "." not in name.lstrip(".")
    big = (size or 0) >= 256 * 1024
    if not (executable or (big and extensionless)) or (size or 0) < 16 * 1024:
        return None
    if name.startswith(".") and normalized.startswith(("/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/", "/dev/shm/", "/users/shared/")):
        return "Hidden program in a temporary folder"
    if re.match(r"^/users/[^/]+/library/application support/\.[^/]+/", normalized):
        return "Program inside a hidden folder in Application Support"
    if normalized.startswith("/dev/shm/") and executable:
        return "Executable in /dev/shm"
    return None


def executed_from_hidden_location(path: str | None) -> str | None:
    """Why a running program's path is a hiding place, or None (no size or mode needed: it ran)."""
    normalized = _normalized(path or "")
    if not path or any(marker in normalized for marker in _BENIGN_MARKERS):
        return None
    name = normalized.rsplit("/", 1)[-1]
    if name.startswith(".") and normalized.startswith(("/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/", "/dev/shm/", "/users/shared/")):
        return "Program run from a hidden file in a temporary folder"
    if re.match(r"^/users/[^/]+/library/application support/\.[^/]+/", normalized):
        return "Program run from a hidden folder in Application Support"
    if normalized.startswith("/dev/shm/"):
        return "Program run from /dev/shm"
    return None
