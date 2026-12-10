"""Which files are a user's registry hives (NTUSER.DAT, UsrClass.dat), and whose.

In a collection they sit in the profile (`Users/<name>/NTUSER.DAT`,
`Users/<name>/AppData/Local/Microsoft/Windows/UsrClass.dat`). Exported on their own, in a plain ZIP,
they keep their name or carry the user as a prefix (`Administrator_NTUSER.DAT`); those are read too.
"""

from __future__ import annotations

from pathlib import Path, PureWindowsPath
import re

from app.ingest.identity_extraction import extract_user_from_path, is_valid_username


_USER_HIVE_RE = re.compile(r"(^|/|\\)users(/|\\)([^/\\]+)(/|\\)", re.I)
_LOOSE_NAMES = {"ntuser.dat", "usrclass.dat"}
_LOOSE_PREFIX_RE = re.compile(r"^(?P<user>.+?)[_-](?P<hive>ntuser|usrclass)\.dat$", re.I)
# A profile's folder as the hive itself records it (Shell Folders), to name the user of a bare NTUSER.DAT.
_SHELL_FOLDER_VALUES = ("Desktop", "Personal", "AppData", "Local AppData", "Favorites")


def is_user_hive_path(value: str) -> bool:
    """A per-user NTUSER.DAT / UsrClass.dat: in a profile folder, or exported on its own outside a
    Windows tree. The system profiles' hives (ServiceProfiles, systemprofile) are left out."""
    normalized = "/" + str(value or "").replace("\\", "/").lower().lstrip("/")
    if "/windows/serviceprofiles/" in normalized or "/config/systemprofile/" in normalized:
        return False
    if "/users/" in normalized:
        return normalized.endswith("/ntuser.dat") or normalized.endswith("/appdata/local/microsoft/windows/usrclass.dat")
    if "/windows/" in normalized:
        return False
    name = normalized.rsplit("/", 1)[-1]
    return name in _LOOSE_NAMES or bool(_LOOSE_PREFIX_RE.match(name))


def is_loose_user_hive_path(value: str) -> bool:
    """A user hive outside a profile folder (only its name says what it is)."""
    normalized = "/" + str(value or "").replace("\\", "/").lower().lstrip("/")
    return is_user_hive_path(value) and "/users/" not in normalized


def profile_user_from_hive_path(value: str) -> str | None:
    """The profile a hive belongs to, from its path (`Users/alice/...`) or its exported name
    (`alice_NTUSER.DAT`)."""
    inferred = extract_user_from_path(value)
    if inferred and is_valid_username(inferred):
        return inferred
    match = _USER_HIVE_RE.search(value)
    candidate = match.group(3) if match else None
    if candidate and is_valid_username(candidate):
        return candidate
    name = str(value or "").replace("\\", "/").rsplit("/", 1)[-1]
    prefixed = _LOOSE_PREFIX_RE.match(name)
    if prefixed and is_valid_username(prefixed.group("user")):
        return prefixed.group("user")
    return None


def profile_user_from_ntuser(path: Path) -> str | None:
    """The user of an NTUSER.DAT that carries no name, from the profile folders the hive records
    (`Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders`: `C:\\Users\\alice\\Desktop`).
    None when the hive cannot be read or names no profile folder."""
    try:
        from Registry import Registry  # python-registry

        key = Registry.Registry(str(path)).open("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders")
        values = {value.name(): value.value() for value in key.values()}
    except Exception:  # noqa: BLE001 - not a readable NTUSER.DAT: the user stays unknown
        return None
    for name in _SHELL_FOLDER_VALUES:
        folder = str(values.get(name) or "")
        parts = PureWindowsPath(folder).parts
        lowered = [part.lower() for part in parts]
        for marker in ("users", "documents and settings"):
            if marker in lowered:
                index = lowered.index(marker)
                if index + 1 < len(parts) and is_valid_username(parts[index + 1]):
                    return parts[index + 1]
    return None


def profile_user_for_hive(source_path: str, local_path: Path | None) -> str | None:
    user = profile_user_from_hive_path(source_path)
    if user or local_path is None:
        return user
    if Path(local_path).name.lower().endswith("ntuser.dat"):
        return profile_user_from_ntuser(Path(local_path))
    return None
