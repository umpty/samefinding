import json
import os
import sys
from pathlib import Path


class MemoryFileError(Exception):
    pass


MAX_BYTES = 16 * 1024 * 1024
VERSION = 2
PAIR = 2


def default_path() -> Path:
    home = Path.home()
    xdg = os.environ.get("XDG_STATE_HOME")
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA")
        root = Path(base) if base else home / "AppData" / "Local"
    elif xdg and Path(xdg).is_absolute():
        root = Path(xdg)
    elif sys.platform == "darwin":
        root = home / "Library" / "Application Support"
    else:
        root = home / ".local" / "state"
    return root / "samefinding" / "apart.json"


def load(path: Path) -> set[frozenset[str]]:
    try:
        with path.open("rb") as handle:
            raw = handle.read(MAX_BYTES + 1)
    except FileNotFoundError:
        return set()
    except OSError as error:
        raise MemoryFileError(f"cannot read the memory file {path}: {error.strerror}") from error
    if len(raw) > MAX_BYTES:
        raise MemoryFileError(f"the memory file {path} is larger than {MAX_BYTES} bytes")
    try:
        data = json.loads(raw)
        if data["version"] != VERSION:
            raise MemoryFileError(
                f"the memory file {path} was made by another version of samefinding"
            )
        pairs = data["apart"]
        result = {frozenset((a, b)) for a, b in pairs if isinstance(a, str) and isinstance(b, str)}
    except (ValueError, KeyError, TypeError, RecursionError) as error:
        raise MemoryFileError(f"the memory file {path} is not what samefinding wrote") from error
    return result


def render(pairs: set[frozenset[str]]) -> bytes:
    ordered = sorted(sorted(p) for p in pairs if len(p) == PAIR)
    return (json.dumps({"version": VERSION, "apart": ordered}, indent=0) + "\n").encode()
