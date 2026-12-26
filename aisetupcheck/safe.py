"""Read files without trusting them. Nothing here runs or writes anything."""

import json
import os
import stat

MAX_BYTES = 50 * 1024 * 1024
MAX_TEXT = 20_000  # one setting
MAX_ENTRIES = 500  # one list of servers, arguments, variables


def capped(entries, result, what, limit=MAX_ENTRIES):
    """The first entries of a list; anything beyond is recorded as not checked."""
    entries = list(entries)
    if len(entries) > limit:
        result.skip(what, "too many entries, the rest were not checked", failed=True)
    return entries[:limit]


def shortened(text, result, what, limit=MAX_TEXT):
    text = str(text)
    if len(text) > limit:
        result.skip(what, "setting too long, the rest was not checked", failed=True)
    return text[:limit]


def is_network_path(path):
    """Opening a network share would make a network call."""
    path = str(path).replace("/", "\\")  # Windows treats both alike
    return path.startswith("\\\\") or path.startswith("\\??\\")


def kind(path, result):
    """'file', 'folder', 'other', or None if missing or not checkable.

    Only a truly missing path is silent: anything else is recorded.
    """
    if is_network_path(path):
        result.skip(path, "network location, not opened", failed=True)
        return None
    try:
        mode = os.stat(path).st_mode
    except (FileNotFoundError, NotADirectoryError):
        return None
    except (OSError, ValueError) as error:
        result.skip(path, f"could not be opened ({type(error).__name__})", failed=True)
        return None
    return "folder" if stat.S_ISDIR(mode) else "file" if stat.S_ISREG(mode) else "other"


def exists(path, result):
    return kind(path, result) is not None


def is_dir(path, result):
    return kind(path, result) == "folder"


def listdir(path, result):
    found = kind(path, result)
    if found != "folder":
        if found:
            result.skip(path, "expected a folder", failed=True)
        return []
    try:
        return sorted(os.listdir(path))
    except OSError as error:
        result.skip(path, f"could not list folder ({type(error).__name__})", failed=True)
        return []


def read_text(path, result, limit=MAX_BYTES):
    """Return the text of a file, or None. A missing file is not a problem."""
    if is_network_path(path):
        result.skip(path, "network location, not opened", failed=True)
        return None
    try:
        info = os.stat(path)
        if not stat.S_ISREG(info.st_mode):
            result.skip(path, "not an ordinary file", failed=True)
            return None
        if info.st_size > limit:
            result.skip(path, "file too large", failed=True)
            return None
        with open(path, "rb") as handle:
            return handle.read(limit).decode("utf-8-sig")
    except (FileNotFoundError, NotADirectoryError):
        return None
    except (OSError, ValueError) as error:
        # Only the error type: messages can quote file contents.
        result.skip(path, f"could not read ({type(error).__name__})", failed=True)
        return None


def parse_json(text, what, result):
    """Return a JSON object, or None after recording why not."""
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        result.skip(what, "not valid JSON", failed=True)
        return None
    if not isinstance(data, dict):
        result.skip(what, "unexpected format", failed=True)
        return None
    return data


def read_json(path, result):
    text = read_text(path, result)
    return None if text is None else parse_json(text, path, result)


def as_dict(value):
    return value if isinstance(value, dict) else {}


def as_list(value):
    return value if isinstance(value, list) else []


def _wanted(value, kind_of, result, what):
    if value is None:
        return kind_of()
    if isinstance(value, kind_of):
        return value
    result.skip(what, "unexpected format", failed=True)
    return kind_of()


def want_dict(value, result, what):
    """Like as_dict, but a wrong type is recorded as not checked."""
    return _wanted(value, dict, result, what)


def want_list(value, result, what):
    return _wanted(value, list, result, what)
