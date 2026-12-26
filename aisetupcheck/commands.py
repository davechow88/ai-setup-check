"""Look at command text. Commands are never run."""

import re
import shlex
from urllib.parse import urlsplit

_URL = re.compile(r"""\b(?:https?|wss?|ftp)://[^\s"'<>|;)]+""", re.I)


def program(command):
    """'C:\\x\\npx.cmd' -> 'npx'."""
    name = str(command).strip().strip("\"'").replace("\\", "/").rsplit("/", 1)[-1].lower()
    return re.sub(r"\.(exe|cmd|bat|ps1)$", "", name)


def split(text):
    """Split a command line into words, keeping Windows backslashes."""
    try:
        lexer = shlex.shlex(text, posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        lexer.escape = ""
        return list(lexer)
    except ValueError:
        return text.split()


def urls(text):
    return _URL.findall(str(text))


def is_local_url(url):
    try:
        host = (urlsplit(url).hostname or "").lower()
    except ValueError:
        return False
    return host in ("localhost", "::1", "0.0.0.0") or host.endswith(".localhost") or bool(
        re.fullmatch(r"127(\.\d{1,3}){3}", host)
    )
