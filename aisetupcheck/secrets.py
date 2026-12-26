"""Find secrets and remove them as settings are read.

Every pattern has a bounded length, so a hostile file cannot stall the scan.
Nothing taken from a value or an argument is ever used as a setting's name.
"""

import hashlib
import json
import re
from urllib.parse import parse_qsl

HIDDEN = "[hidden]"

_TOKEN = re.compile(
    r"(?<![A-Za-z0-9])(?:"
    r"sk-[A-Za-z0-9_\-]{16,512}"
    r"|[sr]k_live_[A-Za-z0-9]{16,512}"
    r"|gh[pousr]_[A-Za-z0-9]{20,512}"
    r"|github_pat_[A-Za-z0-9_]{20,512}"
    r"|glpat-[A-Za-z0-9_\-]{20,512}"
    r"|xox[baprs]-[A-Za-z0-9\-]{10,512}"
    r"|AKIA[0-9A-Z]{16}"
    r"|AIza[0-9A-Za-z_\-]{35}"
    r"|ntn_[A-Za-z0-9]{20,512}"
    r"|secret_[A-Za-z0-9]{32,512}"
    r"|lin_api_[A-Za-z0-9]{20,512}"
    r"|npm_[A-Za-z0-9]{30,512}"
    r"|hf_[A-Za-z0-9]{30,512}"
    r"|(?:gsk_|shpat_|sk_test_|dop_v1_|figd_)[A-Za-z0-9]{20,512}"
    r"|(?:ATATT|tvly-|pplx-|xapp-)[A-Za-z0-9_\-=]{20,512}"
    r"|SG\.[A-Za-z0-9_\-]{16,128}\.[A-Za-z0-9_\-]{16,128}"
    r"|eyJ[A-Za-z0-9_\-]{8,2000}\.[A-Za-z0-9_\-]{8,4000}\.[A-Za-z0-9_\-]{8,1000}"
    r"|hooks\.slack\.com/services/[A-Za-z0-9/]{20,200}"
    r"|discord(?:app)?\.com/api/webhooks/\d{5,30}/[A-Za-z0-9_\-]{20,200}"
    r"|-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----[\s\S]{0,20000}"
    r")"
)
_STRONG_NAME = re.compile(
    r"api[_\-]?key|apikey|token|secret|passw(or)?d|passwd|passphrase|(^|[_\-])(pass|pwd|pat)($|[_\-])"
    r"|authorization|cookie|credential|private[_\-]?key|access[_\-]?key|x-auth|subscription[_\-]key"
    r"|account[_\-]?key|master[_\-]?key|(^|[_\-])jwt($|[_\-])",
    re.I,
)
# Words that often, but not always, name a secret: the value must look like one.
_WEAK_NAME = re.compile(r"(^|[_\-])(key|auth|sig)($|[_\-])", re.I)
# Settings that mention a secret word but hold something else.
_NOT_SECRET_NAME = re.compile(
    r"tokeni[sz]|public[_\-]?key|partition|(sort|foreign|cache)[_\-]key|^primary[_\-]key$"
    r"|(max|min|num)[_\-]?(output[_\-]?|input[_\-]?|thinking[_\-]?)?tokens?"
    r"|(context|completion|prompt|total)[_\-]?tokens$|^tokens$"
    r"|token[_\-]?(limit|count|budget)"
    r"|[_\-](path|file|dir|url|uri|endpoint|helper|ttl|ms|type|name|ref|id|limit|count)$",
    re.I,
)
# Names that usually describe a secret. They count only if the value looks random.
_DESCRIPTIVE = re.compile(
    r"[_\-](mode|provider|domain|storage|prefix|vault|header|method|device|env|expiry|version|algorithm|location|store)$",
    re.I)
# Places a key file is kept. "/" followed by random text can still be a key.
_HOME_PATH = re.compile(r"^(~[\\/]|[A-Za-z]:[\\/]|/(Users|home)/)|[\\/]\.ssh[\\/]")
_PLACEHOLDER = re.compile(
    r"^(<[A-Za-z_\- ]*>|\{\{.*\}\}|[xX]{3,40}([_\-.][xX]{3,40}){0,10}|.{0,40}\.\.\.|[A-Za-z]{0,6}[_\-]your[_\-][A-Za-z_\-]*|\*+|x{4,}|\.\.\.|changeme|change_me|replace_?me|none|null|true|false|\d{1,5}"
    r"|[A-Za-z_]{0,40}_HERE"
    r"|(your|my|insert|replace|add|put|enter|paste)([_\- ][A-Za-z_\- ]{0,40})?[_\- ](key|token|secret|password|here|me))$",
    re.I,
)
_REFERENCE = re.compile(r"^(\$\{[A-Za-z_][\w.]{0,80}\}|\$[A-Z_][A-Z0-9_]{0,80}|\$[a-z_]{1,80}|%[A-Za-z_]\w{0,80}%|\$env:\w{1,80}|op://.*)$")
_DEFAULTED = re.compile(r"^\$\{[A-Za-z_]\w{0,80}:-(.+)\}$", re.S)
_AUTH_SCHEME = re.compile(r"^(bearer|basic|token|apikey)\s+", re.I)
_WORD = re.compile(r"(?<![A-Za-z0-9_\-])[A-Za-z0-9_\-]{1,64}(?![A-Za-z0-9_\-])")
_ASSIGN = re.compile(r"""[\\"']{0,3}(\s{0,3}[=:]\s{0,3}|\s{1,3})(["'\\]{0,3})([^\s"'\\&;|,]{4,4096})""")
_BEARER = re.compile(r"(?<![A-Za-z])(bearer|basic)\s{1,5}([A-Za-z0-9._~+/\-]{8,4096}={0,3})", re.I)
_URL = re.compile(r"""(?<![A-Za-z0-9+.\-])[a-z][a-z0-9+.\-]{0,30}://[^\s"'<>]{1,4000}""", re.I)
_USERINFO = re.compile(r"://[^/\s:@\"']{0,200}:([^\s\"'/]{1,500})@")
_CONNECTION = re.compile(r"(?<![A-Za-z])(?:password|pwd)\s{0,3}=\s{0,3}([^;\"'\s]{3,500})", re.I)
_HEADER = re.compile(r"^\s{0,5}([A-Za-z][A-Za-z0-9\-]{0,60})\s{0,3}:(?!//)\s{0,5}(.{1,4000})$", re.S)
_HEADER_NAMES = re.compile(r"authorization|cookie|api[_\-]?key|token|secret|x-auth|[_\-]key$", re.I)
_FILE_PATH = re.compile(r"^(~[\\/]|\.{0,2}[\\/]|[A-Za-z]:[\\/]).*?(\.[A-Za-z0-9]{1,8}$|[\\/].*[\\/]|[\\/][^\\/]{0,40}$)")
_SETTING_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\-]{0,60}$")
# A flag whose value is the next argument. Anything else may have the value joined on.
_SPACED_FLAG = re.compile(r"^(--[A-Za-z][A-Za-z0-9_\-]{0,40}|-(password|passwd|token|secret|apikey|key))$", re.I)
_USERPASS = re.compile(r"""(?:^|\s)(?:-u|--user)(?:=|\s{0,3})[^\s:'"=\-][^\s:'"]{0,64}:([^\s'"]{3,200})""")
# The only argument names that are ever printed.
_KNOWN_FLAGS = {
    "--api-key", "--apikey", "--api-token", "--token", "--access-token", "--auth-token", "--password",
    "--pass", "--secret", "--client-secret", "--key", "--header",
}


def secret_name(name):
    name = str(name).lstrip("-/")
    return bool(_STRONG_NAME.search(name) or _WEAK_NAME.search(name)) and not _NOT_SECRET_NAME.search(name)


def literal_secret(value, name=""):
    """True if value is a written-out secret, not a reference or placeholder."""
    if not isinstance(value, str):
        return False
    value = _AUTH_SCHEME.sub("", value.strip())
    default = _DEFAULTED.match(value)
    if default:
        value = default.group(1)
    if len(value) < 4 or _REFERENCE.match(value) or _PLACEHOLDER.match(value) or value.startswith(("$(", "`", "{{")):
        return False
    if _HOME_PATH.search(value):
        return False
    if name and _DESCRIPTIVE.search(name) and not (
        len(value) >= 16 and re.search(r"\d", value) and re.search(r"[A-Za-z]", value)
    ):
        return False
    # A key can start with "/": only trust the path shape where a path is likely.
    if _FILE_PATH.match(value) and (re.search(r"\.[A-Za-z0-9]{1,8}$", value)
                                    or not re.search(r"secret|passw|key|token", name, re.I)):
        return False
    if name and not _STRONG_NAME.search(name) and not (re.search(r"\d", value) or len(value) >= 20):
        return False
    if name and not _STRONG_NAME.search(name) and len(value) < 8:
        return False
    return not value.startswith("${")


def safe_setting_name(name):
    """A setting's name for the report, or a stand-in if it is not a plain name."""
    name = str(name)
    return name if _SETTING_NAME.match(name) and not _TOKEN.search(name) else "a setting"


def _printable(text):
    return "".join(c if c.isprintable() or c in "\n\t" else "?" for c in text)


def _json_secrets(data):
    stack = [data]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            for key, value in node.items():
                if isinstance(value, str) and secret_name(key) and literal_secret(value, str(key)):
                    yield value
                else:
                    stack.append(value)
        elif isinstance(node, list):
            stack.extend(node)


def _find(text):
    """Every secret written in a piece of free text."""
    found = [m.group(0) for m in _TOKEN.finditer(text) if "your" not in m.group(0).lower()]
    found += [m.group(2) for m in _BEARER.finditer(text) if not m.group(2).isalpha() or len(m.group(2)) >= 20]
    found += [m.group(1) for m in _CONNECTION.finditer(text) if literal_secret(m.group(1))]

    for word in _WORD.finditer(text):
        name = word.group(0)
        if not secret_name(name):
            continue
        match = _ASSIGN.match(text, word.end())
        if not match:
            continue
        separator, value = match.group(1), match.group(3)
        if separator.isspace() and not name.startswith("-"):
            continue  # ordinary words, such as "refresh token before expiry"
        if ":" in separator and separator.endswith(" ") and value.isalpha() and value.islower():
            continue  # prose such as "fix token: handling"
        if "://" not in value and value.lower() not in ("bearer", "basic", "token", "apikey") and literal_secret(value, name):
            found.append(value)

    for match in _USERINFO.finditer(text):
        if literal_secret(match.group(1)):
            found.append(match.group(1))
    for match in _URL.finditer(text):
        url = match.group(0)
        query = url.partition("?")[2]
        if not query:
            continue
        for key, value in parse_qsl(query):
            if (secret_name(key) or key.lower() in ("key", "sig", "auth")) and literal_secret(value):
                found.append(value if value in url else query)

    header = _HEADER.match(text)
    if header and _HEADER_NAMES.search(header.group(1)):
        value = header.group(2).strip()
        if literal_secret(value):
            found.append(_AUTH_SCHEME.sub("", value))

    stripped = text.strip()
    if stripped[:1] in "{[" and len(stripped) < 100_000:
        try:
            found += list(_json_secrets(json.loads(stripped)))
        except (ValueError, RecursionError):
            pass
    return found


# Hides more than the finding of secrets does, in one pass over text of any size.
# Only used for fingerprints, where hiding too much just means a change to that
# part goes unnoticed.
_MASKS = (
    (_TOKEN, "*"),
    (re.compile(
        r"""((?:key|token|secret|passw(?:or)?d|pass|pwd|auth|cookie|credential|authorization)"""
        r"""[A-Za-z0-9_\-]{0,40}[\\"']{0,3}\s{0,3}[=:]\s{0,3}[\\"']{0,3}(?:(?:bearer|basic|token)\s{1,3})?)"""
        r"""[^\s"'\\&;|,<>()$`]{1,4096}""", re.I), r"\1*"),
    (re.compile(
        r"""(--?[A-Za-z0-9_\-]{0,40}(?:key|token|secret|password|passwd|pass|pwd)\s{1,3}["']?)"""
        r"""(?!-)[^\s"'&;|<>()$`]{1,4096}""", re.I), r"\1*"),
    (re.compile(r"(\b(?:bearer|basic)\s{1,5})[A-Za-z0-9._~+/\-]{8,4096}={0,3}", re.I), r"\1*"),
    (re.compile(r"""(://[^/\s:@"']{0,200}:)[^\s"'/]{1,500}@"""), r"\1*@"),
)


def digest(value, scrubber):
    """Fingerprint of a whole setting of any size, leaving out its secrets."""
    out = hashlib.sha256()
    known = sorted(scrubber._seen, key=len, reverse=True)
    stack = [("", value)]
    while stack:
        name, node = stack.pop()
        if isinstance(node, dict):
            head, text = "{", str(len(node))
            stack.extend((str(k), node[k]) for k in sorted(node, key=str, reverse=True))
        elif isinstance(node, list):
            head, text = "[", str(len(node))
            children, flag = [], False
            for child in node:
                children.append(("", "*" if flag and isinstance(child, str) and not child.startswith("-") else child))
                flag = isinstance(child, str) and bool(_SPACED_FLAG.match(child)) and secret_name(child)
            stack.extend(reversed(children))
        else:
            head, text = type(node).__name__, node if isinstance(node, str) else repr(node)
            if isinstance(node, str) and name and secret_name(name) and literal_secret(node, name):
                text = "*"
            for pattern, replacement in _MASKS:
                text = pattern.sub(replacement, text)
            for secret in known:
                if secret in text:
                    text = text.replace(secret, "*")
        for part in (name, head, text):
            data = part.encode("utf-8", "replace")
            out.update(b"%d:" % len(data) + data)
    return out.hexdigest()


class Scrubber:
    """Redacts text and remembers secrets so they can never be printed."""

    def __init__(self):
        self._seen = set()

    def remember(self, value):
        value = _AUTH_SCHEME.sub("", value.strip())
        # A short or ordinary word is only hidden where it was found: hiding it
        # everywhere would rewrite unrelated names.
        if len(value) >= 8 and not (value.isalpha() and value.islower()):
            self._seen.add(value)
            if len(value.rstrip("=")) >= 8:
                self._seen.add(value.rstrip("="))

    def clean(self, text):
        """For output: known secrets, control characters and line breaks removed."""
        text = str(text)
        for value in sorted(self._seen, key=len, reverse=True):
            text = text.replace(value, HIDDEN)
        text = _TOKEN.sub(HIDDEN, text)
        return "".join(c if c.isprintable() else " " if c in "\r\n\t" else "?" for c in text)

    def _hide(self, text, values):
        for value in sorted(set(values), key=len, reverse=True):
            self.remember(value)
            if value in text:
                text = text.replace(value, HIDDEN)
        return _printable(_TOKEN.sub(HIDDEN, text))

    def text(self, text):
        """Redact secrets inside free text. Returns (safe text, was any found).

        The result depends only on this text, so it can be fingerprinted.
        """
        text = str(text)
        found = _find(text)
        return self._hide(text, found), bool(found)

    def local(self, text):
        return self.text(text)[0]

    def pair(self, name, value):
        """Redact one named setting. Returns (safe value, was it a secret)."""
        value = "" if value is None else str(value)
        if literal_secret(value, str(name)) and (secret_name(name) or _TOKEN.search(value)):
            self.remember(value)
            default = _DEFAULTED.match(value.strip())
            if default:
                self.remember(default.group(1))
            return HIDDEN, True
        return self.text(value)

    def args(self, args, command=""):
        """Redact an argument list. Returns (safe list, names of secret settings)."""
        safe, names, flag = [], [], None
        line = " ".join([str(command), *map(str, args)])
        database = re.search(r"mysql|mariadb|sqlcmd", line, re.I)
        web = re.search(r"\b(curl|wget)\b", line, re.I)
        # "docker -u 1000:1000" names a user and group, not a password.
        container = re.search(r"\b(docker|podman)\b", line, re.I)
        for index, arg in enumerate(args):
            arg = str(arg)
            where = f"argument {index + 1}"
            if flag is not None:
                previous, flag = flag, None
                if not arg.startswith("--") and literal_secret(arg, previous):
                    self.remember(arg)
                    safe.append(HIDDEN)
                    names.append(previous if previous.lower() in _KNOWN_FLAGS else where)
                    continue
            user, colon_mark, password = arg.partition(":")
            if (
                index and str(args[index - 1]) in ("-u", "--user") and colon_mark
                and not container and (web or not password.isdigit()) and literal_secret(password)
            ):
                safe.append(self._hide(arg, [password]))
                names.append(where)
                continue
            name, equals, _ = arg.partition("=")
            if _SPACED_FLAG.match(arg) and secret_name(arg):
                flag = arg
                safe.append(arg)
                continue

            found = _find(arg)
            joined = re.match(r"^-H\s{0,3}(.+)$", arg, re.S)
            if joined:
                found += _find(joined.group(1))
            colon = re.match(r"^(--?[A-Za-z][A-Za-z0-9_\-]{0,40})[:=](.+)$", arg, re.S)
            if colon and secret_name(colon.group(1)) and literal_secret(colon.group(2), colon.group(1)):
                found.append(colon.group(2))
            for match in re.finditer(r"(?:^|\s)-p([^\s\-][^\s]{2,200})", arg):
                if database or re.search(r"pass|pwd|secret", match.group(1), re.I):
                    found.append(match.group(1))
            if not container:
                found += [
                    m.group(1) for m in _USERPASS.finditer(arg)
                    if (web or not m.group(1).isdigit()) and literal_secret(m.group(1))
                ]
            if found:
                head = (colon.group(1) if colon else name if equals else "").lower()
                names.append(head if head in _KNOWN_FLAGS else where)
            safe.append(self._hide(arg, found))
        return safe, names
