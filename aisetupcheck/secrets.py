"""Find secrets and remove them as settings are read."""

import re
from urllib.parse import parse_qsl, urlsplit

HIDDEN = "[hidden]"

_TOKEN = re.compile(
    r"(?<![A-Za-z0-9])(?:"
    r"sk-[A-Za-z0-9_\-]{16,}"
    r"|[sr]k_live_[A-Za-z0-9]{16,}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|glpat-[A-Za-z0-9_\-]{20,}"
    r"|xox[baprs]-[A-Za-z0-9\-]{10,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|AIza[0-9A-Za-z_\-]{35}"
    r"|ntn_[A-Za-z0-9]{20,}"
    r"|secret_[A-Za-z0-9]{32,}"
    r"|npm_[A-Za-z0-9]{30,}"
    r"|hf_[A-Za-z0-9]{30,}"
    r"|SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}"
    r"|eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*"
    r")"
)
_SECRET_NAME = re.compile(
    r"api[_\-]?key|apikey|token|secret|passw(or)?d|passwd|(^|[_\-])pwd($|[_\-])"
    r"|authorization|credential|private[_\-]?key|access[_\-]?key",
    re.I,
)
# Settings that mention a secret word but hold something else.
_NOT_SECRET_NAME = re.compile(
    r"(max|min|num)[_\-]?(output[_\-]?|input[_\-]?|thinking[_\-]?)?tokens?"
    r"|tokens$|([_\-](path|file|dir|url|uri|endpoint|helper|ttl|ms|type|name))$",
    re.I,
)
_PLACEHOLDER = re.compile(
    r"^(<.*>|\*+|x{4,}|\.\.\.|(your|my|insert|replace|change)[_\- ].*|changeme|none|null|true|false|\d{1,6})$",
    re.I,
)
_REFERENCE = re.compile(r"^(\$\{[^}]+\}|\$[A-Za-z_]\w*|%[A-Za-z_]\w*%|\$env:\w+|op://.*)$")
_AUTH_SCHEME = re.compile(r"^(bearer|basic|token|apikey)\s+", re.I)
_INLINE = re.compile(
    r"""(?P<name>[A-Za-z0-9_\-]*(?:api[_\-]?key|token|secret|password|passwd)[A-Za-z0-9_\-]*)"""
    r"""(?P<sep>\s*[=:]\s*|\s+)(?P<q>["']?)(?P<value>[^\s"'&;|]{6,})""",
    re.I,
)
_BEARER = re.compile(r"\b(bearer|basic)\s+([A-Za-z0-9._~+/=\-]{8,})", re.I)
_URL = re.compile(r"""[a-z][a-z0-9+.\-]*://[^\s"'<>]+""", re.I)


def secret_name(name):
    name = str(name).lstrip("-")
    return bool(_SECRET_NAME.search(name)) and not _NOT_SECRET_NAME.search(name)


def literal_secret(value):
    """True if value is a written-out secret, not a reference or placeholder."""
    if not isinstance(value, str):
        return False
    value = _AUTH_SCHEME.sub("", value.strip())
    if len(value) < 4 or _REFERENCE.match(value) or _PLACEHOLDER.match(value):
        return False
    return "${" not in value


class Scrubber:
    """Redacts text and remembers every secret so it can never be printed."""

    def __init__(self):
        self._seen = set()

    def remember(self, value):
        value = _AUTH_SCHEME.sub("", value.strip())
        if len(value) >= 4:
            self._seen.add(value)

    def clean(self, text):
        """Remove known secrets and control characters from any string."""
        text = str(text)
        for value in sorted(self._seen, key=len, reverse=True):
            text = text.replace(value, HIDDEN)
        text = _TOKEN.sub(HIDDEN, text)
        return "".join(c if c.isprintable() or c in "\n\t" else "?" for c in text)

    def pair(self, name, value):
        """Redact one named setting. Returns (safe value, was it a secret)."""
        value = "" if value is None else str(value)
        if literal_secret(value) and (secret_name(name) or _TOKEN.search(value)):
            self.remember(value)
            return HIDDEN, True
        safe, found = self.text(value)
        return safe, found

    def text(self, text):
        """Redact secrets inside free text, such as an argument or command."""
        text = str(text)
        found = []

        def hide(value):
            found.append(True)
            self.remember(value)

        for match in _TOKEN.finditer(text):
            hide(match.group(0))
        for match in _BEARER.finditer(text):
            if literal_secret(match.group(2)) and not match.group(2).isalpha():
                hide(match.group(2))
        for match in _INLINE.finditer(text):
            value = match.group("value")
            if match.group("sep").isspace() and not match.group("name").startswith("-"):
                continue  # ordinary words, for example "refresh token before expiry"
            if secret_name(match.group("name")) and literal_secret(value) and "://" not in value:
                hide(value)
        for match in _URL.finditer(text):
            try:
                parts = urlsplit(match.group(0))
                if parts.password and literal_secret(parts.password):
                    hide(parts.password)
                for key, value in parse_qsl(parts.query):
                    if (secret_name(key) or key.lower() in ("key", "sig", "auth")) and literal_secret(value):
                        hide(value)
                        if value in match.group(0):
                            continue
                        hide(match.group(0).split("?", 1)[1])
            except ValueError:
                pass
        return self.clean(text), bool(found)

    def args(self, args):
        """Redact an argument list. Returns (safe list, names of secret settings)."""
        safe, names, flag = [], [], None
        for index, arg in enumerate(args):
            arg = str(arg)
            if flag and not arg.startswith("-") and literal_secret(arg):
                self.remember(arg)
                safe.append(HIDDEN)
                names.append(flag)
                flag = None
                continue
            flag = None
            if arg.startswith("-") and "=" not in arg and secret_name(arg):
                flag = arg
                safe.append(arg)
                continue
            cleaned, found = self.text(arg)
            if found:
                head = arg.split("=", 1)[0] if "=" in arg and "://" not in arg.split("=", 1)[0] else None
                names.append(self.clean(head) if head else f"argument {index + 1}")
            safe.append(cleaned)
        return safe, names
