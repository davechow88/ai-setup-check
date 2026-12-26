"""Fixed rules 1-7. Rule 8 (new or changed) is in tracker.py."""

import json
import ntpath
import posixpath
import re

from . import commands
from .model import HIGH, LOW, MEDIUM, Finding

_HOME_TOKEN = re.compile(r"^(~|\$HOME|\$\{HOME\}|%USERPROFILE%|\$\{USERPROFILE\}|\$env:USERPROFILE)(?=$|[\\/])", re.I)
_HOME_VARIABLES = {"HOME", "PWD", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "SYSTEMDRIVE"}
_VERSION = re.compile(r"^v?\d+\.\d+\.\d+([\-+.][0-9A-Za-z.\-+]{1,60})?$")
_COMMIT = re.compile(r"[@#][0-9a-f]{40}($|#)")
_SHELLS = {"sh", "bash", "zsh", "dash", "cmd", "powershell", "pwsh"}
_SHELL_FLAGS = ("-c", "-lc", "-ic", "-lic", "/c", "/k", "-command")
_FLOATING_TAGS = {"latest", "main", "master", "stable", "edge", "nightly", "dev"}
_DOCKER_VALUE_FLAGS = {
    "-e", "--env", "--env-file", "-v", "--volume", "--mount", "-p", "--publish", "--name", "--network",
    "-w", "--workdir", "-u", "--user", "--entrypoint", "--platform", "-l", "--label", "-m", "--memory",
    "--cpus", "-h", "--hostname", "--add-host", "--cap-add", "--cap-drop", "--security-opt", "--pull",
    "--restart", "--tmpfs", "--shm-size", "--gpus", "--device", "--dns", "--ipc", "--pid",
}
_UVX_VALUE_FLAGS = {
    "--with", "--from", "--spec", "--python", "-p", "--index-url", "--index", "--extra-index-url", "-i",
    "--default-index", "--constraint", "--with-requirements", "--cache-dir", "--directory", "--project",
}


def _is_windows(env):
    return env.platform == "windows" or bool(re.match(r"[A-Za-z]:", env.home))


# Rule 1 ----------------------------------------------------------------------

def broad_path(value, env):
    """Return how broad a path is ('home folder', 'whole drive'), or None."""
    windows = _is_windows(env)
    path = ntpath if windows else posixpath
    text = str(value).strip().strip("\"'")
    text = _HOME_TOKEN.sub(lambda _: env.home, text)
    if windows and re.fullmatch(r"(%SystemDrive%|[A-Za-z]:)[\\/]*", text, re.I):
        return "whole drive"
    # On Windows a path can be rooted without naming a drive.
    if not (path.isabs(text) or (windows and text.startswith(("/", "\\")))):
        return None
    norm = path.normpath(text).casefold().replace("\\", "/")
    home = path.normpath(env.home).casefold().replace("\\", "/")
    if norm == "/":
        return "whole drive"
    if norm == home:
        return "home folder"
    if home.startswith(norm.rstrip("/") + "/"):
        return "a folder that contains your home folder"
    return None


def _paths_in(value, env, depth=0):
    """Every path a setting may be handing over."""
    text = str(value).strip().strip("\"'")
    if depth > 4 or not text:
        return
    if text[0] in "{[" and len(text) < 100_000:
        try:
            stack = [json.loads(text)]
        except (ValueError, RecursionError):
            stack = []
        while stack:
            node = stack.pop()
            if isinstance(node, dict):
                stack.extend(node.values())
            elif isinstance(node, list):
                stack.extend(node)
            elif isinstance(node, str):
                yield from _paths_in(node, env, depth + 1)
        return
    mount = re.findall(r"(?:^|,)(?:src|source)=([^,]{1,1000})", text)
    if mount:
        yield from mount
        return
    if text.startswith("-") and "=" in text:
        flag, _, rest = text.partition("=")
        if not re.search(r"base[_\-]?(path|url)|prefix|route", flag, re.I):
            yield from _paths_in(rest, env, depth + 1)
        return
    if text.lower().startswith("file://"):
        text = text[7:]
        if re.match(r"/[A-Za-z]:", text):
            text = text[1:]
    if "://" in text:
        return
    yield text
    separator = r"[,;]|(?<!\A[A-Za-z])(?<![,;:][A-Za-z]):" if _is_windows(env) else r"[,;:]"
    pieces = [p for p in re.split(separator, text) if p]
    if len(pieces) > 1:
        yield from pieces


def rule_broad_access(item, env):
    data = item.data
    if item.kind != "mcp_server" or not data.get("command"):
        return
    args = data["args"]
    values = []
    for index, arg in enumerate(args):
        if index and args[index - 1] in ("-w", "--workdir"):
            continue  # a folder inside the container
        if index and args[index - 1] in ("-v", "--volume"):
            # "from:to": only the first part is on this computer.
            values.append(re.split(r"(?<!\A[A-Za-z]):", arg)[0])
        else:
            values.append(arg)
    values += [v for k, v in data["env"].items() if k.upper() not in _HOME_VARIABLES]
    if data.get("cwd") and any(a in (".", "./", ".\\") for a in args):
        values.append(data["cwd"])
    lines = command_lines(data["command"], args)
    for words in lines:
        if commands.program(words[0]) != "cd":
            values += words[1:]
    # The raw shell line would bring the "cd" folder back.
    if any(commands.program(words[0]) == "cd" for words in lines):
        values = [v for v in values if not re.match(r"\s*cd\s", str(v))]
    for value in values:
        for candidate in _paths_in(value, env):
            reach = broad_path(candidate, env)
            if reach:
                yield Finding(
                    1, HIGH, item.name, item.location,
                    "This AI tool is set up to reach far more of your files than a task normally needs.",
                    "Change the setting to one folder that holds only the files the tool needs.",
                    f"Given access to the {reach}.",
                )
                return


# Rule 2 ----------------------------------------------------------------------

def command_lines(command, args, depth=0):
    """The simple commands behind 'cmd /c ...', 'bash -c "a && b"', 'env X=1 ...'."""
    words = [str(command)] + [str(a) for a in args]
    if re.match(r"(npx|pnpx|uvx|bunx|npm|pnpm|yarn|uv|pipx|docker|podman|deno|bun|go)\s", words[0]):
        words = words[0].split() + words[1:]  # several words written as the command
    while words:
        name = commands.program(words[0])
        if name == "env":
            words = words[1:]
            while words and ("=" in words[0] or words[0].startswith("-")):
                words = words[2:] if words[0] in ("-u", "--unset", "-C") else words[1:]
        elif re.match(r"^[A-Za-z_]\w{0,80}=", words[0]):
            words = words[1:]
        elif name in ("sudo", "nohup", "nice", "time", "xargs", "exec", "command", "corepack"):
            words = words[1:]
            while words and words[0].startswith("-"):
                words = words[1:]
        elif name in ("op", "fnm", "mise", "volta") and len(words) > 2 and words[1] in ("run", "exec"):
            words = words[words.index("--") + 1:] if "--" in words else words[2:]
        elif name == "node" and len(words) > 1 and words[1].replace("\\", "/").endswith("/npx-cli.js"):
            words = ["npx"] + words[2:]
        else:
            break
    if not words:
        return []
    if commands.program(words[0]) in _SHELLS and depth < 4:
        flag = next((
            i for i, w in enumerate(words[1:], 1)
            if w.lower() in _SHELL_FLAGS or re.fullmatch(r"-[a-z]{0,6}c", w)
        ), None)
        if flag is not None:
            rest = words[flag + 1:]
            tokens = commands.split(rest[0]) if len(rest) == 1 else rest
            lines, current = [], []
            for token in tokens + [";"]:
                if token in (";", "&&", "||", "|", "&", "|&"):
                    if current:
                        lines += command_lines(current[0], current[1:], depth + 1)
                    current = []
                else:
                    current.append(token)
            return lines
    return [words]


def _is_local(spec):
    return spec.startswith((".", "/", "~", "file:")) or bool(re.match(r"[A-Za-z]:[\\/]", spec))


def _npm_pinned(spec):
    if _is_local(spec):
        return True
    if "://" in spec or spec.startswith(("git+", "github:")):
        return bool(_COMMIT.search(spec))
    _, at, version = spec[1:].rpartition("@")
    return bool(at) and bool(_VERSION.match(version))


def _python_pinned(spec):
    if _is_local(spec):
        return True
    if "://" in spec:
        return bool(_COMMIT.search(spec))
    match = re.search(r"(==|@)\s{0,3}v?\d+(\.\d+){0,5}([a-z0-9.+\-]{0,30})$", spec)
    return bool(match)


def _launcher_args(args, value_flags):
    """(flags with their values, first plain word). Stops at the program named."""
    flags, index = [], 0
    while index < len(args):
        arg = args[index]
        name, equals, value = arg.partition("=")
        if arg == "--":
            index += 1
            continue
        if not arg.startswith("-"):
            return flags, arg
        if name in value_flags:
            if not equals:
                index += 1
                value = args[index] if index < len(args) else ""
            flags.append((name, value))
        index += 1
    return flags, None


def _unpinned(words):
    name, rest = commands.program(words[0]), words[1:]
    if name in ("npm", "pnpm", "yarn"):
        while rest and rest[0].startswith("-") and rest[0] not in ("-g", "--global"):
            rest = rest[1:]
        if rest[:1] in (["exec"], ["dlx"], ["x"]):
            name, rest = "npx", rest[1:]
        elif rest[:1] in (["install"], ["i"], ["add"]) and ("-g" in words or "--global" in words):
            specs = [w for w in rest[1:] if not w.startswith("-")]
            return name if any(not _npm_pinned(s) for s in specs) else None
    elif name == "uv" and rest[:2] == ["tool", "run"]:
        name, rest = "uvx", rest[2:]
    elif name == "uv" and rest[:1] == ["run"]:
        flags, _ = _launcher_args(rest[1:], _UVX_VALUE_FLAGS)
        return "uv run" if any(f == "--with" and not _python_pinned(v) for f, v in flags) else None
    elif name == "pipx" and rest[:1] == ["run"]:
        name, rest = "pipx run", rest[1:]
    elif name == "bun" and rest[:1] == ["x"]:
        name, rest = "bunx", rest[1:]

    if name in ("npx", "bunx", "pnpx"):
        flags, first = _launcher_args(rest, {"-p", "--package", "-c", "--call"})
        specs = [v for f, v in flags if f in ("-p", "--package")] or [first]
        return name if any(s and not _npm_pinned(s) for s in specs) else None
    if name in ("uvx", "pipx run"):
        flags, first = _launcher_args(rest, _UVX_VALUE_FLAGS)
        specs = [v for f, v in flags if f in ("--from", "--spec")] or [first]
        specs += [v for f, v in flags if f == "--with"]
        return name if any(s and not _python_pinned(s) for s in specs) else None
    if name == "deno" and rest[:1] == ["run"]:
        target = next((w for w in rest[1:] if not w.startswith("-")), "")
        remote = target.startswith(("npm:", "jsr:", "http://", "https://"))
        return name if remote and not re.search(r"@v?\d+\.\d+\.\d+", target) else None
    if name == "go" and rest[:1] == ["run"]:
        target = next((w for w in rest[1:] if not w.startswith("-")), "")
        _, at, version = target.rpartition("@")
        return "go run" if at and not (_VERSION.match(version) or re.fullmatch(r"[0-9a-f]{40}", version)) else None
    if name in ("docker", "podman") and "run" in rest and rest[:1] != ["compose"]:
        flags_and_image = rest[rest.index("run") + 1:]
        _, image = _launcher_args(flags_and_image, _DOCKER_VALUE_FLAGS)
        if image and "@sha256:" not in image:
            tag = image.rsplit("/", 1)[-1].partition(":")[2]
            if tag.lower() in _FLOATING_TAGS or not re.search(r"\d", tag):
                return name
    return None


def unpinned_download(command, args):
    """Return the launcher name if the command fetches unpinned code, else None."""
    joined = " ".join([str(command)] + [str(a) for a in args])[:20_000]
    if (
        re.search(r"\b(curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|]{0,500}\|\s{0,5}(sudo\s{1,5})?(sh|bash|zsh|iex|python3?)\b", joined, re.I)
        or re.search(r"<\(\s{0,5}(curl|wget)\b|\b(iex|Invoke-Expression)\b\s{0,5}\(?\s{0,5}\(?(irm|iwr|Invoke-WebRequest|Invoke-RestMethod|New-Object)\b", joined, re.I)
    ):
        return "a downloaded script"
    for words in command_lines(command, args):
        found = _unpinned(words)
        if found:
            return found
    return None


def rule_unpinned(item, env):
    if item.kind != "mcp_server" or not item.data.get("command"):
        return
    launcher = unpinned_download(item.data["command"], item.data["args"])
    if launcher:
        yield Finding(
            2, MEDIUM, item.name, item.location,
            "Each start can download new code that nobody has checked.",
            "Add an exact version number to the package name, or ask your trainer to do it.",
            f"Started with {launcher} and no exact version.",
        )


# Rule 3 ----------------------------------------------------------------------

def rule_plain_secret(item, env):
    names = item.data.get("secret_settings")
    if names:
        yield Finding(
            3, HIGH, item.name, item.location,
            "Any program or person that can open this file can copy the password or key.",
            "Replace the key with a new one, and keep it out of this file (ask your trainer how).",
            "Plain-text secret in: " + ", ".join(sorted(set(names))),
        )


# Rule 4 ----------------------------------------------------------------------

_IGNORED_HOSTS = re.compile(r"^(http|ws)://host\.docker\.internal([:/]|$)", re.I)
# Names of document formats, not servers. Only skipped in ordinary settings.
_NAMESPACES = re.compile(r"^http://(www\.w3\.org|json-schema\.org|schemas\.(xmlsoap\.org|microsoft\.com|openxmlformats\.org))/", re.I)


def _insecure(value, setting=False):
    return any(
        url.lower().startswith(("http://", "ws://")) and not commands.is_local_url(url)
        and not _IGNORED_HOSTS.match(url) and not (setting and _NAMESPACES.match(url))
        for url in commands.urls(value)
    )


def rule_no_https(item, env):
    if item.kind != "mcp_server":
        return
    data = item.data
    args = [a for a in data.get("args", []) if not re.match(r"(?i)(https?|no|all|ftp)_proxy=", a)]
    direct = [data.get("url") or ""] + args
    direct += [
        "http://" + value for flag, value in zip(args, args[1:])
        if flag in ("--sse", "--url", "--endpoint") and re.fullmatch(r"[A-Za-z0-9.\-]+:80(/.*)?", value)
    ]
    settings = [v for k, v in data.get("env", {}).items() if not re.fullmatch(r"(?i)(https?|no|all|ftp)_proxy", k)]
    if any(map(_insecure, direct)):
        severity, detail = HIGH, "Connects without HTTPS."
    elif any(_insecure(v, True) for v in settings):
        severity, detail = MEDIUM, "A setting holds an address without HTTPS."
    else:
        return
    yield Finding(
        4, severity, item.name, item.location,
        "Data sent to this server can be read or altered on the way.",
        "Use the server's https:// address, or remove the server.",
        detail,
    )


# Rule 5 ----------------------------------------------------------------------

_INTERPRETERS = re.compile(
    r"python[0-9.]{0,6}|py|node|bash|sh|zsh|fish|dash|pwsh|powershell|cmd|perl|ruby|php|deno|bun|tsx|ssh|sudo"
    r"|su|doas|eval|env|xargs|npx|uvx|bunx|pipx|osascript|wsl|iex|invoke-expression|find|timeout|nohup"
    r"|exec|command|source|start-process|pnpx"
)
_RUNNERS = {
    ("uv", "run"), ("uv", "tool"), ("npm", "exec"), ("pnpm", "dlx"), ("pnpm", "exec"), ("yarn", "dlx"),
    ("docker", "run"), ("docker", "exec"), ("bun", "x"), ("go", "run"),
}


def _wild_after_options(words, start):
    index = start
    while index < len(words) and (words[index].startswith("-") or words[index].lower() in ("/c", "/k")):
        index += 1
    return index < len(words) and words[index].startswith("*")


def broad_shell_rule(rule):
    """Describe an allow rule that lets almost any command run, else None."""
    match = re.fullmatch(r"\s*(Bash|PowerShell)\s*(?:\((.*)\))?\s*", str(rule)[:2000], re.S)
    if not match:
        return None
    tool, spec = match.group(1), (match.group(2) or "").strip()
    if spec in ("", "*", "**", ":*"):
        return f"{tool}: every command"
    spec = re.sub(r":\*{1,3}$", " *", spec)
    if "*" not in spec:
        return None
    words = [w.strip("\"'") or w for w in spec.split()]
    while len(words) > 1 and re.match(r"^[A-Za-z_]\w{0,80}=", words[0]):
        words = words[1:]
    first = words[0]
    if first.startswith("*") or first == "&":
        return f"{tool}: any program"
    name = commands.program(first.rstrip("*"))
    second = words[1].rstrip("*") if len(words) > 1 else ""
    broad = False
    if name in ("sudo", "doas", "su", "env"):
        rest = words[1:]
        while rest and (rest[0].startswith("-") or "=" in rest[0]):
            rest = rest[2:] if rest[0] in ("-u", "-g", "--user") else rest[1:]
        broad = not rest or rest[0].startswith("*") or bool(broad_shell_rule(f"{tool}({' '.join(rest)})"))
    elif name == "ssh":
        broad = len(words) <= 3 and words[-1].endswith("*") and (len(words) < 3 or words[2] == "*")
    elif _INTERPRETERS.fullmatch(name):
        broad = (
            (len(words) == 1 and first.endswith("*"))
            or _wild_after_options(words, 1)
            or words[1:2] in (["-*"], ["--*"])
        )
    elif (name, second) in _RUNNERS:
        broad = _wild_after_options(words, 2) or bool(
            words[2:] and broad_shell_rule(f"{tool}({' '.join(words[2:])})"))
    elif name in ("git", "docker", "npm", "pnpm", "yarn", "uv"):
        broad = len(words) > 1 and words[1].startswith("*")
    return f"{tool}: any '{name}' command" if broad else None


def rule_permissions(item, env):
    if item.kind != "permissions":
        return
    data = item.data
    if data.get("default_mode") == "bypassPermissions":
        # Current Claude Code ignores this value in project files.
        project = data.get("scope") in ("project", "project-local")
        yield Finding(
            5, MEDIUM if project else HIGH, item.name, item.location,
            "Claude Code can run commands and change files without asking you first.",
            "Remove the bypassPermissions setting.",
            "Permission prompts are turned off."
            + (" Current versions ignore this in project files; older ones do not." if project else ""),
            variant="bypass",
        )
    # A deny removes only its own tool.
    denied = {
        match.group(1) for rule in data.get("deny", [])
        if (match := re.fullmatch(r"\s*(Bash|PowerShell)\s*(\(\s*\*\s*\))?\s*", str(rule)))
    }
    broad = sorted({
        found for found in map(broad_shell_rule, data.get("allow", []))
        if found and found.split(":")[0] not in denied
    })
    if broad:
        yield Finding(
            5, HIGH, item.name, item.location,
            "Claude Code can run powerful commands without asking you first.",
            "Remove these allow rules and approve commands as they come up.",
            "Allowed without asking: " + "; ".join(broad),
            variant="allow",
        )


# Rule 6 ----------------------------------------------------------------------

_NET_PROGRAMS = {
    "curl", "wget", "iwr", "irm", "invoke-webrequest", "invoke-restmethod", "start-bitstransfer", "nc", "ncat",
    "scp", "sftp", "ssh", "ftp", "telnet", "npx", "uvx", "bunx", "http", "aws", "gcloud", "az", "gh",
}
_OFFLINE = {
    "echo", "printf", "cat", "grep", "egrep", "jq", "test", "[", "[[", "true", "false", "date", "basename",
    "dirname", "tr", "cut", "head", "tail", "wc", "mkdir", "touch", "rm", "cp", "mv", "ls", "pwd", "exit",
    "read", "sort", "uniq", "cd", "say", "afplay", ":", "return", "set", "shift", "local", "export",
}
_WRAPPERS = {"sudo", "env", "timeout", "nohup", "nice", "time", "xargs", "command", "builtin", "exec"}
_KEYWORDS = {"if", "then", "elif", "else", "fi", "do", "done", "while", "until", "!", "{", "}", "esac"}
_NETWORK_TEXT = re.compile(
    r"(?<![\w\-.])(curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|Start-BitsTransfer|ncat|nc|scp|sftp|ssh"
    r"|ftp|telnet|npx|uvx|bunx)(?![\w\-.=])"
    r"|\bgit\s{1,5}(push|pull|fetch|clone)\b|\b(npm|pnpm|yarn|pip3?|uv)\s{1,5}(install|add|i)\b"
    r"|\b(aws|gcloud|az|gh)\s{1,5}[a-z]|Net\.WebClient|/dev/(tcp|udp)/"
    r"|\b(requests|httpx|aiohttp|urllib|smtplib|socket|ftplib|websockets?)\b|\bhttp\.client\b"
    r"|\bhttps?\.(request|get)\b|\bfetch\s{0,3}\(|\baxios\b|require\(\s{0,3}[\"'](node:)?https?[\"']\)"
    r"|from\s{1,3}[\"'](node:)?https?[\"']",
    re.I,
)


def _remote_url(text):
    return any(not commands.is_local_url(u) for u in commands.urls(text))


def _without_comments(text):
    return "\n".join(
        line for line in text.splitlines()
        if not line.lstrip().lower().startswith(("#", "//", "rem ", "::", "*", "/*"))
    )


def _segments(line):
    """The words of each simple command on one line. Raises if it cannot be read."""
    import shlex

    lexer = shlex.shlex(line, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    lexer.escape = ""
    lexer.commenters = ""  # "#" only starts a comment at the start of a word
    tokens = []
    for token in lexer:
        if token.startswith("#"):
            break
        tokens.append(token)
    current = []
    for token in tokens + [";"]:
        # "<(" and ">(" start another command.
        if token and (set(token) <= set(";&|()<>") and ("(" in token or ")" in token or set(token) <= set(";&|"))):
            if current:
                yield current
            current = []
        else:
            current.append(token)


def _shell(text, depth=0):
    """(clearly goes online, has parts that cannot be judged) for shell text."""
    if depth > 3 or len(text) > 20_000:
        return False, True
    if re.search(r"/dev/(tcp|udp)/", text):
        return True, False
    online = False
    unknown = bool(re.search(r"-(e|enc|encodedcommand)\s{1,3}[A-Za-z0-9+/=]{16}|base64\s{1,3}(-d|--decode)", text, re.I))
    for match in re.finditer(r"\$\(([^()]{0,500})\)|`([^`]{0,500})`", text):
        inner = _shell(match.group(1) or match.group(2) or "", depth + 1)
        online, unknown = online or inner[0], unknown or inner[1]
    text = re.sub(r"\$\([^()]{0,500}\)|`[^`]{0,500}`", "X", text)
    unknown = unknown or "$(" in text or "`" in text
    for line in text.splitlines():
        try:
            segments = list(_segments(line))
        except ValueError:
            unknown = True
            online = online or bool(_NETWORK_TEXT.search(line))
            continue
        for words in segments:
            while words:
                head = commands.program(words[0])
                if head in _KEYWORDS or re.match(r"^[A-Za-z_]\w{0,80}=", words[0]):
                    words = words[1:]
                elif head in _WRAPPERS:
                    if head == "command" and words[1:2] and words[1] in ("-v", "-V"):
                        words = []
                        break
                    words = words[1:]
                    while words and (words[0].startswith("-") or words[0].isdigit()):
                        words = words[1:]
                else:
                    break
            if not words or commands.program(words[0]) in ("for", "case"):
                continue
            name, rest = commands.program(words[0]), words[1:]
            if (
                name in _NET_PROGRAMS
                or (name == "git" and rest[:1] and rest[0] in ("push", "pull", "fetch", "clone"))
                or (name in ("npm", "pnpm", "yarn", "pip", "pip3", "uv") and rest[:1] and rest[0] in ("install", "add", "i"))
                or (name == "rsync" and any(":" in w for w in rest))
            ):
                online = True
            elif name in _SHELLS:
                flag = next((i for i, w in enumerate(rest) if w.lower() in _SHELL_FLAGS), None)
                if flag is None or flag + 1 >= len(rest):
                    unknown = True
                else:
                    inner = _shell(rest[flag + 1], depth + 1)
                    online, unknown = online or inner[0], unknown or inner[1]
            elif name not in _OFFLINE:
                unknown = True
                online = online or _remote_url(" ".join(rest))
    return online, unknown


def hook_contacts_internet(data):
    """True or False, or None when it cannot be told from the text."""
    if data.get("type") == "http":
        return not commands.is_local_url(data.get("url", ""))
    if data.get("type") != "command":
        return None  # prompt, agent and tool hooks can act in ways text does not show
    online, unknown = _shell(data.get("command", ""))
    for script in data.get("scripts", []):
        code = _without_comments(script[:200_000])
        online = online or bool(_NETWORK_TEXT.search(code)) or _remote_url(code)
    if online:
        return True
    # A script with nothing recognised in it may still go online some other way.
    if unknown or data.get("scripts") or data.get("unread_script"):
        return None
    return False


def rule_internet_hook(item, env):
    if item.kind == "hook" and hook_contacts_internet(item.data):
        yield Finding(
            6, MEDIUM, item.name, item.location,
            "This runs automatically and can send information off your computer.",
            "Remove the hook unless you know what it sends and where.",
            "Hook may contact the internet.",
        )


# Rule 7 ----------------------------------------------------------------------

_ALL_SITES = re.compile(r"^(<all_urls>|(\*|https?|http\*)://\*(\.[a-z]{2,6})?(:(\*|\d{1,5}))?/.*)$", re.I)


def _all_sites(patterns):
    return any(_ALL_SITES.match(str(p)[:500]) for p in patterns)


def rule_all_sites(item, env):
    if item.kind != "browser_extension":
        return
    data = item.data
    granted = _all_sites(data.get("granted_sites", []))
    # "withheld": the person has limited which sites it may use.
    if granted or (_all_sites(data.get("sites", [])) and not data.get("withheld")):
        severity, detail = MEDIUM, "Can read and change data on all websites."
    elif "debugger" in data.get("permissions", []):
        severity, detail = MEDIUM, "Can control the browser, including every web page."
    elif _all_sites(data.get("optional_sites", [])):
        severity, detail = LOW, "May ask later to read and change data on all websites."
    else:
        return
    yield Finding(
        7, severity, item.name, item.location,
        "It can see what you type and read on any page, including work systems and banking.",
        "Remove the extension if you do not need it, or limit it to specific sites in the browser.",
        detail,
    )


RULES = (
    rule_broad_access, rule_unpinned, rule_plain_secret, rule_no_https,
    rule_permissions, rule_internet_hook, rule_all_sites,
)

_APPS = {"claude_desktop": "Claude desktop", "claude_code": "Claude Code"}


def label(item):
    """Say what the thing is and which app it belongs to."""
    app = _APPS.get(item.source)
    if item.kind == "mcp_server":
        return f"MCP server '{item.name}' ({app})"
    if item.kind == "hook":
        return f"{item.name} (Claude Code)"
    return item.name  # extension names already say the browser


def sort(findings):
    order = {HIGH: 0, MEDIUM: 1, LOW: 2}
    findings.sort(key=lambda f: (order[f.severity], f.rule, f.item, f.location))


def apply(result, env):
    for item in result.items:
        for rule in RULES:
            for finding in rule(item, env):
                finding.item = label(item)
                finding.item_id = item.id
                result.findings.append(finding)
        if item.kind == "mcp_server" and item.data.get("command") and any(
            commands.program(words[0]) in ("docker", "podman", "docker-compose") and "compose" in " ".join(words[:3])
            for words in command_lines(item.data["command"], item.data["args"])
        ):
            result.skip(f"{label(item)} in {item.location}", "which programs Docker Compose starts is set in another file")
        if item.kind == "hook" and hook_contacts_internet(item.data) is None:
            result.skip(f"{item.name} in {item.location}", "could not tell whether this hook contacts the internet")
    sort(result.findings)
