"""Fixed rules 1-7. Rule 8 (new or changed) is in tracker.py."""

import ntpath
import posixpath
import re

from . import commands
from .model import HIGH, LOW, MEDIUM, Finding

_HOME_TOKEN = re.compile(r"^(~|\$HOME|\$\{HOME\}|%USERPROFILE%|\$\{USERPROFILE\}|\$env:USERPROFILE)(?=$|[\\/])", re.I)
_PINNED = re.compile(r"^v?\d+\.\d+(\.\d+)?([\-+.][0-9A-Za-z.\-+]+)?$")
_COMMIT = re.compile(r"[@#][0-9a-f]{40}($|#)")
_SHELLS = {"sh", "bash", "zsh", "cmd", "powershell", "pwsh"}
_DOCKER_VALUE_FLAGS = {
    "-e", "--env", "--env-file", "-v", "--volume", "--mount", "-p", "--publish", "--name", "--network",
    "-w", "--workdir", "-u", "--user", "--entrypoint", "--platform", "-l", "--label", "-m", "--memory",
    "--cpus", "-h", "--hostname", "--add-host", "--cap-add", "--cap-drop", "--security-opt", "--pull",
    "--restart", "--tmpfs", "--shm-size", "--gpus", "--device", "--dns", "--ipc", "--pid",
}
_INTERPRETERS = (
    r"python[0-9.]*|py|node|bash|sh|zsh|fish|pwsh|powershell|cmd|perl|ruby|php|deno|bun|ssh|sudo|eval|env"
    r"|xargs|npx|uvx|osascript"
)
_BROAD_SHELL = re.compile(rf"^({_INTERPRETERS})(\.exe)?(\s+(-c|-e|/c|-Command))?(\s*\*+|:\*+)$", re.I)
_NETWORK = re.compile(
    r"(?<![\w\-.])(curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|Start-BitsTransfer|ncat|nc|scp|sftp|ssh"
    r"|ftp|telnet|npx|uvx|bunx)(?![\w\-.=])"
    r"|\bgit\s+(push|pull|fetch|clone)\b|\b(npm|pnpm|yarn|pip3?|uv)\s+(install|add|i)\b"
    r"|\brsync\b[^\n]*\w:|Net\.WebClient|/dev/(tcp|udp)/|\brequests\.(get|post|put|patch|delete|request)\b"
    r"|\burllib\.request\b|\bhttp\.client\b|\bfetch\(\s*[\"'`]|\baxios\b|require\(\s*[\"']https?[\"']\)",
    re.I,
)
_OFFLINE = {
    "echo", "printf", "cat", "grep", "sed", "awk", "jq", "test", "[", "true", "false", "date", "basename",
    "dirname", "tr", "cut", "head", "tail", "wc", "mkdir", "touch", "rm", "cp", "mv", "ls", "pwd", "exit",
    "read", "tee", "sort", "uniq", "cd", "say", "afplay", "exit;", ":",
}
_ALL_SITES = re.compile(r"^(<all_urls>|(\*|https?|http\*)://\*(:\*)?/.*)$")


# Rule 1 ----------------------------------------------------------------------

def broad_path(value, env):
    """Return how broad a path is ('home folder', 'whole drive'), or None."""
    windows = env.platform == "windows" or bool(re.match(r"[A-Za-z]:", env.home))
    path = ntpath if windows else posixpath
    text = str(value).strip().strip("\"'")
    if text.startswith("-") and "=" in text:
        text = text.split("=", 1)[1]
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


def rule_broad_access(item, env):
    data = item.data
    if item.kind != "mcp_server" or not data.get("command"):
        return
    for value in data["args"] + list(data["env"].values()):
        reach = broad_path(value, env)
        if reach:
            yield Finding(
                1, HIGH, item.name, item.location,
                "This AI tool is set up to reach far more of your files than a task normally needs.",
                "Change the setting to one folder that holds only the files the tool needs.",
                f"Given access to the {reach}.",
            )
            return


# Rule 2 ----------------------------------------------------------------------

def _unwrap(command, args):
    """Look through 'cmd /c ...', 'bash -c "..."' and 'env X=1 ...'."""
    words = [str(command)] + list(args)
    for _ in range(4):
        name = commands.program(words[0])
        if name == "env":
            words = words[1:]
            while words and ("=" in words[0] or words[0].startswith("-")):
                words = words[1:]
        elif name in _SHELLS:
            flag = next((i for i, w in enumerate(words[1:], 1) if w.lower() in ("-c", "-lc", "/c", "/k", "-command")), None)
            if flag is None:
                break
            rest = words[flag + 1:]
            words = commands.split(rest[0]) if len(rest) == 1 else rest
        else:
            break
        if not words:
            return [""]
    return words


def _positional(args, value_flags=()):
    skip = False
    for index, arg in enumerate(args):
        if skip:
            skip = False
        elif arg in value_flags:
            skip = True
        elif not arg.startswith("-"):
            return index, arg
    return None, None


def _is_local(spec):
    return spec.startswith((".", "/", "~", "file:")) or bool(re.match(r"[A-Za-z]:[\\/]", spec))


def _npm_pinned(spec):
    if _is_local(spec):
        return True
    if "://" in spec or spec.startswith(("git+", "github:")):
        return bool(_COMMIT.search(spec))
    _, at, version = spec[1:].rpartition("@")
    return bool(at) and bool(_PINNED.match(version))


def _python_pinned(spec):
    if _is_local(spec):
        return True
    if "://" in spec:
        return bool(_COMMIT.search(spec))
    match = re.search(r"(==|@)\s*([^,;\s]+)$", spec)
    return bool(match) and bool(_PINNED.match(match.group(2)))


def _flag_values(args, flags):
    for index, arg in enumerate(args):
        name, eq, value = arg.partition("=")
        if name in flags:
            if eq:
                yield value
            elif index + 1 < len(args):
                yield args[index + 1]


def unpinned_download(command, args):
    """Return the launcher name if the command fetches unpinned code, else None."""
    joined = " ".join([str(command)] + list(args))
    if re.search(r"\b(curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n]*\|\s*(sudo\s+)?(sh|bash|zsh|iex|python3?)\b", joined, re.I):
        return "a downloaded script"
    words = _unwrap(command, args)
    name, rest = commands.program(words[0]), words[1:]
    if name in ("npm", "pnpm", "yarn") and rest[:1] in (["exec"], ["dlx"], ["x"]):
        name, rest = "npx", rest[1:]
    elif name == "uv" and rest[:2] == ["tool", "run"]:
        name, rest = "uvx", rest[2:]
    elif name == "pipx" and rest[:1] == ["run"]:
        name, rest = "pipx run", rest[1:]

    if name in ("npx", "bunx"):
        specs = list(_flag_values(rest, ("-p", "--package")))
        if not specs:
            specs = [_positional(rest, ("-c", "--call"))[1]]
        return name if any(s and not _npm_pinned(s) for s in specs) else None
    if name in ("uvx", "pipx run"):
        specs = list(_flag_values(rest, ("--from", "--spec"))) or [
            _positional(rest, ("--with", "--python", "-p", "--index-url", "--index"))[1]
        ]
        specs += list(_flag_values(rest, ("--with",)))
        return name if any(s and not _python_pinned(s) for s in specs) else None
    if name in ("docker", "podman") and "run" in rest:
        image = _positional(rest[rest.index("run") + 1:], _DOCKER_VALUE_FLAGS)[1]
        if image and "@sha256:" not in image:
            tail = image.rsplit("/", 1)[-1]
            tag = tail.partition(":")[2]
            if not tag or tag == "latest":
                return name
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

def rule_no_https(item, env):
    if item.kind != "mcp_server":
        return
    data = item.data
    values = [data.get("url") or ""] + data.get("args", []) + list(data.get("env", {}).values())
    for value in values:
        for url in commands.urls(value):
            if url.lower().startswith(("http://", "ws://")) and not commands.is_local_url(url):
                yield Finding(
                    4, HIGH, item.name, item.location,
                    "Data sent to this server can be read or altered on the way.",
                    "Use the server's https:// address, or remove the server.",
                    "Connects without HTTPS.",
                )
                return


# Rule 5 ----------------------------------------------------------------------

def broad_shell_rule(rule):
    """Describe an allow rule that lets almost any command run, else None."""
    match = re.fullmatch(r"\s*(Bash|PowerShell)\s*(?:\((.*)\))?\s*", str(rule), re.S)
    if not match:
        return None
    tool, spec = match.group(1), (match.group(2) or "").strip()
    if spec in ("", "*", "**", ":*"):
        return f"{tool}: every command"
    broad = _BROAD_SHELL.match(spec)
    return f"{tool}: any '{broad.group(1).lower()}' command" if broad else None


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
    if any(str(rule).strip() in ("Bash", "Bash(*)") for rule in data.get("deny", [])):
        return
    broad = sorted({found for found in map(broad_shell_rule, data.get("allow", [])) if found})
    if broad:
        yield Finding(
            5, HIGH, item.name, item.location,
            "Claude Code can run powerful commands without asking you first.",
            "Remove these allow rules and approve commands as they come up.",
            "Allowed without asking: " + "; ".join(broad),
            variant="allow",
        )


# Rule 6 ----------------------------------------------------------------------

def hook_contacts_internet(data):
    """True or False, or None when it cannot be told from the text."""
    if data.get("type") == "http":
        return not commands.is_local_url(data.get("url", ""))
    if data.get("type") != "command":
        return False
    texts = [data.get("command", "")] + data.get("scripts", [])
    for text in texts:
        if _NETWORK.search(text) or any(not commands.is_local_url(u) for u in commands.urls(text)):
            return True
    command = data.get("command", "")
    if re.search(r"-(e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}|base64\s+(-d|--decode)", command, re.I):
        return None
    if data.get("scripts") and not data.get("unread_script"):
        return False
    words = commands.split(command)
    starts = [w for i, w in enumerate(words) if i == 0 or words[i - 1] in (";", "&&", "||", "|", "&")]
    if starts and all(commands.program(w) in _OFFLINE for w in starts) and "$(" not in command and "`" not in command:
        return False
    return None


def rule_internet_hook(item, env):
    if item.kind == "hook" and hook_contacts_internet(item.data):
        yield Finding(
            6, MEDIUM, item.name, item.location,
            "This runs automatically and can send information off your computer.",
            "Remove the hook unless you know what it sends and where.",
            "Hook contacts the internet.",
        )


# Rule 7 ----------------------------------------------------------------------

def rule_all_sites(item, env):
    if item.kind != "browser_extension":
        return
    for key, severity, detail in (
        ("sites", MEDIUM, "Can read and change data on all websites."),
        ("optional_sites", LOW, "May ask later to read and change data on all websites."),
    ):
        if any(_ALL_SITES.match(str(pattern)) for pattern in item.data.get(key, [])):
            yield Finding(
                7, severity, item.name, item.location,
                "It can see what you type and read on any page, including work systems and banking.",
                "Remove the extension if you do not need it, or limit it to specific sites in the browser.",
                detail,
            )
            return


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
        if item.kind == "hook" and hook_contacts_internet(item.data) is None:
            result.skip(f"{item.name} in {item.location}", "could not tell whether this hook contacts the internet")
    sort(result.findings)
