"""Desktop notifications, one per item.

Only fixed system programs are started, by full path. Text that came from
files is passed as data, never as part of a script.
"""

import os
import subprocess

from .report import card_key

TITLE = "AI Setup Check"

# .NET NotifyIcon: needs no registration and no administrator rights.
_WINDOWS_SCRIPT = (
    "Add-Type -AssemblyName System.Windows.Forms,System.Drawing;"
    "$n=New-Object System.Windows.Forms.NotifyIcon;"
    "$n.Icon=[System.Drawing.SystemIcons]::Warning;$n.Visible=$true;"
    "$n.ShowBalloonTip(10000,$env:AISC_TITLE,$env:AISC_BODY,[System.Windows.Forms.ToolTipIcon]::Warning);"
    "Start-Sleep -Seconds 8;$n.Dispose()"
)


def _short(text, limit=250):
    text = " ".join(str(text).split())
    return text if len(text) <= limit else text[: limit - 3] + "..."


def command(platform, body):
    """Return (program and arguments, extra environment) for one notification."""
    body = _short(body)
    if platform == "windows":
        root = os.environ.get("SystemRoot", r"C:\Windows")
        powershell = os.path.join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
        return (
            [powershell, "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", _WINDOWS_SCRIPT],
            {"AISC_TITLE": TITLE, "AISC_BODY": body},
        )
    return (
        [
            "/usr/bin/osascript", "-e", "on run argv",
            "-e", "display notification (item 2 of argv) with title (item 1 of argv)",
            "-e", "end run", TITLE, body,
        ],
        {},
    )


def send(platform, body):
    """Show one notification. Returns True if the system accepted it."""
    arguments, extra = command(platform, body)
    try:
        done = subprocess.run(
            arguments, env={**os.environ, **extra}, capture_output=True, timeout=60,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, ValueError, subprocess.SubprocessError):
        return False
    return done.returncode == 0


def messages(result):
    """[(text, ids of the findings it announces)] for one check."""
    fresh = [f for f in result.findings if f.id in result.fresh]
    items = {item.id: item for item in result.items}
    parts = len(result.new_gaps)
    unchecked = f"{parts} part{'s' if parts != 1 else ''} of your settings could not be checked"
    if result.first_check:
        # One summary instead of a pile of pop-ups for what was already there.
        if not fresh and not parts:
            return []
        count = len({(card_key(f, items), f.rule, f.severity, f.detail) for f in fresh})
        said = [f"{count} thing{'s' if count != 1 else ''} to look at"] if count else []
        said += [unchecked] if parts else []
        return [(f"First check: {', and '.join(said)}. Open AI Setup Check.",
                 [f.id for f in fresh] + result.new_gaps)]
    groups = {}
    for finding in fresh:
        groups.setdefault(card_key(finding, items), []).append(finding)
    out = []
    for found in groups.values():
        first = found[0]
        name = first.item
        if len({f.item_id for f in found}) > 1:  # one extension, several places
            item = items[first.item_id]
            name = item.name.rsplit(f" ({item.source.title()}, ", 1)[0]
        things = {(f.rule, f.severity, f.detail) for f in found}
        detail = first.detail if len(things) == 1 else f"{len(things)} things to check."
        out.append((result.scrubber.clean(f"{name}: {detail}"), [f.id for f in found]))
    if parts:
        out.append((f"{unchecked[0].upper()}{unchecked[1:]}. Open AI Setup Check.", result.new_gaps))
    return out
