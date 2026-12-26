"""Where things live on this computer. Tests build a fake one."""

import os
import sys
from dataclasses import dataclass, field


def _read_registry():
    """Claude Code managed settings stored in the Windows registry."""
    import winreg

    found = []
    for label, hive in (("HKLM", winreg.HKEY_LOCAL_MACHINE), ("HKCU", winreg.HKEY_CURRENT_USER)):
        try:
            with winreg.OpenKey(hive, r"SOFTWARE\Policies\ClaudeCode") as key:
                value, _ = winreg.QueryValueEx(key, "Settings")
        except FileNotFoundError:
            continue
        except OSError:
            found.append((label, None))
            continue
        found.append((label, value))
    return found


@dataclass
class Env:
    platform: str  # "windows" or "macos"
    home: str
    appdata: str = ""
    localappdata: str = ""
    managed_dir: str = ""  # Claude Code file-based managed settings
    plist_dir: str = ""
    claude_config_dir: str = ""
    plugin_dir: str = ""  # CLAUDE_CODE_PLUGIN_CACHE_DIR
    registry: object = field(default=lambda: [])

    @classmethod
    def detect(cls):
        home = os.path.expanduser("~")
        config_dir = os.environ.get("CLAUDE_CONFIG_DIR", "")
        plugin_dir = os.environ.get("CLAUDE_CODE_PLUGIN_CACHE_DIR", "")
        if sys.platform == "win32":
            program_files = os.environ.get("ProgramW6432") or os.environ.get("ProgramFiles", r"C:\Program Files")
            return cls(
                "windows",
                home,
                appdata=os.environ.get("APPDATA") or os.path.join(home, "AppData", "Roaming"),
                localappdata=os.environ.get("LOCALAPPDATA") or os.path.join(home, "AppData", "Local"),
                managed_dir=os.path.join(program_files, "ClaudeCode"),
                claude_config_dir=config_dir,
                plugin_dir=plugin_dir,
                registry=_read_registry,
            )
        if sys.platform == "darwin":
            return cls(
                "macos",
                home,
                managed_dir="/Library/Application Support/ClaudeCode",
                plist_dir="/Library/Managed Preferences",
                claude_config_dir=config_dir,
                plugin_dir=plugin_dir,
            )
        raise SystemExit("AI Setup Check runs on Windows and macOS only.")
