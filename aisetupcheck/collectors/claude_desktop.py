"""Claude desktop: local MCP servers.

Config paths: modelcontextprotocol.io, "Connect to local MCP servers". A packaged
Windows install instead keeps it under %LOCALAPPDATA%\\Claude-Data, as seen on a
test computer (December 2026); this is not documented.
The install folder for desktop extensions is not documented, so it is
reported as not checked until confirmed on test computers.
"""

import os

from .. import safe
from .servers import add_servers


def app_dir(env):
    if env.platform == "windows":
        return os.path.join(env.appdata, "Claude")
    return os.path.join(env.home, "Library", "Application Support", "Claude")


def _read_config(folder, result):
    """Read the server list in one data folder. True if there was one."""
    path = os.path.join(folder, "claude_desktop_config.json")
    if not safe.exists(path, result):
        return False
    data = safe.read_json(path, result)
    if data is not None:
        add_servers(result, "claude_desktop", path, data.get("mcpServers"))
    return True


def collect(env, result):
    folder = app_dir(env)
    _read_config(folder, result)
    installed = safe.is_dir(folder, result)
    if env.platform == "windows":
        moved = False
        data_root = os.path.join(env.localappdata, "Claude-Data")
        for name in safe.listdir(data_root, result):
            data_folder = os.path.join(data_root, name)
            if "claude" in name.lower() and safe.is_dir(data_folder, result):
                installed = True
                moved = _read_config(data_folder, result) or moved
        packages = os.path.join(env.localappdata, "Packages")
        for name in safe.listdir(packages, result):
            if "claude" in name.lower():
                installed = True
                if not moved:
                    result.skip(
                        os.path.join(packages, name),
                        "Microsoft Store style install; its settings were not found", important=True)
    if installed:
        result.skip("Claude desktop extensions", "their install folder and settings are not yet confirmed", important=True)
