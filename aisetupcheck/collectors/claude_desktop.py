"""Claude desktop: local MCP servers.

Config paths: modelcontextprotocol.io, "Connect to local MCP servers".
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


def collect(env, result):
    folder = app_dir(env)
    path = os.path.join(folder, "claude_desktop_config.json")
    data = safe.read_json(path, result)
    if data is not None:
        add_servers(result, "claude_desktop", path, data.get("mcpServers"))
    installed = safe.is_dir(folder, result)
    if env.platform == "windows":
        packages = os.path.join(env.localappdata, "Packages")
        for name in safe.listdir(packages, result):
            if "claude" in name.lower():
                installed = True
                result.skip(os.path.join(packages, name), "Microsoft Store style install; its settings are not read yet", important=True)
    if installed:
        result.skip("Claude desktop extensions", "their install folder and settings are not yet confirmed", important=True)
