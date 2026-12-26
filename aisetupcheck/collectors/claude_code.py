"""Claude Code: settings, MCP servers, hooks, plugins and permission rules.

Locations follow code.claude.com/docs (settings, mcp, hooks, permissions,
plugins reference, claude directory).
"""

import glob
import hashlib
import json
import os
import plistlib
import re
import stat

from .. import commands, safe
from ..model import Item
from ..safe import as_dict, as_list
from .servers import add_servers

SOURCE = "claude_code"
_SCRIPT = re.compile(r"\.(sh|bash|zsh|py|js|mjs|cjs|ts|ps1|bat|cmd|rb|pl)$", re.I)
_MAX_SCRIPT = 1024 * 1024
_MAX_FILES = 3000


class _Collector:
    def __init__(self, env, result):
        self.env = env
        self.result = result
        self.seen = set()
        self.config_dir = env.claude_config_dir or os.path.join(env.home, ".claude")

    def first_visit(self, path):
        real = os.path.normcase(os.path.realpath(path))
        if real in self.seen:
            return False
        self.seen.add(real)
        return True

    # Settings files ----------------------------------------------------------

    def settings_file(self, path, scope, project=None):
        if not safe.exists(path) or not self.first_visit(path):
            return
        data = safe.read_json(path, self.result)
        if data is not None:
            self.settings(data, path, scope, project)

    def settings(self, data, location, scope, project=None):
        scrub = self.result.scrubber
        location = str(location)

        secret_names = []
        for key, value in as_dict(data.get("env")).items():
            if scrub.pair(key, value)[1]:
                secret_names.append(scrub.clean(f"env.{key}"))
        if secret_names:
            self.result.add(Item("env", SOURCE, location, "Claude Code settings", {"secret_settings": secret_names}))

        permissions = as_dict(data.get("permissions"))
        if permissions:
            rules, rule_secrets = {}, []
            for key in ("allow", "deny", "ask"):
                rules[key] = []
                for rule in as_list(permissions.get(key)):
                    safe_rule, found = scrub.text(rule)
                    rules[key].append(safe_rule)
                    if found:
                        rule_secrets.append(f"permissions.{key}")
            self.result.add(Item("permissions", SOURCE, location, "Claude Code permissions", {
                "scope": scope,
                "default_mode": permissions.get("defaultMode"),
                "secret_settings": rule_secrets,
                **rules,
            }))

        self.hooks(data.get("hooks"), location, project)

    # Hooks -------------------------------------------------------------------

    def hooks(self, hooks, location, project=None, plugin_root=None, key_location=""):
        if hooks is None:
            return
        if not isinstance(hooks, dict):
            self.result.skip(location, "hooks have an unexpected format")
            return
        scrub = self.result.scrubber
        for event, groups in hooks.items():
            number = 0
            for group in as_list(groups):
                for handler in as_list(as_dict(group).get("hooks")):
                    handler = as_dict(handler)
                    number += 1
                    kind = handler.get("type")
                    matcher = as_dict(group).get("matcher") or "*"
                    name = scrub.clean(f"{event} hook {number} ({matcher})")
                    # What the hook does, apart from the script files it names.
                    other = {k: v for k, v in handler.items() if k not in ("command", "args", "url", "headers")}
                    data = {"type": kind, "secret_settings": [], "settings": scrub.text(json.dumps(other, sort_keys=True))[0]}
                    if kind == "command":
                        words = [str(handler.get("command", ""))] + [str(a) for a in as_list(handler.get("args"))]
                        command, found = scrub.text(" ".join(words))
                        data["command"] = command
                        if found:
                            data["secret_settings"].append("hook command")
                        data["scripts"], data["unread_script"] = self.scripts(words, project, plugin_root)
                    elif kind == "http":
                        data["headers"] = {
                            str(k): scrub.pair(k, v)[0] for k, v in as_dict(handler.get("headers")).items()
                        }
                        data["url"], found = scrub.text(handler.get("url", ""))
                        if found:
                            data["secret_settings"].append("hook url")
                        for key, value in as_dict(handler.get("headers")).items():
                            if scrub.pair(key, value)[1]:
                                data["secret_settings"].append(scrub.clean(f"headers.{key}"))
                    identity = data.get("command") or data.get("url") or data["settings"]
                    digest = hashlib.sha256(scrub.clean(identity).encode("utf-8", "replace")).hexdigest()[:16]
                    key = "|".join(("hook", str(key_location or location), str(event), str(matcher), digest))
                    self.result.add(Item("hook", SOURCE, str(location), name, data, scrub.clean(key)))

    def scripts(self, words, project, plugin_root):
        """Read local script files named in a hook command, as text only."""
        tokens = commands.split(words[0]) + words[1:] if len(words) > 1 else commands.split(words[0])
        texts, unread = [], False
        for token in tokens:
            if "://" in token or not _SCRIPT.search(token):
                continue
            path = token
            for names, value in ((("CLAUDE_PROJECT_DIR",), project), (("CLAUDE_PLUGIN_ROOT",), plugin_root), (("HOME", "USERPROFILE"), self.env.home)):
                for name in names:
                    if value:
                        for form in ("${%s}" % name, "$env:%s" % name, "$%s" % name, "%%%s%%" % name):
                            path = path.replace(form, value)
            if path.startswith("~"):
                path = self.env.home + path[1:]
            if not os.path.isabs(path):
                path = os.path.join(project, path) if project else ""
            text = safe.read_text(path, self.result, _MAX_SCRIPT) if path else None
            if text is None:
                unread = True
            else:
                texts.append(self.result.scrubber.text(text)[0])
        return texts, unread

    def frontmatter_hooks(self, folder):
        """Hooks in skill and agent headers are YAML, which is not parsed."""
        if not safe.is_dir(folder):
            return
        root = glob.escape(folder)
        paths = glob.glob(os.path.join(root, "agents", "**", "*.md"), recursive=True)
        paths += glob.glob(os.path.join(root, "skills", "*", "SKILL.md"))
        for path in sorted(paths):
            text = safe.read_text(path, self.result, _MAX_SCRIPT)
            if text and text.startswith("---"):
                header = text[3:].split("\n---", 1)[0]
                if re.search(r"^hooks\s*:", header, re.M):
                    self.result.skip(path, "hooks in a skill or agent header are not checked")

    # Managed settings --------------------------------------------------------

    def managed(self):
        env = self.env
        if env.managed_dir:
            self.settings_file(os.path.join(env.managed_dir, "managed-settings.json"), "managed")
            drop_ins = os.path.join(env.managed_dir, "managed-settings.d")
            for name in safe.listdir(drop_ins, self.result):
                if name.endswith(".json") and not name.startswith("."):
                    self.settings_file(os.path.join(drop_ins, name), "managed")
            path = os.path.join(env.managed_dir, "managed-mcp.json")
            data = safe.read_json(path, self.result)
            if data is not None:
                add_servers(self.result, SOURCE, path, data.get("mcpServers"))
        self.settings_file(os.path.join(self.config_dir, "remote-settings.json"), "managed")
        for hive, value in env.registry():
            where = rf"{hive}\SOFTWARE\Policies\ClaudeCode"
            if not isinstance(value, str):
                self.result.skip(where, "could not read registry value", failed=True)
                continue
            data = safe.parse_json(value, where, self.result)
            if data is not None:
                self.settings(data, where, "managed")
        if env.plist_dir:
            self.plist(os.path.join(env.plist_dir, "com.anthropic.claudecode.plist"))

    def plist(self, path):
        if not safe.exists(path):
            return
        try:
            if os.path.getsize(path) > _MAX_SCRIPT:
                raise ValueError
            with open(path, "rb") as handle:
                data = plistlib.load(handle)
        except Exception as error:  # plistlib raises many types on bad input
            self.result.skip(path, f"could not read ({type(error).__name__})", failed=True)
            return
        if isinstance(data, dict):
            self.settings(data, path, "managed")

    # Global file and projects ------------------------------------------------

    def global_config(self):
        paths = [os.path.join(self.env.home, ".claude.json")]
        if self.env.claude_config_dir:
            paths.append(os.path.join(self.env.claude_config_dir, ".claude.json"))
        projects = {}
        for path in paths:
            if not safe.exists(path) or not self.first_visit(path):
                continue
            data = safe.read_json(path, self.result)
            if data is None:
                self.result.skip("Claude Code project folders", "the file that lists them could not be read")
                continue
            add_servers(self.result, SOURCE, path, data.get("mcpServers"))
            for folder, entry in as_dict(data.get("projects")).items():
                folder = str(folder)
                servers = as_dict(entry).get("mcpServers")
                add_servers(self.result, SOURCE, f"{path} (project {folder})", servers or None)
                projects[folder] = True
        return projects

    def project(self, folder):
        if safe.is_network_path(folder):
            self.result.skip(folder, "network location, not opened")
            return
        if not os.path.isabs(folder) or not safe.is_dir(folder):
            self.result.skip(folder, "project folder on record was not found")
            return
        claude = os.path.join(folder, ".claude")
        self.settings_file(os.path.join(claude, "settings.json"), "project", folder)
        self.settings_file(os.path.join(claude, "settings.local.json"), "project-local", folder)
        path = os.path.join(folder, ".mcp.json")
        if safe.exists(path) and self.first_visit(path):
            data = safe.read_json(path, self.result)
            if data is not None:
                add_servers(self.result, SOURCE, path, data.get("mcpServers"))
        self.frontmatter_hooks(claude)

    # Plugins -----------------------------------------------------------------

    def plugin_roots(self):
        """Folders of installed plugins.

        The record's format is not documented, so take any path inside the
        plugins folder that it names, whatever its structure.
        """
        plugins = os.path.join(self.config_dir, "plugins")
        roots = []
        record = os.path.join(plugins, "installed_plugins.json")
        data = safe.read_json(record, self.result)
        if data is not None:
            inside = os.path.normcase(os.path.realpath(plugins)) + os.sep
            stack = [data]
            while stack:
                value = stack.pop()
                if isinstance(value, dict):
                    stack.extend(value.values())
                elif isinstance(value, list):
                    stack.extend(value)
                elif isinstance(value, str) and os.path.isabs(value) and safe.is_dir(value):
                    if os.path.normcase(os.path.realpath(value)).startswith(inside):
                        roots.append(value)
            if not roots and data.get("plugins"):
                self.result.skip(record, "no plugin folders could be identified from this file")
        synced = os.path.join(plugins, "synced")
        for account in safe.listdir(synced, self.result):
            account_dir = os.path.join(synced, account)
            if safe.is_dir(account_dir):
                for name in safe.listdir(account_dir, self.result):
                    if safe.is_dir(os.path.join(account_dir, name)):
                        roots.append(os.path.join(account_dir, name))
        return sorted(set(roots))

    def plugin(self, root):
        scrub = self.result.scrubber
        manifest_path = os.path.join(root, ".claude-plugin", "plugin.json")
        manifest = safe.read_json(manifest_path, self.result) or {}
        name = scrub.clean(manifest.get("name") or os.path.basename(root))
        data = {"version": scrub.clean(manifest.get("version", "")), "files": self.folder_digest(root, name)}
        self.result.add(Item("plugin", SOURCE, root, name, data, f"plugin|{name}"))

        for key, default in (("mcpServers", ".mcp.json"), ("hooks", os.path.join("hooks", "hooks.json"))):
            declared = manifest.get(key)
            entries = declared if isinstance(declared, list) else [declared]
            for entry in [os.path.join(".", default)] + [e for e in entries if e is not None]:
                if isinstance(entry, dict):
                    self.plugin_part(key, entry, manifest_path, root, name)
                    continue
                if not isinstance(entry, str) or "://" in entry or entry.endswith((".mcpb", ".dxt")):
                    self.result.skip(f"{key} of plugin {name}", "bundled or remote definition is not checked")
                    continue
                path = os.path.normpath(os.path.join(root, entry))
                if not os.path.realpath(path).startswith(os.path.realpath(root) + os.sep):
                    self.result.skip(f"{key} of plugin {name}", "points outside the plugin folder")
                    continue
                if safe.exists(path) and self.first_visit(path):
                    data = safe.read_json(path, self.result)
                    if data is not None:
                        self.plugin_part(key, data, path, root, name)
        self.frontmatter_hooks(root)

    def plugin_part(self, key, data, location, root, name):
        # The folder name can change with each version, so it is left out.
        stable = f"plugin:{name}/{os.path.relpath(location, root)}"
        if key == "hooks":
            self.hooks(data.get("hooks", data), location, plugin_root=root, key_location=stable)
            return
        add_servers(self.result, SOURCE, location, data.get("mcpServers", data), stable)

    def folder_digest(self, root, name):
        """One fingerprint for all of a plugin's files, to notice changes."""
        digest, files, total = hashlib.sha256(), 0, 0
        for folder, dirs, names in os.walk(root):
            dirs[:] = sorted(d for d in dirs if d not in (".git", ".in_use", "__pycache__"))
            for filename in sorted(names):
                path = os.path.join(folder, filename)
                if filename in (".in_use", ".DS_Store"):
                    continue
                try:
                    info = os.lstat(path)
                    files += 1
                    total += info.st_size
                    if files > _MAX_FILES or total > safe.MAX_BYTES:
                        self.result.skip(f"files of plugin {name}", "too many to watch all of them for changes")
                        return digest.hexdigest()
                    digest.update(os.path.relpath(path, root).encode("utf-8", "replace") + b"\0")
                    if stat.S_ISREG(info.st_mode):
                        with open(path, "rb") as handle:
                            digest.update(hashlib.sha256(handle.read(safe.MAX_BYTES)).digest())
                except OSError as error:
                    self.result.skip(path, f"could not read ({type(error).__name__})")
        return digest.hexdigest()


def collect(env, result):
    collector = _Collector(env, result)
    collector.managed()
    collector.settings_file(os.path.join(collector.config_dir, "settings.json"), "user")
    collector.frontmatter_hooks(collector.config_dir)
    for folder in collector.global_config():
        collector.project(folder)
    for root in collector.plugin_roots():
        collector.plugin(root)
