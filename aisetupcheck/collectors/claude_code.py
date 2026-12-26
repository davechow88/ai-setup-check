"""Claude Code: settings, MCP servers, hooks, plugins and permission rules.

Locations follow code.claude.com/docs (settings, mcp, hooks, permissions,
plugins reference, claude directory).
"""

import contextlib
import glob
import hashlib
import json
import os
import plistlib
import re
import stat

from .. import commands, safe
from ..model import Item
from ..safe import want_dict, want_list
from ..secrets import digest, safe_setting_name
from .servers import add_servers

SOURCE = "claude_code"
_SCRIPT = re.compile(r"\.(sh|bash|zsh|py|js|mjs|cjs|ts|ps1|bat|cmd|rb|pl)$", re.I)
_MAX_SCRIPT = 200_000
_MAX_FILES = 3000
_MAX_SCRIPT_TOTAL = 2_000_000
# Settings whose value is a command that Claude Code runs by itself.
_HELPERS = (
    "apiKeyHelper", "otelHeadersHelper", "customHeadersHelper", "statusLine", "fileSuggestion",
    "awsAuthRefresh", "awsCredentialExport",
)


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
        if not safe.exists(path, self.result) or not self.first_visit(path):
            return
        data = safe.read_json(path, self.result)
        if data is not None:
            self.settings(data, path, scope, project)

    def settings(self, data, location, scope, project=None):
        scrub = self.result.scrubber
        location = str(location)

        secret_names = []
        for key, value in want_dict(data.get("env"), self.result, f"env in {location}").items():
            if scrub.pair(key, value)[1]:
                secret_names.append(f"env.{safe_setting_name(key)}")
        for key in _HELPERS:
            value = data.get(key)
            if isinstance(value, dict):
                value = value.get("command")
            if not value:
                continue
            if scrub.text(value)[1]:
                secret_names.append(key)
            self.result.skip(f"{key} in {location}", "this command runs automatically and what it does is not checked")
        stack = [("", data.get("pluginConfigs"))]
        for _ in range(2000):
            if not stack:
                break
            key, node = stack.pop()
            if isinstance(node, dict):
                stack.extend(node.items())
            elif isinstance(node, list):
                stack.extend((key, entry) for entry in safe.capped(node, self.result, f"pluginConfigs in {location}"))
            elif isinstance(node, str):
                value = safe.shortened(node, self.result, f"pluginConfigs in {location}")
                if scrub.pair(key, value)[1]:
                    secret_names.append(f"pluginConfigs.{safe_setting_name(key)}")
        if stack:
            self.result.too_large(f"pluginConfigs in {location}")
        if scope == "managed":
            add_servers(self.result, SOURCE, location, data.get("managedMcpServers"))
        if secret_names:
            self.result.add(Item("env", SOURCE, location, "Claude Code settings", {"secret_settings": secret_names}))

        permissions = want_dict(data.get("permissions"), self.result, f"permissions in {location}")
        if permissions:
            rules, rule_secrets = {}, []
            for key in ("allow", "deny", "ask"):
                rules[key] = []
                what = f"permissions.{key} in {location}"
                entries = want_list(permissions.get(key), self.result, what)
                for rule in safe.capped(entries, self.result, what, 2000):
                    safe_rule, found = scrub.text(safe.shortened(rule, self.result, what, 2000))
                    rules[key].append(safe_rule)
                    if found:
                        rule_secrets.append(f"permissions.{key}")
            self.result.add(Item("permissions", SOURCE, location, "Claude Code permissions", {
                "scope": scope,
                "default_mode": scrub.local(permissions.get("defaultMode") or ""),
                "secret_settings": rule_secrets,
                **rules,
            }))

        self.hooks(data.get("hooks"), location, project)

    # Hooks -------------------------------------------------------------------

    script_cache = None
    script_budget = _MAX_SCRIPT_TOTAL

    def hooks(self, hooks, location, project=None, plugin_root=None, key_location=""):
        if hooks is None:
            return
        what = f"hooks in {location}"
        scrub = self.result.scrubber
        for event, groups in want_dict(hooks, self.result, what).items():
            number = 0
            for group in safe.capped(want_list(groups, self.result, what), self.result, what):
                group = want_dict(group, self.result, what)
                for handler in safe.capped(want_list(group.get("hooks"), self.result, what), self.result, what):
                    handler = want_dict(handler, self.result, what)
                    number += 1
                    kind = handler.get("type")
                    if not isinstance(kind, str):
                        self.result.skip(what, "unexpected format", failed=True)
                        continue
                    matcher = group.get("matcher") or "*"
                    name = scrub.local(f"{event} hook {number} ({matcher})").replace("\n", " ")
                    # What the hook does, apart from the script files it names.
                    other = {k: v for k, v in handler.items() if k not in ("command", "args", "url", "headers")}
                    data = {"type": kind, "secret_settings": [], "settings": scrub.local(json.dumps(other, sort_keys=True))}
                    if kind == "command":
                        args = want_list(handler.get("args"), self.result, what)
                        words = [str(handler.get("command", ""))] + [str(a) for a in args]
                        words = [safe.shortened(w, self.result, what) for w in safe.capped(words, self.result, what)]
                        command, found = scrub.text(safe.shortened(" ".join(words), self.result, what))
                        data["command"] = command
                        if found:
                            data["secret_settings"].append("hook command")
                        data["scripts"], data["unread_script"], stamps = self.scripts(
                            [str(handler.get("command", ""))] + [str(a) for a in args], project, plugin_root)
                    elif kind == "http":
                        headers = want_dict(handler.get("headers"), self.result, what)
                        data["headers"] = {scrub.local(k): scrub.pair(k, v)[0] for k, v in headers.items()}
                        data["url"], found = scrub.text(handler.get("url", ""))
                        if found:
                            data["secret_settings"].append("hook url")
                        for key, value in headers.items():
                            if scrub.pair(key, value)[1]:
                                data["secret_settings"].append(f"headers.{safe_setting_name(key)}")
                    data["digest"] = digest([matcher, handler, stamps if kind == "command" else []], scrub)
                    identity = data.get("command") or data.get("url") or data["settings"]
                    same = hashlib.sha256(identity.encode("utf-8", "replace")).hexdigest()[:16]
                    key = "|".join(("hook", str(key_location or location), str(event), str(matcher), same))
                    self.result.add(Item("hook", SOURCE, str(location), name, data, scrub.local(key)))

    def scripts(self, words, project, plugin_root):
        """Read local script files named in a hook command, as text only.

        Returns (texts, was any script unread, a fingerprint of each script).
        """
        tokens = commands.split(words[0]) + words[1:]
        texts, unread, stamps = [], False, []
        for token in tokens:
            if "://" in token or len(token) > 1000 or not _SCRIPT.search(token):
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
            if path not in self.script_cache:
                text, stamp = None, "not found"
                if path and self.script_budget > 0:
                    text, stamp = safe.read_script(path, self.result, _MAX_SCRIPT)
                elif path:
                    self.result.too_large(path, "too much script text, not read")
                if text is not None:
                    self.script_budget -= len(text)
                    stamp = digest(text, self.result.scrubber)
                    text = self.result.scrubber.local(text)
                self.script_cache[path] = (text, stamp)
            text, stamp = self.script_cache[path]
            stamps.append(stamp)
            if text is None:
                unread = True
            else:
                texts.append(text)
        return texts, unread, stamps

    def frontmatter_hooks(self, folder):
        """Hooks in skill and agent headers are YAML, which is not parsed."""
        if not safe.is_dir(folder, self.result):
            return
        root = glob.escape(folder)
        paths = glob.glob(os.path.join(root, "agents", "**", "*.md"), recursive=True)
        paths += glob.glob(os.path.join(root, "skills", "*", "SKILL.md"))
        for path in sorted(paths):
            text = safe.read_text(path, self.result)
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
        if not safe.exists(path, self.result):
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
        listing = ""
        for path in paths:
            if not safe.exists(path, self.result) or not self.first_visit(path):
                continue
            data = safe.read_json(path, self.result)
            if data is None:
                self.result.skip("Claude Code project folders", "the file that lists them could not be read")
                continue
            listing = path
            add_servers(self.result, SOURCE, path, data.get("mcpServers"))
            for folder, entry in want_dict(data.get("projects"), self.result, f"projects in {path}").items():
                folder = str(folder)
                servers = want_dict(entry, self.result, f"a project entry in {path}").get("mcpServers")
                add_servers(self.result, SOURCE, f"{path} (project {folder})", servers or None)
                projects[folder] = True
        self.result.projects = (listing or paths[0], list(projects))
        return projects

    def guarded(self, check, folder):
        try:
            check(folder)
        except Exception as error:  # one bad file must not hide the others
            self.result.skip(folder, f"check stopped early ({type(error).__name__})", failed=True)

    def project(self, folder):
        if safe.is_network_path(folder):
            self.result.skip(folder, "network location, not opened", failed=True)
            return
        if not os.path.isabs(folder) or not safe.is_dir(folder, self.result):
            self.result.skip(folder, "project folder on record was not found")
            return
        claude = os.path.join(folder, ".claude")
        self.settings_file(os.path.join(claude, "settings.json"), "project", folder)
        self.settings_file(os.path.join(claude, "settings.local.json"), "project-local", folder)
        path = os.path.join(folder, ".mcp.json")
        if safe.exists(path, self.result) and self.first_visit(path):
            data = safe.read_json(path, self.result)
            if data is not None:
                add_servers(self.result, SOURCE, path, data.get("mcpServers"))
        self.frontmatter_hooks(claude)
        self.skill_plugins(os.path.join(claude, "skills"))

    def skill_plugins(self, folder):
        """A skills folder with a plugin manifest is loaded as a plugin."""
        for name in safe.listdir(folder, self.result):
            root = os.path.join(folder, name)
            manifest = os.path.join(root, ".claude-plugin", "plugin.json")
            if safe.is_dir(root, self.result) and safe.exists(manifest, self.result) and self.first_visit(root):
                self.guarded(self.plugin, root)

    # Plugins -----------------------------------------------------------------

    def plugin_roots(self):
        """Folders of installed plugins.

        The record's format is not documented, so take any folder it names that
        is inside the plugins folder or is laid out like a plugin.
        """
        plugins = self.env.plugin_dir or os.path.join(self.config_dir, "plugins")
        roots = []
        record = os.path.join(plugins, "installed_plugins.json")
        data = safe.read_json(record, self.result)
        if data is not None:
            inside = os.path.normcase(os.path.realpath(plugins)) + os.sep

            def looks_like_plugin(folder):
                return os.path.normcase(os.path.realpath(folder)).startswith(inside) or any(
                    safe.exists(os.path.join(folder, part), self.result)
                    for part in (".claude-plugin", ".mcp.json", os.path.join("hooks", "hooks.json"))
                )

            def folders(value):
                found, stack = [], [value]
                while stack:
                    value = stack.pop()
                    if isinstance(value, dict):
                        stack.extend(value.values())
                    elif isinstance(value, list):
                        stack.extend(value)
                    elif isinstance(value, str) and os.path.isabs(value) and safe.is_dir(value, self.result):
                        if looks_like_plugin(value):
                            found.append(value)
                return found

            entries = data.get("plugins")
            if isinstance(entries, dict):
                for name, entry in entries.items():
                    found = folders(entry)
                    roots += found
                    if not found:
                        self.result.skip(
                            f"plugin {self.result.scrubber.local(name)}", "its folder could not be identified")
            else:
                roots += folders(data)
                if entries and not roots:
                    self.result.skip(record, "no plugin folders could be identified from this file")
        synced = os.path.join(plugins, "synced")
        for account in safe.listdir(synced, self.result):
            account_dir = os.path.join(synced, account)
            if safe.is_dir(account_dir, self.result):
                for name in safe.listdir(account_dir, self.result):
                    if safe.is_dir(os.path.join(account_dir, name), self.result):
                        roots.append(os.path.join(account_dir, name))
        return sorted(set(roots))

    def plugin(self, root):
        scrub = self.result.scrubber
        manifest_path = os.path.join(root, ".claude-plugin", "plugin.json")
        manifest = safe.read_json(manifest_path, self.result) or {}
        name = scrub.local(manifest.get("name") or os.path.basename(root)).replace("\n", " ")
        data = {"version": scrub.local(manifest.get("version", "")), "files": self.folder_digest(root, name)}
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
                if safe.is_network_path(entry) or safe.is_network_path(path):
                    self.result.skip(f"{key} of plugin {name}", "network location, not opened")
                    continue
                if not os.path.realpath(path).startswith(os.path.realpath(root) + os.sep):
                    self.result.skip(f"{key} of plugin {name}", "points outside the plugin folder")
                    continue
                if safe.exists(path, self.result) and self.first_visit(path):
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
                        self.result.too_large(f"files of plugin {name}", "too many to watch all of them for changes")
                        return digest.hexdigest()
                    digest.update(os.path.relpath(path, root).encode("utf-8", "replace") + b"\0")
                    if stat.S_ISREG(info.st_mode):
                        with open(path, "rb") as handle:
                            digest.update(hashlib.sha256(handle.read(safe.MAX_BYTES)).digest())
                except OSError as error:
                    with contextlib.suppress(OSError):
                        info = os.lstat(path)
                        digest.update(f"unreadable {info.st_size} {info.st_mtime_ns}".encode())
                    self.result.skip(path, f"could not read ({type(error).__name__})")
        return digest.hexdigest()


def collect(env, result):
    collector = _Collector(env, result)
    collector.script_cache = {}
    collector.managed()
    collector.settings_file(os.path.join(collector.config_dir, "settings.json"), "user")
    collector.frontmatter_hooks(collector.config_dir)
    collector.skill_plugins(os.path.join(collector.config_dir, "skills"))
    for folder in collector.global_config():
        collector.guarded(collector.project, folder)
    for root in collector.plugin_roots():
        collector.guarded(collector.plugin, root)
