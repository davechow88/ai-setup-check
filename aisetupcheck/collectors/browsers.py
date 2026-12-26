"""Chrome and Edge: installed extensions in every profile.

User data folders: Chromium docs/user_data_dir.md and Microsoft's Edge
developer docs. Preference and location names: Chromium source.
"""

import os
import re

from .. import safe
from ..model import Item
from ..safe import as_dict, as_list

_UNPACKED = {4, 8}  # kUnpacked, kCommandLine
_BUILT_IN = {5, 10}  # kComponent, kExternalComponent


def user_data_dirs(env):
    if env.platform == "windows":
        return {
            "chrome": os.path.join(env.localappdata, "Google", "Chrome", "User Data"),
            "edge": os.path.join(env.localappdata, "Microsoft", "Edge", "User Data"),
        }
    support = os.path.join(env.home, "Library", "Application Support")
    return {
        "chrome": os.path.join(support, "Google", "Chrome"),
        "edge": os.path.join(support, "Microsoft Edge"),
    }


def profiles(root, result):
    names = set()
    state = safe.read_json(os.path.join(root, "Local State"), result) or {}
    names.update(as_dict(as_dict(state.get("profile")).get("info_cache")))
    for name in safe.listdir(root, result):
        if safe.exists(os.path.join(root, name, "Preferences")):
            names.add(name)
    # A profile name must be a plain folder name.
    return sorted(n for n in names if n not in (".", "..") and os.path.basename(n) == n and "\\" not in n)


def _version_key(name):
    return [int(part) for part in re.findall(r"\d+", name)]


def _display_name(manifest, folder, result):
    name = str(manifest.get("name") or "")
    match = re.fullmatch(r"__MSG_(.+)__", name)
    locale = str(manifest.get("default_locale") or "")
    if match and re.fullmatch(r"[A-Za-z0-9_\-]+", locale):
        messages = safe.read_json(os.path.join(folder, "_locales", locale, "messages.json"), result) or {}
        wanted = match.group(1).lower()
        for key, value in messages.items():
            if key.lower() == wanted:
                return str(as_dict(value).get("message") or name)
    return name


def add_extension(result, browser, profile, extension_id, folder):
    path = os.path.join(folder, "manifest.json")
    manifest = safe.read_json(path, result)
    if manifest is None:
        if not safe.exists(path):
            result.skip(folder, "extension has no manifest")
        return
    scripts = [m for s in as_list(manifest.get("content_scripts")) for m in as_list(as_dict(s).get("matches"))]
    clean = result.scrubber.clean
    name = clean(_display_name(manifest, folder, result) or extension_id)
    key = "|".join(("browser_extension", browser, clean(profile), clean(extension_id)))
    result.add(Item("browser_extension", browser, folder, f"{name} ({browser.title()}, {clean(profile)})", key=key, data={
        "extension_id": extension_id,
        "profile": profile,
        "version": clean(manifest.get("version", "")),
        "permissions": [clean(p) for p in as_list(manifest.get("permissions")) if isinstance(p, str)],
        "sites": [
            clean(p)
            for p in as_list(manifest.get("permissions")) + as_list(manifest.get("host_permissions")) + scripts
            if isinstance(p, str)
        ],
        "optional_sites": [
            clean(p)
            for p in as_list(manifest.get("optional_permissions")) + as_list(manifest.get("optional_host_permissions"))
            if isinstance(p, str)
        ],
    }))


def collect_profile(result, browser, profile, folder):
    records = {}
    for filename in ("Preferences", "Secure Preferences"):
        data = safe.read_json(os.path.join(folder, filename), result) or {}
        for key, value in as_dict(as_dict(data.get("extensions")).get("settings")).items():
            records.setdefault(key, {}).update(as_dict(value))

    built_in = {k for k, v in records.items() if v.get("location") in _BUILT_IN}
    found = set()
    extensions = os.path.join(folder, "Extensions")
    for extension_id in safe.listdir(extensions, result):
        base = os.path.join(extensions, extension_id)
        if extension_id in built_in or extension_id == "Temp" or not safe.is_dir(base):
            continue
        versions = [v for v in safe.listdir(base, result) if safe.is_dir(os.path.join(base, v))]
        if versions:
            found.add(extension_id)
            add_extension(result, browser, profile, extension_id, os.path.join(base, max(versions, key=_version_key)))

    for extension_id, record in records.items():
        path = record.get("path")
        if extension_id in found or record.get("location") not in _UNPACKED or not isinstance(path, str):
            continue
        if safe.is_network_path(path) or not os.path.isabs(path) or not safe.is_dir(path):
            result.skip(f"unpacked extension {result.scrubber.clean(extension_id)}", "its folder could not be opened")
            continue
        add_extension(result, browser, profile, extension_id, path)


def collect(env, result):
    for browser, root in user_data_dirs(env).items():
        if not safe.is_dir(root):
            continue
        names = profiles(root, result)
        if not names:
            result.skip(root, "no browser profiles found")
        for name in names:
            collect_profile(result, browser, name, os.path.join(root, name))
