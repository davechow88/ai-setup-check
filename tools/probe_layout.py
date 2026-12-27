"""List folder names and setting names in the Claude desktop folders.

Never prints a value. Run it on a test computer and send back the output:
    python tools/probe_layout.py
"""

import json
import os
import re
import sys

SKIP = re.compile(r"cache|blob_storage|storage$|cookies|crashpad|^sentry|webstorage|indexeddb", re.I)
PLAIN_KEY = re.compile(r"^[A-Za-z_][A-Za-z_\-]{0,40}$")


def shape(value, depth=0):
    if depth > 3:
        return "..."
    if isinstance(value, dict):
        # A key that is not a plain word may be a path, address or ID.
        return {(k if PLAIN_KEY.match(k) else "<other>"): shape(v, depth + 1) for k, v in value.items()}
    if isinstance(value, list):
        return [shape(value[0], depth + 1)] if value else []
    return type(value).__name__


def walk(folder, depth=0):
    try:
        names = sorted(os.listdir(folder))
    except OSError as error:
        print("  " * depth + f"(cannot list: {type(error).__name__})")
        return
    for name in names[:500]:
        path = os.path.join(folder, name)
        is_dir = os.path.isdir(path)
        print("  " * depth + name + ("/" if is_dir else ""))
        if is_dir and depth < 2 and not SKIP.search(name):
            walk(path, depth + 1)
        elif name.endswith(".json") and os.path.getsize(path) < 2_000_000:
            try:
                with open(path, encoding="utf-8-sig") as handle:
                    print("  " * (depth + 1) + "keys: " + json.dumps(shape(json.load(handle))))
            except (OSError, ValueError, RecursionError) as error:
                print("  " * (depth + 1) + f"(cannot read: {type(error).__name__})")


def main():
    home = os.path.expanduser("~")
    if sys.platform == "win32":
        folders = [os.path.join(os.environ.get("APPDATA", ""), "Claude")]
        data_root = os.path.join(os.environ.get("LOCALAPPDATA", ""), "Claude-Data")
        if os.path.isdir(data_root):
            folders += [os.path.join(data_root, n) for n in os.listdir(data_root) if "claude" in n.lower()]
        packages = os.path.join(os.environ.get("LOCALAPPDATA", ""), "Packages")
        if os.path.isdir(packages):
            folders += [os.path.join(packages, n, "LocalCache", "Roaming", "Claude")
                        for n in os.listdir(packages) if "claude" in n.lower()]
    else:
        folders = [os.path.join(home, "Library", "Application Support", "Claude")]
    for folder in folders:
        print(f"== {folder.replace(home, '~')}")
        if os.path.isdir(folder):
            walk(folder)
        else:
            print("not found")


if __name__ == "__main__":
    main()
