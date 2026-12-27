"""Remember earlier checks: the baseline, rule 8 and "mark as expected".

Only fingerprints and ids are saved, never setting values. Fingerprints are
made from settings that already have secrets removed, so replacing one
plain-text secret with another does not count as a change.
"""

import contextlib
import hashlib
import json
import os
import re
import time

from . import rules
from .model import MEDIUM, Finding

VERSION = 3
_WATCHED = {"mcp_server": "server", "hook": "hook", "plugin": "plugin", "browser_extension": "extension"}


class Busy(Exception):
    """Another check is saving its results right now."""


def state_dir(env):
    if env.platform == "windows":
        return os.path.join(env.localappdata, "AISetupCheck")
    return os.path.join(env.home, "Library", "Application Support", "AISetupCheck")


def fingerprint(item):
    data = item.data
    if item.kind == "browser_extension":
        # Browsers update extensions often. Only what one may do counts.
        data = {k: sorted(set(v)) if isinstance(v, list) else v for k, v in data.items() if k != "version"}
    elif item.kind == "permissions":
        # Claude Code adds narrow rules during normal use. Only risky parts count.
        data = {
            "default_mode": data.get("default_mode"),
            "broad": sorted({b for b in map(rules.broad_shell_rule, data.get("allow", [])) if b}),
            "secret_settings": data.get("secret_settings"),
        }

    text = json.dumps(data, sort_keys=True, default=str)
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def _key(text):
    """Ids hold file paths and names, so only their hash is saved."""
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def _empty():
    return {"version": VERSION, "items": {}, "expected": {}, "seen": {}}


def load(folder, result):
    """Return (state, is this the first check)."""
    path = os.path.join(folder, "state.json")
    try:
        with open(path, encoding="utf-8") as handle:
            state = json.load(handle)
        if isinstance(state.get("version"), int) and state["version"] < VERSION:
            result.skip(
                "Changes since the last check",
                "the saved record is from an older version, so this check starts again")
            return _empty(), True
        if state.get("version") != VERSION or not all(
            isinstance(state.get(k), dict) for k in ("items", "expected", "seen")
        ) or not all(isinstance(state.get(k, {}), dict) for k in ("pending", "seen_app")):
            raise ValueError
        if not isinstance(state.get("gaps", []), list) or not all(isinstance(k, str) for k in state.get("gaps", [])):
            raise ValueError
        if not all(
            isinstance(v, list) and all(isinstance(k, str) for k in v) for v in state.get("pending", {}).values()
        ):
            raise ValueError
        if not all(isinstance(v, dict) and "fp" in v for k in ("items", "expected") for v in state[k].values()):
            raise ValueError
        return state, False
    except FileNotFoundError:
        return _empty(), True
    except (OSError, ValueError, AttributeError, RecursionError):
        with contextlib.suppress(OSError):
            os.replace(path, path + ".damaged")
        result.skip(
            "Changes since the last check",
            "the saved record was damaged, so anything added before now is not marked as new",
        )
        return _empty(), True


def save(folder, state):
    os.makedirs(folder, mode=0o700, exist_ok=True)
    path = os.path.join(folder, "state.json")
    temporary = f"{path}.{os.getpid()}.tmp"
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        json.dump(state, handle)
    os.replace(temporary, path)


@contextlib.contextmanager
def locked(folder, wait=30):
    """One save at a time, so the hourly run cannot undo a person's choice."""
    os.makedirs(folder, mode=0o700, exist_ok=True)
    path = os.path.join(folder, "lock")
    deadline = time.monotonic() + wait
    while True:
        try:
            os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
            break
        except FileExistsError:
            with contextlib.suppress(OSError):
                if time.time() - os.path.getmtime(path) > 600:  # left by a crash
                    os.remove(path)
                    continue
            if time.monotonic() > deadline:
                raise Busy()
            time.sleep(0.2)
    try:
        yield
    finally:
        with contextlib.suppress(OSError):
            os.remove(path)


_APP = {
    "claude_code": "Claude Code", "claude_desktop": "Claude desktop",
    "chrome": "Chrome and Edge", "edge": "Chrome and Edge",
}


def _change_finding(item, flag):
    noun = _WATCHED[item.kind]
    return Finding(
        8, MEDIUM, rules.label(item), item.location,
        "Something new or altered may reach your files or data without you knowing.",
        "If you or your trainer did this, mark it as expected. If not, remove it.",
        f"{'New' if flag == 'new' else 'Changed'} {noun} since an earlier check.",
        item_id=item.id,
    )


def _path_of(what):
    """The file or folder in "... in /path". The path itself may contain " in "."""
    if os.path.isabs(what):
        return what
    for match in re.finditer(" in ", what):
        if os.path.isabs(what[match.end():]):
            return what[match.end():]
    return what


def _recovered(state, result, first):
    """Files and folders unreadable at the first check that can now be read.

    What is in them was there all along, so it is not reported as new.
    """
    failing = {}
    for app, what in result.failures:
        path = _path_of(what)
        found = failing.setdefault(app, set())
        found.add(_key(path))
        if os.path.basename(path) == "installed_plugins.json":
            found.add(_key(os.path.dirname(path)))
    if first:
        state["pending"] = {app: sorted(found) for app, found in failing.items()}
        return set()
    recovered, pending = set(), {}
    for app, before in state.get("pending", {}).items():
        still = set(before) & failing.get(app, set())
        recovered |= set(before) - still
        if still:
            pending[app] = sorted(still)
    state["pending"] = pending
    # The list of projects was unreadable: its projects were there too.
    if result.projects and _key(result.projects[0]) in recovered:
        home = os.path.dirname(result.projects[0])
        recovered |= {_key(os.path.normpath(p)) for p in result.projects[1] if os.path.normpath(p) != home}
    return recovered


def _was_there(item, recovered):
    """True if the item sits in something that has only now become readable."""
    if not recovered:
        return False
    places = {_APP[item.source], item.location, item.location.split(" (")[0]}
    path = item.location
    while os.path.dirname(path) != path:
        path = os.path.dirname(path)
        places.add(path)
    return any(_key(place) in recovered for place in places if place)


def compare(state, result, first):
    """Update the state from this scan and adjust the findings to match."""
    result.first_check = first
    items, present, prints = state["items"], set(), {}
    recovered = _recovered(state, result, first)
    for item in result.items:
        key, mark = _key(item.id), fingerprint(item)
        present.add(key)
        old = items.get(key)
        prints[item.id] = mark
        if old is None:
            quiet = first or _was_there(item, recovered)
            flag = None if quiet or item.kind not in _WATCHED else "new"
        elif old["fp"] != mark:
            flag = None if item.kind not in _WATCHED else (old.get("flag") or "changed")
        else:
            flag = old.get("flag")
        items[key] = {"fp": mark, "flag": flag, "app": _APP[item.source]}
        if flag:
            result.findings.append(_change_finding(item, flag))

    # Forget removed items, unless something in that app could not be read:
    # they may still be there, and must not look new next time.
    for key in [k for k in items if k not in present]:
        if items[key].get("app") not in result.incomplete:
            del items[key]

    shown, hidden = [], []
    for finding in result.findings:
        mark = prints.get(finding.item_id) or _key(finding.item_id)
        # Tied to what the person saw: it stops matching if the item changes.
        finding.reference = _key(f"{finding.id}|{mark}")[:8]
        approved = state["expected"].get(finding.id)
        if approved and approved["fp"] == mark:
            hidden.append(finding)
            continue
        state["expected"].pop(finding.id, None)  # the item changed
        shown.append(finding)
        if state["seen"].get(finding.id) != mark:
            result.fresh.add(finding.id)
    result.findings, result.expected = shown, hidden
    rules.sort(result.findings)
    return prints


def _gap_ids(result):
    return {"gap:" + _key(what) for what, _ in result.unreadable}


def check(env, result, announce=None):
    """A scheduled or manual check: compare, then record what was reported.

    announce(result) returns ids of findings it could not tell anyone about.
    Notifications are slow, so they are sent without holding the lock, and only
    after the check has been saved.
    """
    folder = state_dir(env)
    with locked(folder):
        state, first = load(folder, result)
        prints = compare(state, result, first)
        # Parts that could not be checked are announced once, until they clear.
        gaps = _gap_ids(result)
        told = gaps & set(state.get("gaps", []))
        if first or "gaps" not in state or not announce:
            result.new_gaps = sorted(gaps) if first else []
        else:
            result.new_gaps = sorted(gaps - told)
        if not announce or not result.new_gaps:
            told = gaps
        state["gaps"] = sorted(told)
        if announce:
            # A first summary that could not be shown is still owed.
            if first:
                state["summary_owed"] = bool(result.fresh or result.new_gaps)
            elif state.get("summary_owed"):
                result.first_check = True
        else:
            state["summary_owed"] = False  # the person is looking at it now
        apps = {item.id: _APP[item.source] for item in result.items}
        seen, seen_app = {}, {}
        # What was announced before stays announced while its app cannot be read.
        for key, mark in state["seen"].items():
            app = state.get("seen_app", {}).get(key)
            if app in result.incomplete:
                seen[key], seen_app[key] = mark, app
        reported = {
            f.id: (prints.get(f.item_id) or _key(f.item_id), apps.get(f.item_id, "")) for f in result.findings
        }
        for key, (mark, app) in reported.items():
            if not announce or key not in result.fresh:
                seen[key], seen_app[key] = mark, app
        state["seen"], state["seen_app"] = seen, seen_app
        save(folder, state)
    if not announce:
        return
    delivered = (result.fresh | set(result.new_gaps)) - set(announce(result))
    if not delivered:
        return
    if not os.path.isdir(folder):
        return  # uninstalled while notifications were being sent
    with locked(folder):
        state, _ = load(folder, result)
        state["summary_owed"] = False
        state["gaps"] = sorted(set(state.get("gaps", [])) | (delivered & set(result.new_gaps)))
        for key in delivered:
            if key in reported:
                state["seen"][key], state.setdefault("seen_app", {})[key] = reported[key]
        save(folder, state)


def set_expected(env, result, reference, expected=True):
    """Mark or unmark findings, given one reference or a list of them.

    Returns the first, or None, changing nothing, unless every one matches.
    """
    references = [reference] if isinstance(reference, str) else list(reference)
    folder = state_dir(env)
    with locked(folder):
        state, first = load(folder, result)
        if first:
            return None  # nothing has been shown to anyone yet
        prints = compare(state, result, first)
        pool = result.findings if expected else result.expected
        found = {f.reference: f for f in pool}
        if not references or any(r not in found for r in references):
            return None
        for finding in (found[r] for r in references):
            key = _key(finding.item_id)
            if not expected:
                state["expected"].pop(finding.id, None)
            elif finding.rule == 8:
                state["items"][key]["flag"] = None
            else:
                state["expected"][finding.id] = {"fp": prints[finding.item_id]}
        save(folder, state)
        return found[references[0]]
