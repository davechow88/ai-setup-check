"""One automatic run: check, notify, and note that it happened."""

import contextlib
import json
import os
import time

from . import notify, tracker
from .scan import scan


def _path(env):
    return os.path.join(tracker.state_dir(env), "last_run.json")


def record(env, problem=""):
    folder = tracker.state_dir(env)
    os.makedirs(folder, mode=0o700, exist_ok=True)
    with open(_path(env), "w", encoding="utf-8") as handle:
        json.dump({"at": time.time(), "problem": problem}, handle)


def last_run(env):
    """(time, problem) of the last automatic run, or None."""
    try:
        with open(_path(env), encoding="utf-8") as handle:
            data = json.load(handle)
        return float(data["at"]), str(data.get("problem", ""))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return None


def run(env, send=None):
    send = notify.send if send is None else send
    folder = tracker.state_dir(env)
    had_data = os.path.isdir(folder)
    try:
        result = scan(env)
        if had_data and not os.path.isdir(folder):
            return 0  # uninstalled while this run was reading

        def announce(found):
            # Returns the findings nobody was told about, to try again next hour.
            missed = set()
            for text, ids in notify.messages(found):
                if not send(env.platform, text):
                    missed.update(ids)
            return missed

        tracker.check(env, result, announce)
        if not os.path.isdir(folder):
            return 0  # uninstalled while notifications were being sent
    except tracker.Busy:
        with contextlib.suppress(OSError):
            record(env, "another check was running")
        return 0
    except Exception as error:  # the window shows this; only the type is kept
        with contextlib.suppress(OSError):
            record(env, type(error).__name__)
        return 1
    with contextlib.suppress(OSError):
        record(env)
    return 0
