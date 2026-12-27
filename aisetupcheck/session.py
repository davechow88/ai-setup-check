"""What the window does, kept apart from how it looks so it can be tested."""

import json
import os
import re
import time

from . import hourly, install, report, tracker
from .scan import scan

ANSWERS = ("yes", "no")


def _answers_path(env):
    return os.path.join(tracker.state_dir(env), "checklist.json")


def load_answers(env):
    try:
        with open(_answers_path(env), encoding="utf-8") as handle:
            data = json.load(handle)
        return {int(k): v for k, v in data.items() if v in ANSWERS}
    except (OSError, ValueError, AttributeError, RecursionError):
        return {}


def save_answer(env, number, answer):
    if answer not in ANSWERS:
        return
    answers = load_answers(env)
    answers[number] = answer
    folder = tracker.state_dir(env)
    os.makedirs(folder, mode=0o700, exist_ok=True)
    descriptor = os.open(_answers_path(env), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        json.dump(answers, handle)


def automatic_status(env):
    """One line on whether the hourly check is actually running."""
    last = hourly.last_run(env)
    if last is None:
        return "No automatic check has run yet."
    at, problem = last
    when = time.strftime("%d %b %Y, %H:%M", time.localtime(at))
    if problem:
        return f"The last automatic check ({when}) failed ({problem}). Ask your trainer."
    if time.time() - at > 3 * 3600:
        return f"The last automatic check was {when}. It may have stopped. Ask your trainer."
    return f"Last automatic check: {when}."


def setup_actions(env):
    """Which install buttons the window shows, as (action, label)."""
    if not install.packaged():
        return []
    installed = install.is_installed(env)
    actions = []
    if not installed:
        actions.append(("install", "Install (checks every hour)"))
    elif not install._inside(install.running_copy(env), install.program_path(env)):
        actions.append(("install", "Replace the installed copy"))
    if installed:
        actions.append(("uninstall", "Uninstall"))
    elif os.path.isdir(tracker.state_dir(env)):
        actions.append(("uninstall", "Remove saved data"))
    return actions


def set_up(env, action):
    (install.install if action == "install" else install.uninstall)(env)


def run_check(env):
    """Scan, record it, and return what the window shows."""
    result = scan(env)
    try:
        tracker.check(env, result)
    except OSError:
        result.skip("Changes since the last check", "the record could not be saved")
    data = report.as_data(result)
    data["automatic"] = automatic_status(env)
    data["setup"] = setup_actions(env)
    return data


def save_report(env, data, path):
    """Write what the window shows to a file the person chose."""
    written = time.strftime("%d %b %Y, %H:%M")
    content = f"Saved {written}\n" + report.text(data, commands=False, answers=load_answers(env))
    # The home folder's name is usually the person's name.
    for home in {env.home, env.home.replace("\\", "/")}:
        if len(home) > 3:
            flags = re.IGNORECASE if env.platform == "windows" else 0
            content = re.sub(re.escape(home) + r"(?=[\\/\s:'\")]|$)", "~", content, flags=flags)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(content)


def set_expected(env, reference, expected):
    """Mark or unmark one finding. Returns a message if it could not be done."""
    if tracker.set_expected(env, scan(env), reference, expected) is None:
        return "That item has changed since it was shown. The list is now up to date."
    return ""


def problem(error):
    """Words for a person. Only the error type: messages can quote file contents."""
    if isinstance(error, install.InstallError):
        return str(error)  # our own words, never file contents
    if isinstance(error, tracker.Busy):
        return "Another check is running. Try again in a minute."
    return f"The check could not be completed ({type(error).__name__}). Do not treat this as safe."


def headline(data):
    count = len(data["findings"])
    parts = len(data["could_not_check"])
    gaps = f"{parts} part{'s' if parts != 1 else ''} could not be checked"
    if count:
        return f"{count} thing{'s' if count != 1 else ''} to look at" + (f", and {gaps}" if parts else "")
    if parts:
        return f"{gaps[0].upper()}{gaps[1:]}. Do not treat this as safe."
    return "No findings in what was checked. This does not mean your computer is safe."
