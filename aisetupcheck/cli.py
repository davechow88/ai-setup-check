import argparse
import sys

from . import __version__, hourly, install, report, schedule, tracker
from .env import Env
from .scan import scan


def _print(text):
    if sys.stdout is None:  # a packaged window program has no console
        return
    # A Windows console may not be able to show every character.
    encoding = sys.stdout.encoding or "utf-8"
    sys.stdout.write(text.encode(encoding, "replace").decode(encoding))


def main(argv=None):
    parser = argparse.ArgumentParser(prog="aisetupcheck", description="Read-only check of AI app settings.")
    parser.add_argument(
        "command", nargs="?",
        choices=[
            "window", "scan", "expected", "unexpected", "schedule", "unschedule", "hourly", "install", "uninstall",
        ],
        help="default: open the window",
    )
    parser.add_argument("reference", nargs="?", help="the reference shown next to a finding")
    parser.add_argument("--selftest", help=argparse.SUPPRESS)
    parser.add_argument("--json", action="store_true", help="print results as JSON")
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)
    command = args.command or ("scan" if args.json else "window")
    if command in ("expected", "unexpected") and not args.reference:
        parser.error(f"'{command}' needs the reference of a finding")

    env = Env.detect()
    if command == "window":
        try:
            from . import window
        except ImportError:
            _print("This Python cannot open windows. Run: python -m aisetupcheck scan\n")
            return 1
        window.show(env, args.selftest)
        return 0
    if command == "hourly":
        return hourly.run(env)
    if command in ("install", "uninstall"):
        if not install.packaged():
            _print("Only the packaged program can be installed. From source, use 'schedule'.\n")
            return 1
        try:
            (install.install if command == "install" else install.uninstall)(env)
        except install.InstallError as error:
            _print(f"{error}\n")
            return 1
        return 0
    if command in ("schedule", "unschedule"):
        try:
            (schedule.install if command == "schedule" else schedule.remove)(env)
        except (schedule.ScheduleError, OSError) as error:
            _print(f"Could not change the hourly check ({type(error).__name__}).\n")
            return 1
        _print("The hourly check is on.\n" if command == "schedule" else "The hourly check is off. The saved record is kept.\n")
        return 0
    result = scan(env)
    try:
        if command == "scan":
            tracker.check(env, result)
            _print(report.as_json(result) if args.json else report.as_text(result))
            return 0
        wanted = command == "expected"
        finding = tracker.set_expected(env, result, [r.strip() for r in args.reference.lower().split(",") if r.strip()], wanted)
    except tracker.Busy:
        _print("Another check is running. Try again in a minute.\n")
        return 1
    except OSError as error:
        _print(f"Could not save the record of this check ({type(error).__name__}).\n")
        if command == "scan":
            result.skip("Changes since the last check", "the record could not be saved")
            _print(report.as_json(result) if args.json else report.as_text(result))
        return 1
    if finding is None:
        _print("No finding has that reference. Run a check to see the current ones.\n")
        return 1
    done = "Marked as expected" if wanted else "No longer marked as expected"
    _print(result.scrubber.clean(f"{done}: {finding.item}. {finding.detail}") + "\n")
    return 0
