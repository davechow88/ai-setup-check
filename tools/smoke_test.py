"""Install the packaged program, let the schedule run it, then uninstall.

For build machines only: uninstalling deletes AI Setup Check's saved data.
    python tools/smoke_test.py "path to the built program"
"""

import json
import os
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aisetupcheck import hourly, install, schedule, tracker  # noqa: E402
from aisetupcheck.env import Env  # noqa: E402


def wait_for(what, condition, seconds=180):
    deadline = time.monotonic() + seconds
    while not condition():
        if time.monotonic() > deadline:
            raise SystemExit(f"FAILED: timed out waiting for {what}")
        time.sleep(2)
    print(f"ok: {what}")


def check(what, condition):
    if not condition:
        raise SystemExit(f"FAILED: {what}")
    print(f"ok: {what}")


def window_shows_results(built, env):
    """Open the packaged window and wait for its first check to be displayed."""
    path = os.path.join(tempfile.mkdtemp(), "headline.txt")
    try:
        subprocess.run([built, "window", "--selftest", path], check=True, timeout=180)
    except subprocess.TimeoutExpired:
        stuck = os.path.join(tracker.state_dir(env), "stuck.txt")
        if os.path.exists(stuck):
            with open(stuck, encoding="utf-8") as handle:
                print(handle.read()[-6000:])
        raise SystemExit("FAILED: the window never finished its first check")
    with open(path, encoding="utf-8") as handle:
        headline = handle.read()
    print("window headline:", headline)
    check("window shows results", "look at" in headline or "No findings" in headline or "be checked" in headline)


def main():
    if not os.environ.get("CI"):
        raise SystemExit("Only for build machines.")
    built = os.path.abspath(sys.argv[1])
    env = Env.detect()

    window_shows_results(built, env)
    subprocess.run([built, "install"], check=True, timeout=180)
    check("program copied", os.path.exists(install.executable(env)))
    check("hourly check registered", schedule.is_installed(env))
    if env.platform == "windows":
        check("Start menu shortcut", os.path.exists(install.shortcut_path(env)))

    window = subprocess.Popen([install.executable(env)])
    time.sleep(20)
    check("window stays open", window.poll() is None)
    if env.platform == "windows":
        # A one-file program is two processes. Close both, as closing the window does.
        subprocess.run(["taskkill", "/T", "/F", "/PID", str(window.pid)], check=True)
    else:
        window.terminate()
    window.wait(timeout=60)

    # Now make the system's scheduler start it.
    marker = os.path.join(tracker.state_dir(env), "last_run.json")
    time.sleep(10)
    if os.path.exists(marker):
        os.remove(marker)
    if env.platform == "windows":
        subprocess.run([schedule._schtasks(), "/Run", "/TN", schedule.TASK_NAME], check=True)
    else:
        subprocess.run(["/bin/launchctl", "kickstart", f"gui/{os.getuid()}/{schedule.LABEL}"], check=True)
    wait_for("scheduled run", lambda: hourly.last_run(env) is not None)
    check("scheduled run had no error", hourly.last_run(env)[1] == "")
    with open(os.path.join(tracker.state_dir(env), "state.json"), encoding="utf-8") as handle:
        check("baseline saved", "items" in json.load(handle))

    time.sleep(15)  # let the run and its notification finish
    subprocess.run([install.executable(env), "uninstall"], check=True, timeout=180)
    check("hourly check removed", not schedule.is_installed(env))
    check("saved data removed", not os.path.exists(tracker.state_dir(env)))
    try:
        wait_for("program removed", lambda: not os.path.exists(install.program_path(env)), 90)
    except SystemExit:
        folder = install.program_path(env)
        print("left in the program folder:", os.listdir(folder))
        if env.platform == "windows":
            subprocess.run(["tasklist", "/FI", f"IMAGENAME eq {install.NAME}.exe"])
        raise


if __name__ == "__main__":
    main()
