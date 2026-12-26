"""The hourly run: Windows Task Scheduler or a macOS launchd agent.

Both run as the signed-in person, with no administrator rights.
Sources: Microsoft's Task Scheduler schema and the launchd.plist manual.
"""

import datetime
import os
import plistlib
import subprocess
import sys
import tempfile
import time
from xml.sax.saxutils import escape

TASK_NAME = "AI Setup Check"
LABEL = "local.aisetupcheck"


class ScheduleError(Exception):
    pass


def default_program(platform):
    """(program, arguments, working folder) that starts one hourly check."""
    if getattr(sys, "frozen", False):  # packaged program
        return sys.executable, ["hourly"], os.path.dirname(sys.executable)
    python = sys.executable
    if platform == "windows":  # pythonw shows no console window
        windowless = os.path.join(os.path.dirname(python), "pythonw.exe")
        python = windowless if os.path.exists(windowless) else python
    folder = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return python, ["-m", "aisetupcheck", "hourly"], folder


def task_xml(command, arguments, folder, user, start):
    return f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Hourly read-only check of AI app settings.</Description></RegistrationInfo>
  <Triggers>
    <TimeTrigger>
      <Enabled>true</Enabled>
      <StartBoundary>{start:%Y-%m-%dT%H:%M:%S}</StartBoundary>
      <Repetition><Interval>PT1H</Interval></Repetition>
    </TimeTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{escape(user)}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <ExecutionTimeLimit>PT30M</ExecutionTimeLimit>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{escape(command)}</Command>
      <Arguments>{escape(subprocess.list2cmdline(arguments))}</Arguments>
      <WorkingDirectory>{escape(folder)}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"""


def agent_plist(command, arguments, folder):
    return plistlib.dumps({
        "Label": LABEL,
        "ProgramArguments": [command, *arguments],
        "WorkingDirectory": folder,
        "RunAtLoad": True,
        "StartInterval": 3600,  # runs on waking if a time was missed
        "ProcessType": "Background",
    })


def agent_path(env):
    return os.path.join(env.home, "Library", "LaunchAgents", LABEL + ".plist")


def _run(arguments):
    try:
        return subprocess.run(
            arguments, capture_output=True, timeout=60,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        ).returncode
    except (OSError, subprocess.SubprocessError):
        return -1


def _schtasks():
    return os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "schtasks.exe")


def _domain():
    return f"gui/{getattr(os, 'getuid', lambda: 0)()}"  # no getuid on Windows


def install(env, run=_run, program=None):
    command, arguments, folder = program or default_program(env.platform)
    if env.platform == "windows":
        user = "\\".join(p for p in (os.environ.get("USERDOMAIN"), os.environ.get("USERNAME")) if p)
        xml = task_xml(command, arguments, folder, user, datetime.datetime.now())
        with tempfile.TemporaryDirectory() as temporary:
            path = os.path.join(temporary, "task.xml")
            with open(path, "w", encoding="utf-16") as handle:
                handle.write(xml)
            if run([_schtasks(), "/Create", "/TN", TASK_NAME, "/XML", path, "/F"]) != 0:
                raise ScheduleError("Windows did not accept the scheduled task.")
        return
    path = agent_path(env)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as handle:
        handle.write(agent_plist(command, arguments, folder))
    domain = _domain()
    run(["/bin/launchctl", "bootout", f"{domain}/{LABEL}"])  # fine if it was not loaded
    if run(["/bin/launchctl", "bootstrap", domain, path]) != 0:
        raise ScheduleError("macOS did not accept the hourly check.")


def is_installed(env, run=_run):
    if env.platform != "windows":
        return os.path.exists(agent_path(env))
    code = run([_schtasks(), "/Query", "/TN", TASK_NAME])
    if code not in (0, 1):
        raise ScheduleError("Windows could not say whether the scheduled task exists.")
    return code == 0


def remove(env, run=_run, wait=time.sleep):
    if env.platform == "windows":
        run([_schtasks(), "/End", "/TN", TASK_NAME])  # a running check would save data again
        run([_schtasks(), "/Delete", "/TN", TASK_NAME, "/F"])  # fails if there is none
        if is_installed(env, run):
            raise ScheduleError("Windows did not remove the scheduled task.")
        return
    service = f"{_domain()}/{LABEL}"
    run(["/bin/launchctl", "bootout", service])  # fails if it is not loaded
    for _ in range(20):
        code = run(["/bin/launchctl", "print", service])
        if code > 0:
            break
        wait(0.5)
    else:
        raise ScheduleError("macOS did not stop the hourly check.")
    if os.path.exists(agent_path(env)):
        os.remove(agent_path(env))
