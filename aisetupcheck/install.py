"""One-click install and uninstall for the packaged program.

Everything goes in the signed-in person's own folders: no administrator rights.
"""

import os
import shutil
import subprocess
import sys

from . import schedule, tracker

NAME = "AI Setup Check"


class InstallError(Exception):
    pass


def packaged():
    return bool(getattr(sys, "frozen", False))


def program_path(env):
    """What is installed: a folder on Windows, an app bundle on macOS."""
    if env.platform == "windows":
        return os.path.join(env.localappdata, "Programs", NAME)
    return os.path.join(env.home, "Applications", NAME + ".app")


def executable(env):
    if env.platform == "windows":
        return os.path.join(program_path(env), NAME + ".exe")
    return os.path.join(program_path(env), "Contents", "MacOS", NAME)


def shortcut_path(env):
    return os.path.join(env.appdata, "Microsoft", "Windows", "Start Menu", "Programs", NAME + ".lnk")


def running_copy(env):
    """The file or app bundle this program was started from."""
    if env.platform == "windows":
        return sys.executable
    # .../Name.app/Contents/MacOS/Name
    bundle = os.path.dirname(os.path.dirname(os.path.dirname(sys.executable)))
    if not bundle.endswith(".app"):
        raise InstallError("This copy is not an application bundle.")
    return bundle


def _inside(path, folder):
    path, folder = os.path.normcase(os.path.realpath(path)), os.path.normcase(os.path.realpath(folder))
    return path == folder or path.startswith(folder + os.sep)


def is_installed(env, run=schedule._run):
    try:
        return os.path.exists(executable(env)) and schedule.is_installed(env, run)
    except schedule.ScheduleError:
        return True  # unsure: still offer to uninstall


def _powershell(script, values, wait=True):
    """Run a fixed script. Paths are passed as data in the environment."""
    root = os.environ.get("SystemRoot", r"C:\Windows")
    arguments = [
        os.path.join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe"),
        "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script,
    ]
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    environment = {**os.environ, **values}
    try:
        if wait:
            return subprocess.run(arguments, env=environment, capture_output=True, timeout=60,
                                  creationflags=flags).returncode == 0
        # Let go of the temporary folder of a one-file program before it exits.
        environment.pop("_MEIPASS2", None)
        subprocess.Popen(arguments, env=environment, creationflags=flags, cwd=root,
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return True
    except (OSError, subprocess.SubprocessError):
        return False


_SHORTCUT = (
    "$s=(New-Object -ComObject WScript.Shell).CreateShortcut($env:AISC_LINK);"
    "$s.TargetPath=$env:AISC_TARGET;$s.Save()"
)
# Windows cannot delete a program while it runs, so wait for it to close.
_DELETE_LATER = (
    "for($i=0;$i -lt 60;$i++){Start-Sleep -Seconds 1;"
    "Remove-Item -LiteralPath $env:AISC_FOLDER -Recurse -Force -ErrorAction SilentlyContinue;"
    "if(-not (Test-Path -LiteralPath $env:AISC_FOLDER)){break}}"
)


def install(env, source=None, run=schedule._run, powershell=_powershell):
    source = source or running_copy(env)
    target = program_path(env)
    try:
        if not _inside(source, target):
            if env.platform == "windows":
                os.makedirs(target, exist_ok=True)
                temporary = executable(env) + ".new"
                shutil.copyfile(source, temporary)
                os.replace(temporary, executable(env))
            else:
                # Copy first, so a failed copy leaves the old program in place.
                new, old = target + ".new", target + ".old"
                for leftover in (new, old):
                    shutil.rmtree(leftover, ignore_errors=True)
                shutil.copytree(source, new, symlinks=True)
                if os.path.isdir(target):
                    os.rename(target, old)
                os.rename(new, target)
                shutil.rmtree(old, ignore_errors=True)
        schedule.install(env, run, program=(executable(env), ["hourly"], os.path.dirname(executable(env))))
    except OSError as error:
        raise InstallError(f"Could not copy the program ({type(error).__name__}). Close it and try again.")
    except schedule.ScheduleError as error:
        raise InstallError(str(error))
    if env.platform == "windows":
        os.makedirs(os.path.dirname(shortcut_path(env)), exist_ok=True)
        if not powershell(_SHORTCUT, {"AISC_LINK": shortcut_path(env), "AISC_TARGET": executable(env)}):
            raise InstallError("Installed, but the Start menu shortcut could not be made.")


def uninstall(env, run=schedule._run, powershell=_powershell):
    """Remove the hourly check, the local data and the program."""
    try:
        schedule.remove(env, run)
        if env.platform == "windows" and os.path.exists(shortcut_path(env)):
            os.remove(shortcut_path(env))
        folder = tracker.state_dir(env)
        if os.path.isdir(folder):
            with tracker.locked(folder):  # let a running check finish saving
                for name in os.listdir(folder):
                    if name != "lock":
                        os.remove(os.path.join(folder, name))
            shutil.rmtree(folder)
        target = program_path(env)
        if not os.path.isdir(target):
            return
        if env.platform == "windows" and packaged() and _inside(sys.executable, target):
            if not powershell(_DELETE_LATER, {"AISC_FOLDER": target}, wait=False):
                raise InstallError(f"Delete this folder yourself: {target}")
        else:
            shutil.rmtree(target)
    except (OSError, schedule.ScheduleError, tracker.Busy) as error:
        raise InstallError(f"Not everything could be removed ({type(error).__name__}).")
