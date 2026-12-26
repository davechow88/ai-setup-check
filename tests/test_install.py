from pathlib import Path

import pytest

from aisetupcheck import install, schedule, session, tracker

from .conftest import make_env, write


class System:
    """Stands in for Task Scheduler, launchd and PowerShell."""

    def __init__(self):
        self.task = False
        self.scripts = []

    def run(self, arguments):
        verb = arguments[1]
        if verb in ("/Create", "bootstrap"):
            self.task = True
        elif verb in ("/Delete", "bootout"):
            self.task = False
        return 1 if verb in ("/Query", "print") and not self.task else 0

    def powershell(self, script, values, wait=True):
        self.scripts.append((script, values))
        if "AISC_LINK" in values:
            write(values["AISC_LINK"], "link")
        return True


def source(env, tmp_path):
    if env.platform == "windows":
        return str(write(tmp_path / "Downloads" / "AI Setup Check.exe", "program"))
    bundle = tmp_path / "Downloads" / "AI Setup Check.app"
    write(bundle / "Contents" / "MacOS" / "AI Setup Check", "program")
    return str(bundle)


@pytest.mark.parametrize("platform", ["windows", "macos"])
def test_install_then_uninstall_leaves_nothing(tmp_path, platform):
    env, system = make_env(tmp_path, platform), System()
    settings = write(Path(env.home) / ".claude" / "settings.json", "{}")
    original = source(env, tmp_path)

    install.install(env, original, system.run, system.powershell)
    assert Path(install.executable(env)).read_text() == "program"
    assert install.is_installed(env, system.run)
    session.run_check(env)
    session.save_answer(env, 1, "yes")
    install.install(env, original, system.run, system.powershell)  # again: an update

    install.uninstall(env, system.run, system.powershell)
    assert not system.task
    for path in (install.program_path(env), tracker.state_dir(env), install.shortcut_path(env)):
        assert not Path(path).exists(), path
    assert Path(original).exists() and settings.read_text() == "{}"
    install.uninstall(env, system.run, system.powershell)  # twice is fine


def test_windows_paths_reach_powershell_as_data(tmp_path):
    env, system = make_env(tmp_path, "windows"), System()
    install.install(env, source(env, tmp_path), system.run, system.powershell)
    script, values = system.scripts[0]
    assert env.home not in script and values["AISC_TARGET"] == install.executable(env)


def test_refused_schedule_is_reported(tmp_path):
    env = make_env(tmp_path)
    with pytest.raises(install.InstallError):
        install.install(env, source(env, tmp_path), lambda arguments: 1)


def test_delete_later_only_names_the_install_folder(tmp_path, monkeypatch):
    env, system = make_env(tmp_path, "windows"), System()
    install.install(env, source(env, tmp_path), system.run, system.powershell)
    monkeypatch.setattr(install, "packaged", lambda: True)
    monkeypatch.setattr(install.sys, "executable", install.executable(env))
    install.uninstall(env, system.run, system.powershell)
    assert system.scripts[-1][1] == {"AISC_FOLDER": install.program_path(env)}
