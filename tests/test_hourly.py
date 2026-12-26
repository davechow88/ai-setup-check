import plistlib
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path

import pytest

from aisetupcheck import hourly, notify, schedule, session, tracker

from .conftest import SECRETS, build_risky, make_env, write

CLEAN = {"command": "node", "args": ["server.js"]}
RISKY = {"command": "npx", "args": ["pkg"], "env": {"API_KEY": SECRETS["anthropic"]}}


class Inbox(list):
    works = True

    def __call__(self, platform, text):
        if self.works:
            self.append(text)
        return self.works


def desktop(env, **servers):
    return write(Path(env.home) / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
                 {"mcpServers": servers})


def run(env, inbox):
    assert hourly.run(env, inbox) == 0
    sent = list(inbox)
    inbox.clear()
    return sent


def test_new_test_server_gives_exactly_one_notification(env):
    inbox = Inbox()
    desktop(env, a=CLEAN)
    assert run(env, inbox) == []
    desktop(env, a=CLEAN, test=CLEAN)
    assert run(env, inbox) == ["MCP server 'test' (Claude desktop): New server since an earlier check."]
    assert run(env, inbox) == []


def test_several_findings_on_one_item_give_one_notification(env):
    inbox = Inbox()
    desktop(env)
    run(env, inbox)
    desktop(env, test=RISKY)
    assert run(env, inbox) == ["MCP server 'test' (Claude desktop): 3 things to check."]


def test_first_check_gives_one_summary(env):
    build_risky(env)
    inbox = Inbox()
    sent = run(env, inbox)
    assert len(sent) == 1 and sent[0].startswith("First check: 14 things")
    assert run(env, inbox) == []


def test_no_secret_in_notifications(env):
    inbox = Inbox()
    desktop(env)
    run(env, inbox)
    build_risky(env)
    sent = " ".join(run(env, inbox))
    assert sent
    for label, value in SECRETS.items():
        assert value not in sent, label


def test_failed_notification_is_tried_again(env):
    inbox = Inbox()
    desktop(env, a=CLEAN)
    run(env, inbox)
    desktop(env, a=CLEAN, test=CLEAN)
    inbox.works = False
    run(env, inbox)
    inbox.works = True
    assert len(run(env, inbox)) == 1


def test_broken_file_does_not_notify_twice(env):
    inbox = Inbox()
    desktop(env)
    run(env, inbox)
    path = desktop(env, test=RISKY)
    assert len(run(env, inbox)) == 1
    good = path.read_text()
    path.write_text("{ broken")
    run(env, inbox)
    path.write_text(good)
    assert run(env, inbox) == []


def test_window_check_means_no_notification(env):
    desktop(env)
    session.run_check(env)
    desktop(env, test=CLEAN)
    session.run_check(env)
    assert run(env, Inbox()) == []


def test_status_line_and_failures(env, monkeypatch):
    assert "No automatic check" in session.automatic_status(env)
    hourly.run(env, Inbox())
    assert session.automatic_status(env).startswith("Last automatic check")

    def fail(env):
        raise ValueError(SECRETS["github"])

    monkeypatch.setattr(hourly, "scan", fail)
    assert hourly.run(env, Inbox()) == 1
    status = session.automatic_status(env)
    assert "failed (ValueError)" in status and SECRETS["github"] not in status
    hourly.record(env)
    monkeypatch.setattr(session.time, "time", lambda: hourly.last_run(env)[0] + 5 * 3600)
    assert "may have stopped" in session.automatic_status(env)


# Notification commands -------------------------------------------------------

HOSTILE = "x'; Remove-Item -Recurse C:\\ ; \"$(rm -rf ~)\" & do shell script \"id\""


@pytest.mark.parametrize("platform", ["windows", "macos"])
def test_text_from_files_is_data_not_script(platform):
    arguments, extra = notify.command(platform, HOSTILE)
    if platform == "windows":
        assert all(HOSTILE not in a for a in arguments) and extra["AISC_BODY"] == HOSTILE
    else:
        assert arguments[-1] == HOSTILE  # a plain argument, not inside an -e script
        assert all(HOSTILE not in a for a in arguments[:-1])


def test_long_text_is_cut():
    assert len(notify.command("macos", "a" * 1000)[0][-1]) == 250


def test_send_reports_failure(monkeypatch):
    def missing(*args, **kwargs):
        raise FileNotFoundError

    monkeypatch.setattr(subprocess, "run", missing)
    assert notify.send("macos", "x") is False


# Schedule --------------------------------------------------------------------

NS = "{http://schemas.microsoft.com/windows/2004/02/mit/task}"


def test_windows_task():
    xml = schedule.task_xml(r"C:\A & B\pythonw.exe", ["-m", "aisetupcheck", "hourly"], r"C:\x <y>",
                            r"PC\sam", datetime(2026, 1, 2, 3, 4, 5))
    root = ET.fromstring(xml.split("\n", 1)[1])
    values = {e.tag.replace(NS, ""): (e.text or "").strip() for e in root.iter()}
    assert values["Interval"] == "PT1H" and values["RunLevel"] == "LeastPrivilege"
    assert values["LogonType"] == "InteractiveToken" and values["DisallowStartIfOnBatteries"] == "false"
    assert values["Command"] == r"C:\A & B\pythonw.exe" and values["Arguments"] == "-m aisetupcheck hourly"


def test_install_and_remove_on_mac(env):
    calls = []

    def fake(arguments):
        calls.append(arguments)
        return 113 if arguments[1] == "print" else 0  # not loaded

    schedule.install(env, fake)
    agent = plistlib.loads(Path(schedule.agent_path(env)).read_bytes())
    assert agent["StartInterval"] == 3600 and agent["ProgramArguments"][-1] == "hourly"
    assert calls[-1][1] == "bootstrap" and schedule.is_installed(env, fake)
    schedule.remove(env, fake)
    assert not schedule.is_installed(env, fake) and calls[-2][1] == "bootout"


def test_install_and_remove_on_windows(tmp_path):
    env = make_env(tmp_path, "windows")
    tasks = set()

    def fake(arguments):
        verb, name = arguments[1], arguments[3]
        if verb == "/Create":
            assert "<Task " in Path(arguments[5]).read_text(encoding="utf-16")
            tasks.add(name)
        elif verb == "/Delete":
            if name not in tasks:
                return 1
            tasks.remove(name)
        return 0 if verb != "/Query" or name in tasks else 1

    schedule.install(env, fake)
    assert schedule.is_installed(env, fake)
    schedule.remove(env, fake)
    schedule.remove(env, fake)  # removing twice is fine
    assert not tasks


def test_refused_schedule_is_an_error(env):
    with pytest.raises(schedule.ScheduleError):
        schedule.install(env, lambda arguments: 1)


def test_scheduled_command_really_runs(tmp_path):
    env = build_risky(make_env(tmp_path, "macos"))
    command, arguments, folder = schedule.default_program("macos")
    assert arguments == ["-m", "aisetupcheck", "hourly"]
    code = (
        "from aisetupcheck import cli, hourly, notify; from aisetupcheck.env import Env;"
        f"Env.detect = classmethod(lambda cls: cls('macos', {env.home!r}));"
        "notify.send = lambda platform, text: print('SENT ' + text) or True; raise SystemExit(cli.main(['hourly']))"
    )
    done = subprocess.run([command, "-c", code], cwd=folder, capture_output=True, text=True, check=True)
    assert done.stdout.startswith("SENT First check") and hourly.last_run(env)[1] == ""
