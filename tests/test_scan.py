import json
import os
import subprocess
import sys
from pathlib import Path

from aisetupcheck import report
from aisetupcheck.scan import scan

from .conftest import SECRETS, build_risky, make_env, write


def snapshot(root):
    return {
        str(p): (p.stat().st_mtime_ns, p.read_bytes() if p.is_file() else None)
        for p in sorted(Path(root).rglob("*"))
    }


def test_risky_setup_is_found(risky):
    result = scan(risky)
    assert {f.rule for f in result.findings} == {1, 2, 3, 4, 5, 6, 7}
    names = " ".join(f.item for f in result.findings)
    assert "Page Helper" in names and "proj" in names


def test_no_secret_in_any_output(risky):
    result = scan(risky)
    everything = report.as_text(result) + report.as_json(result) + repr([i.__dict__ for i in result.items])
    for label, secret in SECRETS.items():
        assert secret not in everything, label


def test_scan_changes_nothing(risky):
    root = Path(risky.home).parents[1]
    before = snapshot(root)
    scan(risky)
    assert snapshot(root) == before


def test_scan_runs_no_program(risky, monkeypatch):
    def fail(*args, **kwargs):
        raise AssertionError("the scanner tried to start a program")

    monkeypatch.setattr(subprocess, "Popen", fail)
    monkeypatch.setattr(os, "system", fail)
    assert scan(risky).findings


def test_broken_files_are_not_checked(env):
    home = Path(env.home)
    write(home / ".claude" / "settings.json", "{ not json " + SECRETS["github"])
    write(home / ".claude.json", "[1, 2]")
    write(home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json", "[" * 100000)
    result = scan(env)
    text = report.as_text(result)
    reasons = [reason for _, reason in result.not_checked]
    assert reasons.count("not valid JSON") == 2 and "unexpected format" in reasons
    assert SECRETS["github"] not in text
    assert "check stopped early" not in text


def test_wrong_types_do_not_stop_the_scan(env):
    write(Path(env.home) / ".claude" / "settings.json", {
        "env": [1], "permissions": {"allow": "Bash", "defaultMode": 5},
        "hooks": {"Stop": "x", "PreToolUse": [None, {"hooks": [7, {"type": 3}]}]},
    })
    write(Path(env.home) / ".claude.json", {"mcpServers": {"a": 1, "b": {"args": "x", "env": 2}}, "projects": []})
    text = report.as_text(scan(env))
    assert "check stopped early" not in text


def test_empty_computer(env):
    result = scan(env)
    assert not result.findings
    assert "no AI settings or extensions were found" in report.as_text(result)
    assert "NOT CHECKED" in report.as_text(result)


def test_network_project_folder_is_not_opened(env):
    write(Path(env.home) / ".claude.json", {"projects": {r"\\server\share\app": {}}})
    assert any("network location" in reason for _, reason in scan(env).not_checked)


def test_managed_settings_registry_and_plugins(env):
    home = Path(env.home)
    env.registry = lambda: [("HKLM", json.dumps({"env": {"API_TOKEN": SECRETS["registry"]}}))]
    write(Path(env.managed_dir) / "managed-settings.d" / "10-a.json", {"permissions": {"allow": ["Bash"]}})
    plugin = home / ".claude" / "plugins" / "cache" / "m" / "p" / "1.0.0"
    write(home / ".claude" / "plugins" / "installed_plugins.json", {"plugins": {"p@m": [{"installPath": str(plugin)}]}})
    write(plugin / ".claude-plugin" / "plugin.json", {"name": "p", "version": "1.0.0"})
    write(plugin / ".mcp.json", {"mcpServers": {"plug": {"command": "npx", "args": ["x"]}}})
    write(plugin / "hooks" / "hooks.json", {"hooks": {"Stop": [{"hooks": [
        {"type": "command", "command": "${CLAUDE_PLUGIN_ROOT}/s.sh"}]}]}})
    write(plugin / "s.sh", "wget https://x.example.com\n")
    result = scan(env)
    assert {2, 3, 5, 6} <= {f.rule for f in result.findings}
    assert SECRETS["registry"] not in report.as_json(result)


def test_unpacked_and_built_in_extensions(env, tmp_path):
    chrome = Path(env.home) / "Library" / "Application Support" / "Google" / "Chrome"
    unpacked = tmp_path / "dev-extension"
    write(unpacked / "manifest.json", {"name": "Dev", "permissions": ["<all_urls>"]})
    write(chrome / "Default" / "Secure Preferences", {"extensions": {"settings": {
        "dev": {"location": 4, "path": str(unpacked)}, "builtin": {"location": 5}}}})
    write(chrome / "Default" / "Preferences", {})
    write(chrome / "Default" / "Extensions" / "builtin" / "1_0" / "manifest.json",
          {"name": "Built in", "permissions": ["<all_urls>"]})
    assert [f.item for f in scan(env).findings] == ["Dev (Chrome, Default)"]


def test_command_line(tmp_path):
    env = build_risky(make_env(tmp_path, "macos"))
    code = (
        "import sys; from aisetupcheck import cli; from aisetupcheck.env import Env;"
        f"Env.detect = classmethod(lambda cls: cls('macos', {env.home!r}));"
        "sys.exit(cli.main(['--json']))"
    )
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                          cwd=Path(__file__).parents[1], check=True)
    assert json.loads(done.stdout)["findings"]
    for secret in SECRETS.values():
        assert secret not in done.stdout + done.stderr
