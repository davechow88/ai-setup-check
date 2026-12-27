import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from aisetupcheck import report, tracker
from aisetupcheck.scan import scan

from .conftest import SECRETS, build_risky, make_env, write


def check(env):
    result = scan(env)
    tracker.check(env, result)
    return result


def mark(env, reference, expected=True):
    return tracker.set_expected(env, scan(env), reference, expected)


def rule8(result):
    return [f for f in result.findings if f.rule == 8]


def desktop(env, **servers):
    write(Path(env.home) / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
          {"mcpServers": servers})


CLEAN = {"command": "node", "args": ["server.js"]}


def test_first_check_reports_rules_but_nothing_new(env):
    build_risky(env)
    result = check(env)
    assert result.first_check and result.findings and not rule8(result)


def test_new_server_gives_exactly_one_fresh_finding(env):
    desktop(env, a=CLEAN)
    check(env)
    desktop(env, a=CLEAN, test=CLEAN)
    result = check(env)
    assert [f.item for f in result.findings] == ["MCP server 'test' (Claude desktop)"]
    assert len(result.fresh) == 1 and "New server" in result.findings[0].detail
    again = check(env)
    assert len(rule8(again)) == 1 and not again.fresh  # still listed, not announced twice


def test_accepting_and_changing_a_server(env):
    desktop(env, a=CLEAN)
    check(env)
    desktop(env, a={"command": "node", "args": ["other.js"]})
    result = check(env)
    assert "Changed server" in result.findings[0].detail
    assert mark(env, result.findings[0].reference)
    assert not check(env).findings
    desktop(env, a=CLEAN)
    result = check(env)
    assert len(rule8(result)) == 1 and result.fresh


def test_expected_finding_returns_when_item_changes(env):
    config = {"command": "npx", "args": ["pkg"]}
    desktop(env, a=config)
    reference = check(env).findings[0].reference
    assert mark(env, reference)
    result = check(env)
    assert not result.findings and [f.reference for f in result.expected] == [reference]
    desktop(env, a={"command": "npx", "args": ["pkg", "--verbose"]})
    result = check(env)
    assert {f.rule for f in result.findings} == {2, 8} and result.findings and any(f.id in result.fresh for f in result.findings if f.rule == 2)
    desktop(env, a=config)  # changing it back does not revive the old approval
    assert 2 in {f.rule for f in check(env).findings}


def test_undo_expected(env):
    desktop(env, a={"command": "npx", "args": ["pkg"]})
    reference = check(env).findings[0].reference
    mark(env, reference)
    assert mark(env, reference, expected=False)
    assert [f.reference for f in check(env).findings] == [reference]
    assert mark(env, "00000000") is None


def test_narrow_permission_rules_do_not_reopen(env):
    path = Path(env.home) / ".claude" / "settings.json"
    write(path, {"permissions": {"allow": ["Bash(python3 *)"]}})
    mark(env, check(env).findings[0].reference)
    write(path, {"permissions": {"allow": ["Bash(python3 *)", "Bash(git status)"]}})
    assert not check(env).findings
    write(path, {"permissions": {"allow": ["Bash(python3 *)", "Bash(node *)"]}})
    assert [f.rule for f in check(env).findings] == [5]


def extension(env, version, permissions):
    chrome = Path(env.home) / "Library" / "Application Support" / "Google" / "Chrome" / "Default"
    write(chrome / "Preferences", {})
    for old in (chrome / "Extensions" / "abc").glob("*/manifest.json"):
        old.unlink()
        old.parent.rmdir()
    write(chrome / "Extensions" / "abc" / version / "manifest.json",
          {"name": "Tool", "version": version, "permissions": permissions})


def test_extension_is_changed_only_when_its_access_changes(env):
    extension(env, "1.0", ["tabs"])
    check(env)
    extension(env, "1.1", ["tabs"])
    assert not check(env).findings
    extension(env, "1.2", ["tabs", "cookies"])
    assert [f.detail for f in check(env).findings] == ["Changed extension since an earlier check."]


def test_hook_script_edit_and_reordering(env):
    claude = Path(env.home) / ".claude"
    script = write(claude / "a.sh", "echo one\n")
    first = {"type": "command", "command": str(script)}
    write(claude / "settings.json", {"hooks": {"Stop": [{"hooks": [first]}]}})
    check(env)
    write(claude / "settings.json", {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "echo hi"}, first]}]}})
    assert [f.detail for f in check(env).findings] == ["New hook since an earlier check."]
    write(script, "echo two\n")
    assert sorted(f.detail for f in check(env).findings) == [
        "Changed hook since an earlier check.", "New hook since an earlier check."]


def test_plugin_update_is_a_change(env):
    plugins = Path(env.home) / ".claude" / "plugins"

    def install(version, body):
        root = plugins / "cache" / "p" / version
        write(plugins / "installed_plugins.json", {"plugins": {"p": [{"installPath": str(root)}]}})
        write(root / ".claude-plugin" / "plugin.json", {"name": "p"})
        write(root / ".mcp.json", {"mcpServers": {"s": CLEAN}})
        write(root / "skills" / "x" / "SKILL.md", body)

    install("1", "old")
    check(env)
    install("2", "new")
    assert [f.detail for f in check(env).findings] == ["Changed plugin since an earlier check."]


def test_unreadable_file_does_not_make_items_new(env):
    desktop(env, a=CLEAN)
    check(env)
    path = Path(env.home) / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"
    good = path.read_text()
    path.write_text("{ broken")
    assert not check(env).findings
    path.write_text(good)
    assert not check(env).findings


def test_removed_then_added_again_is_new(env):
    desktop(env, a=CLEAN, b=CLEAN)
    check(env)
    desktop(env, a=CLEAN)
    check(env)
    desktop(env, a=CLEAN, b=CLEAN)
    assert len(rule8(check(env))) == 1


@pytest.mark.parametrize("content", ["{", "[]", '{"version": 3, "items": {"a": 1}, "expected": {}, "seen": {}}'])
def test_damaged_record_is_reported(env, content):
    desktop(env, a=CLEAN)
    write(Path(tracker.state_dir(env)) / "state.json", content)
    result = check(env)
    assert any("damaged" in reason for _, reason in result.not_checked)
    assert not check(env).first_check


def test_saved_record_holds_no_secret_or_setting(env):
    build_risky(env)
    reference = check(env).findings[0].reference
    mark(env, reference)
    saved = "".join(p.read_text() for p in Path(tracker.state_dir(env)).iterdir())
    for label, value in SECRETS.items():
        assert value not in saved, label
    for value in ("Page Helper", "mcp-remote", "tools.example.com", env.home):
        assert value not in saved


def test_busy_lock(env):
    folder = tracker.state_dir(env)
    with tracker.locked(folder):
        with pytest.raises(tracker.Busy):
            with tracker.locked(folder, wait=0):
                pass
    with tracker.locked(folder, wait=0):
        pass


def test_command_line_mark_as_expected(tmp_path):
    env = build_risky(make_env(tmp_path, "macos"))

    def run(*args):
        code = (
            "import sys; from aisetupcheck import cli; from aisetupcheck.env import Env;"
            f"Env.detect = classmethod(lambda cls: cls('macos', {env.home!r}));"
            "sys.exit(cli.main(sys.argv[1:]))"
        )
        done = subprocess.run([sys.executable, "-c", code, *args], capture_output=True, text=True,
                              cwd=Path(__file__).parents[1], check=True)
        for value in SECRETS.values():
            assert value not in done.stdout + done.stderr
        return done.stdout

    reference = json.loads(run("--json"))["findings"][0]["reference"]
    assert "Marked as expected" in run("expected", reference)
    after = json.loads(run("scan", "--json"))
    assert reference in [f["reference"] for f in after["marked_expected"]]
    assert reference in run("scan")  # shown in the text report's expected list


def test_unreadable_project_list_does_not_make_items_new(env):
    project = Path(env.home) / "p"
    write(project / ".mcp.json", {"mcpServers": {"s": CLEAN}})
    listing = write(Path(env.home) / ".claude.json", {"projects": {str(project): {"mcpServers": {"t": CLEAN}}}})
    check(env)
    good = listing.read_text()
    listing.write_text("{ broken")
    check(env)
    listing.write_text(good)
    assert not check(env).findings
