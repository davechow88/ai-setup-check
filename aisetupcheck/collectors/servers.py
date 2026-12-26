"""Turn an MCP server entry into an Item with secrets removed."""

from ..model import Item
from ..safe import capped, shortened, as_dict, want_dict, want_list
from ..secrets import digest, safe_setting_name


def add_server(result, source, location, name, config, key_location=""):
    scrub = result.scrubber
    where = f"server '{safe_setting_name(name)}' in {location}"
    if not isinstance(config, dict):
        result.skip(where, "unexpected format", failed=True)
        return
    secret_settings = []
    command = config.get("command")
    if command is not None and not isinstance(command, str):
        result.skip(f"command of {where}", "unexpected format", failed=True)
    command_text = ""
    raw_args = [
        shortened(a, result, f"args of {where}")
        for a in capped(want_list(config.get("args"), result, f"args of {where}"), result, f"args of {where}")
    ]
    args, arg_secrets = scrub.args(raw_args, command or "")
    if isinstance(command, str) and command:
        command = shortened(command, result, f"command of {where}")
        command_text, found = scrub.text(command)
        if found:
            secret_settings.append("command")
    secret_settings += arg_secrets

    env, headers = {}, {}
    for block in ("env", "headers"):
        entries = want_dict(config.get(block), result, f"{block} of {where}").items()
        for key, value in capped(entries, result, f"{block} of {where}"):
            key = shortened(key, result, f"{block} of {where}", 200)
            if isinstance(value, str):
                value = shortened(value, result, f"{block} of {where}")
            safe, found = scrub.pair(key, value)
            if found:
                secret_settings.append(f"{block}.{safe_setting_name(key)}")
            (env if block == "env" else headers)[scrub.local(key)] = safe

    url = ""
    if isinstance(config.get("url"), str):
        url, found = scrub.text(shortened(config["url"], result, f"url of {where}"))
        if found:
            secret_settings.append("url")
    elif config.get("url") is not None:
        result.skip(f"url of {where}", "unexpected format", failed=True)

    oauth_secret = as_dict(config.get("oauth")).get("clientSecret")
    if oauth_secret and scrub.pair("clientSecret", oauth_secret)[1]:
        secret_settings.append("oauth.clientSecret")
    helper, found = scrub.text(str(config.get("headersHelper") or ""))
    if found:
        secret_settings.append("headersHelper")
    if helper:
        result.skip(f"headersHelper of {where}", "this command runs automatically and what it does is not checked")

    name = scrub.local(name)
    whole = digest(config, scrub)  # before anything was cut or hidden
    key = "|".join(("mcp_server", source, str(key_location or location), name))
    result.add(Item("mcp_server", source, str(location), name, key=key, data={
        "type": scrub.local(config.get("type") or ""),
        "cwd": scrub.local(config.get("cwd") or ""),
        "headers": headers,
        "headers_helper": helper,
        "command": command_text,
        "args": args,
        "env": env,
        "url": url,
        "secret_settings": secret_settings,
        "digest": whole,
    }))


def add_servers(result, source, location, servers, key_location=""):
    if servers is None:
        return
    if not isinstance(servers, dict):
        result.skip(location, "server list has an unexpected format", failed=True)
        return
    for name, config in capped(servers.items(), result, f"server list in {location}"):
        add_server(result, source, location, name, config, key_location)
