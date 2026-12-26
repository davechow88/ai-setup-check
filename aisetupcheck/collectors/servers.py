"""Turn an MCP server entry into an Item with secrets removed."""

from ..model import Item
from ..safe import as_dict, as_list


def add_server(result, source, location, name, config, key_location=""):
    if not isinstance(config, dict):
        result.skip(f"server '{result.scrubber.clean(name)}' in {location}", "unexpected format")
        return
    scrub = result.scrubber
    secret_settings = []
    command = config.get("command")
    command_text = ""
    args, arg_secrets = scrub.args(as_list(config.get("args")))
    if isinstance(command, str) and command:
        command_text, found = scrub.text(command)
        if found:
            secret_settings.append("command")
    secret_settings += arg_secrets

    env, headers = {}, {}
    for block in ("env", "headers"):
        for key, value in as_dict(config.get(block)).items():
            safe, found = scrub.pair(key, value)
            if found:
                secret_settings.append(f"{block}.{key}")
            (env if block == "env" else headers)[str(key)] = safe

    url = ""
    if isinstance(config.get("url"), str):
        url, found = scrub.text(config["url"])
        if found:
            secret_settings.append("url")

    oauth_secret = as_dict(config.get("oauth")).get("clientSecret")
    if oauth_secret and scrub.pair("clientSecret", oauth_secret)[1]:
        secret_settings.append("oauth.clientSecret")
    helper = scrub.text(str(config.get("headersHelper") or ""))[0]

    name = scrub.clean(name)
    key = "|".join(("mcp_server", source, str(key_location or location), name))
    result.add(Item("mcp_server", source, str(location), name, key=key, data={
        "type": scrub.clean(config.get("type") or ""),
        "cwd": scrub.clean(config.get("cwd") or ""),
        "headers": headers,
        "headers_helper": helper,
        "command": command_text,
        "args": args,
        "env": env,
        "url": url,
        "secret_settings": [scrub.clean(n) for n in secret_settings],
    }))


def add_servers(result, source, location, servers, key_location=""):
    if servers is None:
        return
    if not isinstance(servers, dict):
        result.skip(location, "server list has an unexpected format")
        return
    for name, config in servers.items():
        add_server(result, source, location, name, config, key_location)
