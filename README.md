**Not security reviewed. Do not rely on it to protect your computer.**

# AI Setup Check

A check-up for people who use AI apps at work. It reads the AI settings on a
Windows or macOS computer and reports risks in plain English. It changes
nothing in those apps, blocks nothing and is not antivirus. No scan results
leave the computer, and it makes no network calls.

**Status:** all five build milestones are written. Tested with made-up files,
including on hosted Windows and macOS build machines. Not yet run on a real
person's Windows computer or Mac, and not security reviewed.

## Install

The programs are unsigned, so Windows and macOS will warn you. Only use this on
test computers until a security review is done.

1. Open the latest successful run under this repository's **Actions** tab and
   download `AI-Setup-Check-Windows` or `AI-Setup-Check-macOS`.
2. Windows: unzip and open `AI Setup Check.exe`. If SmartScreen appears, choose
   **More info**, then **Run anyway**.
3. macOS (Apple silicon): unzip twice and open `AI Setup Check`. If macOS blocks
   it, allow it in **System Settings > Privacy & Security**.
4. In the window, choose **Install (checks every hour)**.

To remove it, open the program and choose **Uninstall**. That removes the hourly
check, the saved record and the program. Delete the download yourself.

## Run from source

Needs Python 3.10 or newer. No other packages.

To open the report window, with "Mark as expected" buttons and the checklist:

```bash
python -m aisetupcheck
```

To print the results instead:

```bash
python -m aisetupcheck scan
```

```bash
python -m aisetupcheck --json
```

The window needs Python with Tk. Checklist answers are saved on this computer
only, next to the record of earlier checks.

## Hourly check

```bash
python -m aisetupcheck schedule
```

```bash
python -m aisetupcheck unschedule
```

`unschedule` stops the hourly check and keeps the saved record.

This uses Windows Task Scheduler or a macOS launch agent, as the signed-in
person, with no administrator rights. It starts this copy of the program, so run
`schedule` again if you move the folder.

You get one notification for each new item that needs attention, even if it has
several findings. A plugin's servers and hooks count as separate items, so one
new plugin can give several notifications. If the very first check is an automatic one, you get a single
summary. The window shows when the last automatic check ran.

Not yet tried on real machines. On macOS, the automatic check may be refused
access to project folders in Documents, Desktop or Downloads; they would then be
listed as not checked.

## New, changed and expected

The first check records a starting point. After that, a server, hook, plugin or
extension that is new or altered is reported (rule 8) until you mark it as
expected or remove it.

A browser extension is listed once, with every browser and profile it is in, and
**Mark as expected** covers all of those. Installing it somewhere new, or giving
it more access, is reported again.

**Save report** in the window writes the results and your checklist answers to a
text file that you choose, so you can send it to a trainer. Your home folder is
written as `~`. The program never sends it anywhere.

Each finding has a reference. To accept one you meant to have, or undo that:

```bash
python -m aisetupcheck expected REFERENCE
```

```bash
python -m aisetupcheck unexpected REFERENCE
```

An accepted finding comes back if the item changes. A plugin update counts as a
change. A browser extension update counts only if what the extension may do
changes.

Anything that should have been checked and was not, such as a broken or very
large settings file, is shown before the findings. An automatic check notifies
you once when this first happens.

The record is kept on this computer only, in `%LOCALAPPDATA%\AISetupCheck`
(Windows) or `~/Library/Application Support/AISetupCheck` (macOS). It holds
fingerprints, not your settings.

## What it reads

| App | Read |
|---|---|
| Claude desktop | Local MCP servers in `claude_desktop_config.json`, including the `%LOCALAPPDATA%\Claude-Data` folder of a packaged Windows install |
| Claude Code | User, project, local and managed settings; MCP servers; hooks; permission rules; installed, synced and skills-folder plugins |
| Chrome and Edge | Each profile's extensions and their manifest permissions |

Project settings are read only for folders Claude Code already has on record.

## Rules

| Rule | Severity | Reports |
|---|---|---|
| 1 | High | A local MCP server given the home folder, a drive root or a parent of the home folder |
| 2 | Medium | A server started by a command that downloads code without an exact version |
| 3 | High | A password or key written in plain text (the value is not shown) |
| 4 | High | A server reached without HTTPS |
| 5 | High | Permission prompts bypassed, or shell commands broadly allowed |
| 6 | Medium | A hook that may contact the internet |
| 7 | Medium, Low if optional | A browser extension with access to all websites, or control of the browser |
| 8 | Medium | A server, hook, plugin or extension that is new or changed |

## Not checked

- Claude desktop extensions (where they are stored is not yet confirmed)
- A packaged (Microsoft Store style) Windows install whose settings are not in
  `%LOCALAPPDATA%\Claude-Data`
- Claude Code inside WSL on Windows
- A Claude Code config folder set only in a terminal
- Browsers started with a custom user data folder; beta and other browser versions
- Hooks in skill and agent headers, and bundled or remote plugin definitions
- Hooks whose behaviour cannot be told from their text, including every prompt,
  agent and tool hook, and most hooks that run a script
- What helper commands do (`apiKeyHelper`, `statusLine`, `headersHelper` and
  similar), which Claude Code runs by itself
- Which programs Docker Compose starts
- Anything past the size limits; this is shown as "could not be checked"
- Claude Code's sandbox setting that allows sandboxed commands without asking
- Whether a plugin, hook or server is switched off
- Settings on network shares (opening them would make a network call)
- Connectors and apps linked inside online AI accounts
- ChatGPT, Copilot, Cursor and VS Code settings
- What any program actually does when it runs
- Changes to the program a server starts, when its settings stay the same
- A secret replaced by another secret (this is not treated as a change)

Secret detection uses known key formats and setting names. It can miss a secret
stored under an unusual name or inside a web address path. Do not treat a report
as proof that a file holds no secrets, and check a report before sending it to
anyone.

The rules read settings and script text. They catch common cases, not every way
of writing a command. When in doubt they say so, which means some harmless
items are reported: a hook that only mentions `curl`, for example.

A mapped network drive or mounted network volume looks like a local folder, so
reading a project there does use the network.

## Development

```bash
python -m pip install pytest
```

```bash
python -m pytest
```

Apache-2.0. See `LICENSE`.
