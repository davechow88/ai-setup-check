"""Run every collector, then the rules."""

from . import rules
from .collectors import browsers, claude_code, claude_desktop
from .model import ScanResult

LIMITS = (
    ("Claude Code inside WSL on Windows", "not scanned"),
    ("Browsers started with a custom user data folder, and beta or other browser versions", "not scanned"),
    ("A Claude Code config folder set only in a terminal", "not seen"),
    ("Connectors and apps linked inside your online AI accounts", "answer the checklist instead"),
    ("ChatGPT, Copilot, Cursor and VS Code settings", "outside this version"),
    ("What a program actually does when it runs", "only its settings are read"),
    ("Changes to the program a server starts, when its settings stay the same", "not noticed"),
    ("A secret replaced by another secret", "not treated as a change"),
    ("Claude Code's sandbox setting that allows sandboxed commands without asking", "not checked"),
)


def scan(env):
    result = ScanResult()
    for label, collector in (
        ("Claude Code", claude_code), ("Claude desktop", claude_desktop), ("Chrome and Edge", browsers),
    ):
        result.reading = label
        try:
            collector.collect(env, result)
        except Exception as error:  # one bad file must never look like "safe"
            result.skip(label, f"check stopped early ({type(error).__name__})", failed=True)
    result.reading = ""
    rules.apply(result, env)
    return result
