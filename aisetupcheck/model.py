"""Data shared by collectors, rules and reports.

Secrets are removed before anything is stored here.
"""

import hashlib
from dataclasses import dataclass, field

from .secrets import Scrubber

HIGH, MEDIUM, LOW = "high", "medium", "low"


@dataclass
class Item:
    """One thing that can be checked and, later, tracked for changes."""

    kind: str  # mcp_server, hook, permissions, env, plugin, browser_extension
    source: str  # claude_desktop, claude_code, chrome, edge
    location: str  # file or folder it came from
    name: str
    data: dict = field(default_factory=dict)
    key: str = ""  # stays the same when the item is edited or updated

    @property
    def id(self):
        return self.key or "|".join((self.kind, self.source, self.location, self.name))


@dataclass
class Finding:
    rule: int
    severity: str
    item: str
    location: str
    why: str
    action: str
    detail: str = ""
    item_id: str = ""
    variant: str = ""  # tells two findings of one rule on one item apart
    reference: str = ""  # what a person types; changes when the item changes

    @property
    def id(self):
        """Stays the same while the item changes."""
        text = f"{self.rule}|{self.item_id}|{self.variant}"
        return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:8]


class ScanResult:
    def __init__(self):
        self.items = []
        self.findings = []
        self.not_checked = []  # (what, reason)
        self.scrubber = Scrubber()
        self.expected = []  # findings the person has marked as expected
        self.fresh = set()  # ids of findings not reported by an earlier check
        self.first_check = False
        self._ids = {}
        self._skipped = set()
        self.reading = ""  # which app is being read
        self.incomplete = set()  # apps where something could not be read
        self.failures = set()  # (app, what) for each failed read
        self.oversize = set()  # things too large to check completely
        self.projects = None  # (file listing the projects, project folders)

    def add(self, item):
        seen = self._ids.get(item.id, 0) + 1
        self._ids[item.id] = seen
        if seen > 1:
            item.key = f"{item.id}#{seen}"
        self.items.append(item)

    def too_large(self, what, reason="too large to check completely"):
        """Unlike other gaps this is also a finding: anyone can pad a setting."""
        self.oversize.add(str(what))
        self.skip(what, reason, failed=True)

    def skip(self, what, reason, failed=False):
        """Record something not checked. failed means a read went wrong this time."""
        if failed and self.reading:
            self.incomplete.add(self.reading)
            self.failures.add((self.reading, str(what)))
        entry = (str(what), reason)
        if entry not in self._skipped:
            self._skipped.add(entry)
            self.not_checked.append(entry)
