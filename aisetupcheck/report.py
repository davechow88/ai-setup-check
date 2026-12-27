"""Plain-text and JSON output. Every string is scrubbed on the way out."""

import json
from dataclasses import asdict

from .scan import LIMITS

CHECKLIST = (
    "Is your work email connected to any AI app?",
    "Are your company files or cloud drive connected to any AI app?",
    "Can any AI agent send messages, buy things or delete files without asking you first?",
    "Do you use a personal AI account for company work?",
    "Have you pasted customer NRIC numbers or other personal data into an AI app?",
)


def as_data(result):
    clean = result.scrubber.clean
    counts = {}
    for item in result.items:
        counts[item.kind] = counts.get(item.kind, 0) + 1
    def plain(finding):
        data = {k: clean(v) if isinstance(v, str) else v for k, v in asdict(finding).items()}
        del data["item_id"], data["variant"], data["reference"]
        return {"reference": finding.reference or finding.id, "new_since_last_check": finding.id in result.fresh, **data}

    return {
        "first_check": result.first_check,
        "checked": counts,
        "could_not_check": [{"what": clean(w), "reason": clean(r)} for w, r in result.gaps],
        "findings": [plain(f) for f in result.findings],
        "marked_expected": [plain(f) for f in result.expected],
        "not_checked": [{"what": clean(w), "reason": clean(r)} for w, r in result.not_checked]
        + [{"what": w, "reason": r} for w, r in LIMITS],
        "checklist": list(CHECKLIST),
    }


def as_json(result):
    return json.dumps(as_data(result), indent=2)


def as_text(result):
    return text(as_data(result))


def text(data, commands=True, answers=None):
    """commands: include the references and the command that uses them."""
    lines = ["AI Setup Check", "Not security reviewed. Do not rely on it to protect your computer.", ""]
    checked = ", ".join(f"{n} {kind.replace('_', ' ')}" for kind, n in sorted(data["checked"].items()))
    lines.append(f"Looked at: {checked or 'no AI settings or extensions were found'}")
    if data["first_check"]:
        lines.append("This first check is the starting point. Later checks report what is new or changed.")
    if data["could_not_check"]:
        lines += ["", "COULD NOT BE CHECKED (there may be problems here):"]
        lines += [f"  - {e['what']}: {e['reason']}" for e in data["could_not_check"]]
        lines.append("")
    lines.append(f"Findings: {len(data['findings'])}")
    for f in data["findings"]:
        lines += [
            "",
            f"[{f['severity'].upper()}] {f['item']}",
            f"  {f['detail']}",
            f"  Why it matters: {f['why']}",
            f"  What to do: {f['action']}",
            f"  Where: {f['location']}",
        ] + ([f"  Reference: {f['reference']}"] if commands else [])
    if data["findings"] and commands:
        lines += ["", "If a finding is something you meant to have: python -m aisetupcheck expected REFERENCE"]
    if data["marked_expected"]:
        lines += ["", "Marked as expected (comes back if the item changes):"]
        lines += [f"  - {f['reference'] + '  ' if commands else ''}{f['item']}: {f['detail']}" for f in data["marked_expected"]]
    lines += ["", "NOT CHECKED (this does not mean safe):"]
    lines += [f"  - {e['what']}: {e['reason']}" for e in data["not_checked"]]
    lines += ["", "Ask yourself (yes/no):"]
    for number, question in enumerate(data["checklist"], 1):
        answer = (answers or {}).get(number)
        lines.append(f"  {number}. {question}" + (f"  Answer: {answer}" if answer else ""))
    return "\n".join(lines) + "\n"
