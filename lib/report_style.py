"""Shared styles and display helpers for human-readable scan reports."""

from __future__ import annotations

import re
import unicodedata
from typing import Any

from scanners.gate import SEVERITY_RANK

SEVERITY_ORDER = tuple(sorted(SEVERITY_RANK, key=SEVERITY_RANK.__getitem__, reverse=True))
UNKNOWN = "UNKNOWN"
BADGE_CLASS = "badge"
SUCCESS_CLASS = "pass"
FAIL_CLASS = "fail"

_TERMINAL_CONTROLS = re.compile(r"[\x00-\x1f\x7f-\x9f]")

_CSS = """
body{font-family:system-ui,sans-serif;margin:2rem auto;max-width:1000px;color:#1d1d1f;background:#fff;line-height:1.45}
h1{font-size:1.5rem}h2{margin-top:2rem;border-bottom:1px solid #ddd;padding-bottom:.3rem}
table{border-collapse:collapse}td,th{padding:.25rem .8rem;border-bottom:1px solid #eee;text-align:left}
th.n,td.n{text-align:right}code{background:#f4f4f5;padding:0 .25rem;border-radius:3px}
.badge{display:inline-block;min-width:4.5rem;text-align:center;color:#fff;border-radius:3px;font-size:.8rem;padding:0 .3rem}
.BLOCKER{background:#7a0c2e}.CRITICAL{background:#c0392b}.MAJOR{background:#a84300}
.MINOR{background:#2471a3}.INFO{background:#5d6d7e}.UNKNOWN{background:#596566}
.pass{color:#1e7b34;font-weight:600}.fail{color:#b00020;font-weight:600}
details{margin:.6rem 0;border-left:3px solid #ddd;padding-left:.7rem}summary{cursor:pointer;font-weight:600}
.rule{margin:.5rem 0 .5rem 1rem}.hint{color:#555;font-size:.92rem}.changed{color:#8a4b00;font-size:.85rem}
li{margin:.2rem 0}.src{color:#595959;font-size:.85rem}
"""


def normalize_severity(raw: Any) -> str:
    severity = str(raw or "").upper()
    return severity if severity in SEVERITY_RANK else UNKNOWN


def severity_rank(raw: Any) -> int:
    return SEVERITY_RANK.get(normalize_severity(raw), 0)


def escape_terminal_controls(text: str) -> str:
    """Render control characters as visible hexadecimal escapes."""
    return _TERMINAL_CONTROLS.sub(lambda match: f"\\x{ord(match[0]):02x}", text)


def _char_width(char: str) -> int:
    if unicodedata.combining(char) or unicodedata.category(char) in {"Mn", "Me", "Cf"}:
        return 0
    return 2 if unicodedata.east_asian_width(char) in {"W", "F"} else 1


def display_width(text: str) -> int:
    """Count terminal columns, treating ambiguous characters as narrow."""
    return sum(map(_char_width, text))


def pad_display(text: str, width: int, *, right: bool = False) -> str:
    spaces = " " * max(0, width - display_width(text))
    return spaces + text if right else text + spaces


def truncate_display(text: str, width: int) -> str:
    """Fit text to width using a one-column ellipsis for omitted text."""
    if width <= 0:
        return ""
    if display_width(text) <= width:
        return text
    remaining = width - 1
    for index, char in enumerate(text):
        remaining -= _char_width(char)
        if remaining < 0:
            return text[:index] + "…"
    return text
