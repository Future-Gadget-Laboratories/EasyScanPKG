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
VIEWPORT_META = '<meta name="viewport" content="width=device-width, initial-scale=1">'

_CSS = """
:root{color-scheme:light dark;--es-fg:#1d1d1f;--es-bg:#fff;--es-h2-border:#ddd;--es-cell-border:#eee;--es-code-bg:#f4f4f5;--es-badge-fg:#fff;--es-blocker:#7a0c2e;--es-critical:#c0392b;--es-major:#a84300;--es-minor:#2471a3;--es-info:#5d6d7e;--es-unknown:#596566;--es-pass:#1e7b34;--es-fail:#b00020;--es-details-border:#ddd;--es-hint:#555;--es-changed:#8a4b00;--es-src:#595959}
body{font-family:system-ui,sans-serif;margin:2rem auto;max-width:1000px;color:var(--es-fg);background:var(--es-bg);line-height:1.45}
h1{font-size:1.5rem}h2{margin-top:2rem;border-bottom:1px solid var(--es-h2-border);padding-bottom:.3rem}
table{border-collapse:collapse}td,th{padding:.25rem .8rem;border-bottom:1px solid var(--es-cell-border);text-align:left}
th.n,td.n{text-align:right}code{background:var(--es-code-bg);padding:0 .25rem;border-radius:3px}
.badge{display:inline-block;min-width:4.5rem;text-align:center;color:var(--es-badge-fg);border-radius:3px;font-size:.8rem;padding:0 .3rem}
.BLOCKER{background:var(--es-blocker)}.CRITICAL{background:var(--es-critical)}.MAJOR{background:var(--es-major)}
.MINOR{background:var(--es-minor)}.INFO{background:var(--es-info)}.UNKNOWN{background:var(--es-unknown)}
.pass{color:var(--es-pass);font-weight:600}.fail{color:var(--es-fail);font-weight:600}
details{margin:.6rem 0;border-left:3px solid var(--es-details-border);padding-left:.7rem}summary{cursor:pointer;font-weight:600}
.rule{margin:.5rem 0 .5rem 1rem}.hint{color:var(--es-hint);font-size:.92rem}.changed{color:var(--es-changed);font-size:.85rem}
li{margin:.2rem 0}.src{color:var(--es-src);font-size:.85rem}
thead th{position:sticky;top:0;background:var(--es-bg)}
@media (prefers-color-scheme: dark){:root{--es-fg:#e8e8ea;--es-bg:#1d1f21;--es-h2-border:#555;--es-cell-border:#444;--es-code-bg:#303236;--es-badge-fg:#fff;--es-blocker:#a83257;--es-critical:#d95b50;--es-major:#d66a2e;--es-minor:#4798c8;--es-info:#9aabba;--es-unknown:#879696;--es-pass:#66c779;--es-fail:#ff6678;--es-details-border:#555;--es-hint:#bbb;--es-changed:#f2b65d;--es-src:#aaa}}
@media (max-width: 640px){body{margin:1rem}table{display:block;overflow-x:auto;max-width:100%}td,th,code,.src{overflow-wrap:anywhere}}
@media print{:root{--es-fg:#1d1d1f;--es-bg:#fff;--es-h2-border:#ddd;--es-cell-border:#eee;--es-code-bg:#f4f4f5;--es-badge-fg:#fff;--es-blocker:#7a0c2e;--es-critical:#c0392b;--es-major:#a84300;--es-minor:#2471a3;--es-info:#5d6d7e;--es-unknown:#596566;--es-pass:#1e7b34;--es-fail:#b00020;--es-details-border:#ddd;--es-hint:#555;--es-changed:#8a4b00;--es-src:#595959}body{color:var(--es-fg);background:var(--es-bg)}thead th{position:static}.badge{-webkit-print-color-adjust:exact;print-color-adjust:exact}details{break-inside:avoid;page-break-inside:avoid}}
"""


def style_tag() -> str:
    return f"<style>{_CSS}</style>"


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
