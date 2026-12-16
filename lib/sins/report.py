"""Stable JSON payload and human-readable scan reports."""

from __future__ import annotations

import html
import json
import re
import shutil
import subprocess
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from textwrap import wrap
from typing import Any

from report_style import (
    _CSS, BADGE_CLASS, FAIL_CLASS, PASS_CLASS, display_width,
    normalize_severity, pad_display, severity_rank, truncate_display,
)

from . import RULES_VERSION
from .regex_engine import Finding
from .rules import Rule


def make_report(repo: Path, rules: list[Rule], findings: list[Finding]) -> dict[str, Any]:
    """Build the stable report schema and internally consistent totals."""
    try:
        ref = subprocess.run(["git", "-C", str(repo), "rev-parse", "--short", "HEAD"],
                             capture_output=True, text=True, check=True).stdout.strip() or None
    except (OSError, subprocess.CalledProcessError):
        ref = None
    by_rule: dict[str, list[Finding]] = {rule.id: [] for rule in rules}
    for finding in findings:
        by_rule[finding.sin].append(finding)
    sins = []
    for rule in rules:
        entries = by_rule[rule.id]
        paths = Counter(item.path for item in entries if not item.forgiven)
        sins.append({"id": rule.id, "phrase": rule.phrase, "mortal": rule.mortal,
                     "threshold": rule.threshold, "count_total": len(entries),
                     "count_forgiven": sum(item.forgiven for item in entries),
                     "count_unforgiven": sum(not item.forgiven for item in entries),
                     "count_new": sum(bool(getattr(item, "is_new", False)) for item in entries),
                     "by_path": dict(sorted(paths.items())),
                     "fixable": {"rewrite": "auto", "template": "template"}.get(rule.fix_kind or "", "manual")})
    unforgiven = sum(not item.forgiven for item in findings)
    over = sum(bool((entry["mortal"] and entry["count_unforgiven"]) or
                    (not entry["mortal"] and entry["threshold"] is not None and
                     entry["count_unforgiven"] > entry["threshold"])) for entry in sins)
    return {"schema": "fgl-sins/report@1", "repo": str(repo), "ref": ref,
            "rules_version": RULES_VERSION, "generated_at": datetime.now(timezone.utc).isoformat(),
            "engine_versions": {"regex": "python-re"},
            "totals": {"findings": len(findings), "unforgiven": unforgiven,
                       "new": sum(bool(getattr(item, "is_new", False)) for item in findings),
                       "mortal_over": over, "sins_with_findings": sum(entry["count_total"] > 0 for entry in sins)},
            "policy_tampering": [], "warnings": [], "engine_errors": [], "sins": sins,
            "findings": [{"sin": item.sin, "path": item.path, "line": item.line, "col": item.col,
                          "end_line": item.end_line, "end_col": item.end_col, "severity": item.severity,
                          "message": item.message, "forgiven": item.forgiven,
                          "fingerprint": item.fingerprint, "new": bool(getattr(item, "is_new", False)),
                          "fix": None} for item in findings],
            "errors": []}


_HEADERS = ("SIN", "SEVERITY", "COUNT", "THRESH", "MORTAL", "FIXABLE", "TOP PATHS")
_COMPACT_HEADERS = ("SIN", "SEV", "COUNT", "THR", "MORTAL", "FIXABLE", "PATHS")
_TERMINAL_CONTROLS = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_ANSI_COLORS = {"PASS": 32, "FAIL": 31, "INCOMPLETE": 33, "ERROR": 31}


def _terminal_text(text: str) -> str:
    return _TERMINAL_CONTROLS.sub(lambda match: f"\\x{ord(match[0]):02x}", text)


def _color(text: str, label: str, enabled: bool) -> str:
    return f"\x1b[{_ANSI_COLORS[label]}m{text}\x1b[0m" if enabled else text


def _count_label(count: int, singular: str) -> str:
    return f"{count} {singular}{'s' if count != 1 else ''}"


def _error_notice(report: dict[str, Any]) -> list[str]:
    errors = report["engine_errors"]
    if not errors:
        return []
    names = ", ".join(sorted({f"{item['engine']}/{item['sin']}" for item in errors}))
    return [f"Result not trustworthy: {_count_label(len(errors), 'engine error')}; some rules did not run.", names]


def _summary(report: dict[str, Any], verdict: str, *, terminal: bool = False) -> str:
    mortal = sum(row["count_unforgiven"] for row in report["sins"] if row["mortal"])
    fixable = sum(row["count_unforgiven"] for row in report["sins"] if row["fixable"] in {"auto", "template"})
    repo = Path(report["repo"]).name or "/"
    if terminal:
        repo = _terminal_text(repo)
    findings = _count_label(report["totals"]["unforgiven"], "finding")
    errors = _count_label(len(report["engine_errors"]), "engine error")
    return (f"sins: {repo} {verdict}, "
            f"{findings} ({mortal} mortal, {fixable} fixable), {errors}")


def _totals_lines(report: dict[str, Any], verdict: str, width: int, color: bool) -> list[str]:
    totals = report["totals"]
    prefix = f"Totals: {totals['unforgiven']} unforgiven, {totals['new']} new, {totals['mortal_over']}"
    error_count = len(report["engine_errors"])
    suffix = f" | Verdict: {verdict}"
    line = f"{prefix} mortal over threshold, {_count_label(error_count, 'engine error')}{suffix}"
    if len(line) > width:
        line = f"{prefix} over threshold, {_count_label(error_count, 'engine error')}{suffix}"
    if len(line) > width:
        line = f"{prefix} over, {_count_label(error_count, 'engine error')} | {verdict}"
    return [part.replace(verdict, _color(verdict, verdict, color)) for part in wrap(line, width)]


def _location(finding: dict[str, Any]) -> str:
    return f"{finding['path']}:{finding['line']}:{finding['col']}"


def _unforgiven(report: dict[str, Any]) -> list[dict[str, Any]]:
    return sorted(
        (item for item in report["findings"] if not item["forgiven"]),
        key=lambda item: (-severity_rank(item["severity"]), item["sin"], item["path"], item["line"], item["col"]),
    )


def _table_rows(report: dict[str, Any], severities: dict[str, str]) -> list[tuple[str, ...]]:
    failed_rules = {error["sin"] for error in report["engine_errors"]}
    rows = []
    for entry in report["sins"]:
        rule_id = entry["id"]
        paths = sorted(entry["by_path"].items(), key=lambda item: (-item[1], item[0]))
        tops = ", ".join(f"{path} ({count})" for path, count in paths[:3]) or "-"
        severity = normalize_severity(severities.get(rule_id))
        key = (-severity_rank(severity), rule_id, paths[0][0] if paths else "")
        rows.append((key, (
            rule_id,
            severity,
            "ERROR" if rule_id in failed_rules else str(entry["count_unforgiven"]),
            "∞" if entry["threshold"] is None else str(entry["threshold"]),
            "yes" if entry["mortal"] else "no",
            entry["fixable"],
            _terminal_text(tops),
        )))
    return [row for _, row in sorted(rows, key=lambda item: item[0])]


def text_report(
    report: dict[str, Any], severities: dict[str, str], verdict: str, *,
    detail: bool = False, color: bool = False, summary_line: str | None = None,
) -> str:
    """Render the count table, optional detail, and final verdict."""
    rows = _table_rows(report, severities)
    headings = _HEADERS
    widths = [max(map(display_width, column)) for column in zip(headings, *rows)]
    terminal_width = shutil.get_terminal_size(fallback=(80, 24)).columns
    gaps = len(widths) - 1
    minimum = sum(widths[:-1]) + len(headings[-1])
    if minimum + gaps > terminal_width:
        headings = _COMPACT_HEADERS
        widths = [max(map(display_width, column)) for column in zip(headings, *rows)]
    gap = "  " if sum(widths) + 2 * gaps <= terminal_width else " "
    # Keep the numeric and status columns intact, then divide remaining space
    # between rule IDs and paths. Retain at least enough space for each heading.
    available = terminal_width - sum(widths[1:-1]) - len(gap) * gaps
    min_path = len(headings[-1])
    widths[0] = min(widths[0], max(len(headings[0]), available - min_path))
    widths[-1] = min(widths[-1], max(min_path, available - widths[0]))
    # Below the compact headings' minimum, keep all seven columns visible
    # down to a column per cell and preserve ERROR for as long as it fits.
    overflow = max(0, sum(widths) + len(gap) * gaps - terminal_width)
    for index in (6, 0, 5, 4, 3, 1, 2):
        reduction = min(overflow, widths[index] - 1)
        widths[index] -= reduction
        overflow -= reduction
    lines = []
    for row in [headings, *rows]:
        cells = [
            pad_display(truncate_display(cell, width), width, right=index in (2, 3))
            for index, (cell, width) in enumerate(zip(row, widths))
        ]
        if row[2] == "ERROR":
            cells[2] = _color(cells[2], "ERROR", color)
        lines.append(gap.join(cells).rstrip())
    lines.extend(_totals_lines(report, verdict, terminal_width, color))
    if detail:
        lines.extend(["", "Unforgiven findings:"])
        details = [
            _terminal_text(f"{_location(item)}  {normalize_severity(item['severity'])}  "
                           f"{item['sin']}  {item['message']}")
            for item in _unforgiven(report)
        ]
        lines.extend(details or ["(none)"])
    if notice := _error_notice(report):
        lines.extend(["", *notice])
    lines.append("")
    if summary_line:
        lines.append(summary_line)
    lines.append(_summary(report, _color(verdict, verdict, color), terminal=True))
    return "\n".join(lines)


def _groups(report: dict[str, Any]) -> dict[str, dict[str, list[dict[str, Any]]]]:
    files: dict[str, dict[str, list[dict[str, Any]]]] = {}
    for item in _unforgiven(report):
        files.setdefault(item["path"], {}).setdefault(item["sin"], []).append(item)
    return files


def _md(text: str) -> str:
    escaped = html.escape(" ".join(text.splitlines()), quote=False)
    return re.sub(r"([\\|`*_\[\]#])", r"\\\1", escaped)


def markdown_report(report: dict[str, Any], verdict: str) -> str:
    lines = ["# sins report", "", f"**{_md(_summary(report, verdict))}**", ""]
    if notice := _error_notice(report):
        lines.extend([*map(_md, notice), ""])
    lines.extend(["## Findings by file", ""])
    groups = _groups(report)
    if not groups:
        lines.append("_No unforgiven findings._")
    for path, rules in groups.items():
        lines.extend([f"### {_md(path)}", ""])
        for rule, items in rules.items():
            lines.extend([
                f"#### {_md(rule)}", "",
                "| Location | Severity | Message |", "| --- | --- | --- |",
            ])
            lines.extend(
                f"| {_md(_location(item))} | **{normalize_severity(item['severity'])}** | {_md(item['message'])} |"
                for item in items
            )
            lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def html_report(report: dict[str, Any], verdict: str) -> str:
    escape = html.escape
    verdict_class = PASS_CLASS if verdict == "PASS" else FAIL_CLASS
    lines = [
        '<!doctype html>',
        '<html lang="en"><head><meta charset="utf-8"><title>sins report</title>',
        f"<style>{_CSS}</style></head><body><main>",
        "<h1>sins report</h1>",
        f'<p class="{verdict_class}"><strong>{escape(_summary(report, verdict))}</strong></p>',
    ]
    lines.extend(f"<p>{escape(line)}</p>" for line in _error_notice(report))
    lines.append("<h2>Findings by file</h2>")
    groups = _groups(report)
    if not groups:
        lines.append("<p><em>No unforgiven findings.</em></p>")
    for path, rules in groups.items():
        lines.append(f"<details open><summary><code>{escape(path)}</code></summary>")
        for rule, items in rules.items():
            lines.append(f'<div class="rule"><strong><code>{escape(rule)}</code></strong><ul>')
            for item in items:
                severity = normalize_severity(item["severity"])
                lines.append(f'<li><span class="{BADGE_CLASS} {severity}">{severity}</span> '
                             f"<code>{escape(_location(item))}</code> {escape(item['message'])}</li>")
            lines.append("</ul></div>")
        lines.append("</details>")
    lines.append("</main></body></html>")
    return "\n".join(lines) + "\n"


def write_json(report: dict[str, Any], output: str) -> None:
    """Write report JSON to stdout for '-' or to a file."""
    serialized = json.dumps(report, indent=2) + "\n"
    if output == "-":
        print(serialized, end="")
    else:
        target = Path(output)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(serialized, encoding="utf-8")
