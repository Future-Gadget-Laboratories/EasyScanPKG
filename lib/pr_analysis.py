"""Compare two EasyScanPKG checklists (merge base vs pull-request head).

The local server is SonarQube Community Build, which analyzes only a project's
main branch. Branch and pull-request analysis is reproduced outside the server:
scan the merge base and the head as separate projects, export each checklist,
then compare them here. Issues are matched without line numbers so moved code
still matches, and base paths are mapped through git rename detection.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess  # nosec B404 - git runs with a fixed argument list, no shell
from collections import defaultdict
from collections.abc import Mapping
from pathlib import Path
from typing import Any

SCHEMA = "easyscan.pr-analysis/v1"
_REF_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/~^+@{}-]*")
_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_NUL = bytes([0])
_GIT = shutil.which("git") or "git"
_DIFF_CONFIG = ("-c", "core.quotePath=false", "-c", "diff.noprefix=false",
                "-c", "diff.mnemonicPrefix=false")


class GitError(Exception):
    """A git command failed or a ref was rejected."""


def _git_bytes(repo: Path, *args: str) -> bytes:
    try:
        proc = subprocess.run(  # nosec B603 - argument list, shell=False, refs validated
            [_GIT, "-C", str(repo), *_DIFF_CONFIG, *args],
            capture_output=True, check=False, timeout=120,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise GitError(f"cannot run git {args[0]}: {exc}") from exc
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", "replace").strip()[:200]
        raise GitError(f"git {args[0]} failed: {detail}")
    return proc.stdout


def _git(repo: Path, *args: str) -> str:
    """Git output decoded like file names, so non-UTF-8 names survive intact."""
    return os.fsdecode(_git_bytes(repo, *args))


def _git_paths_z(repo: Path, *args: str) -> list[str]:
    """NUL-separated paths, decoded the way the file system names them."""
    raw = _git_bytes(repo, *args)
    return [os.fsdecode(part) for part in raw.split(_NUL) if part]


def _check_ref(ref: str) -> str:
    if not ref or not _REF_RE.fullmatch(ref):
        raise GitError(f"invalid git ref {ref!r}")
    return ref


def resolve_commit(repo: Path, ref: str) -> str:
    return _git(repo, "rev-parse", "--verify", "--quiet", _check_ref(ref) + "^{commit}").strip()


def merge_base(repo: Path, base_ref: str, head_ref: str) -> str:
    return _git(repo, "merge-base", resolve_commit(repo, base_ref),
                resolve_commit(repo, head_ref)).strip()


def renames_and_changes(repo: Path, base: str, head: str) -> tuple[dict[str, str], set[str]]:
    """Return ({old base path: new head path}, set of head paths changed)."""
    parts = _git_paths_z(repo, "diff", "--no-ext-diff", "--no-textconv", "-M",
                         "--name-status", "-z", base, head, "--")
    renames: dict[str, str] = {}
    changed: set[str] = set()
    i = 0
    while i < len(parts):
        status = parts[i]
        width = 3 if status.startswith(("R", "C")) else 2
        if i + width > len(parts):
            raise GitError("unexpected end of git diff --name-status output")
        if width == 3:
            if status.startswith("R"):
                renames[parts[i + 1]] = parts[i + 2]
            changed.add(parts[i + 2])
        else:
            changed.add(parts[i + 1])
        i += width
    return renames, changed


_C_ESCAPES = {"a": 7, "b": 8, "t": 9, "n": 10, "v": 11, "f": 12, "r": 13, '"': 34, "\\": 92}


def _unquote_c(text: str) -> str:
    """Undo git C-style quoting of a path (surrounding double quotes)."""
    if not (len(text) >= 2 and text.startswith('"') and text.endswith('"')):
        return text
    body = text[1:-1]
    out = bytearray()
    i = 0
    while i < len(body):
        ch = body[i]
        if ch == "\\" and i + 1 < len(body):
            nxt = body[i + 1]
            if nxt in _C_ESCAPES:
                out.append(_C_ESCAPES[nxt])
                i += 2
                continue
            octal = body[i + 1:i + 4]
            if len(octal) == 3 and all(c in "01234567" for c in octal):
                out.append(int(octal, 8))
                i += 4
                continue
        out.extend(ch.encode("utf-8", "surrogateescape"))
        i += 1
    return os.fsdecode(bytes(out))


def _header_path(raw: str) -> str | None:
    target = raw[4:]
    target = target.removesuffix("\t")
    if target.startswith('"'):
        target = _unquote_c(target)
    if target == "/dev/null":
        return None
    return target.removeprefix("b/")


def _parse_hunks(text: str) -> dict[str, list[tuple[int, int, int, int]]]:
    """Group -U0 hunks by head path as (old_start, old_count, new_start, new_count)."""
    hunks: dict[str, list[tuple[int, int, int, int]]] = defaultdict(list)
    current: str | None = None
    in_hunk = False
    for raw in text.split("\n"):
        if raw.startswith("diff --git "):
            current, in_hunk = None, False
            continue
        if not in_hunk and raw.startswith("+++ "):
            current = _header_path(raw)
            continue
        match = _HUNK_RE.match(raw)
        if not match:
            continue
        in_hunk = True
        if current is None:
            continue
        old_start = int(match.group(1))
        old_count = 1 if match.group(2) is None else int(match.group(2))
        new_start = int(match.group(3))
        new_count = 1 if match.group(4) is None else int(match.group(4))
        hunks[current].append((old_start, old_count, new_start, new_count))
    return dict(hunks)


def _diff_hunks(repo: Path, base: str, head: str) -> dict[str, list[tuple[int, int, int, int]]]:
    text = _git(repo, "diff", "--no-ext-diff", "--no-textconv", "-M", "-U0", "--no-color",
                "--src-prefix=a/", "--dst-prefix=b/", base, head, "--")
    return _parse_hunks(text)


def changed_lines(repo: Path, base: str, head: str) -> dict[str, set[int]]:
    """Head-side line numbers added or modified between base and head."""
    result: dict[str, set[int]] = {}
    for path, items in _diff_hunks(repo, base, head).items():
        lines: set[int] = set()
        for _old_start, _old_count, new_start, new_count in items:
            lines.update(range(new_start, new_start + new_count))
        result[path] = lines
    return result


def line_mapping(repo: Path, base: str, head: str) -> dict[str, list[tuple[int, int, int, int]]]:
    """Hunks per head path, used by map_base_line to follow unchanged lines."""
    return {path: sorted(items) for path, items in _diff_hunks(repo, base, head).items()}


def map_base_line(
    mapping: dict[str, list[tuple[int, int, int, int]]], head_path: str, line: int | None
) -> int | None:
    """Head line corresponding to an unchanged base line, or None if the line changed."""
    if line is None:
        return None
    offset = 0
    for old_start, old_count, _new_start, new_count in mapping.get(head_path, []):
        # A zero-count hunk (pure insertion) sits after old_start.
        first_changed = old_start if old_count else old_start + 1
        if line < first_changed:
            break
        if old_count and line < old_start + old_count:
            return None
        offset += new_count - old_count
    return line + offset


def _norm_path(value: Any) -> str:
    text = str(value or "")
    while text.startswith("./"):
        text = text[2:]
    return text


def _norm_message(value: Any) -> str:
    return " ".join(str(value or "").split())


def _issue_entry_problems(issues: list[Any], label: str) -> list[str]:
    problems: list[str] = []
    bad_items = sum(1 for item in issues if not isinstance(item, Mapping))
    if bad_items:
        problems.append(f"{label} checklist has {bad_items} issue entries that are not objects")
    incomplete = sum(1 for item in issues if isinstance(item, Mapping) and not _issue_located(item))
    if incomplete:
        problems.append(f"{label} checklist has {incomplete} issues without a rule or file")
    return problems


def _issue_located(item: Mapping[str, Any]) -> bool:
    fields_ok = all(isinstance(item.get(field), str) and item.get(field).strip()
                    for field in ("rule", "file"))
    return bool(fields_ok) and _norm_path(item.get("file")).strip() not in ("", ".")


def _analyzer_problems(payload: Mapping[str, Any], label: str) -> list[str]:
    problems: list[str] = []
    run = payload.get("sources_run")
    if (not isinstance(run, list) or not run
            or not all(isinstance(item, str) and item.strip() for item in run)):
        problems.append(f"{label} checklist records no analyzer that ran")
    # An absent key means nothing was skipped; an explicit null is malformed.
    skipped = payload.get("sources_skipped", {})
    if not isinstance(skipped, Mapping):
        problems.append(f"{label} checklist has a malformed sources_skipped value")
        return problems
    for name, reason in sorted((skipped or {}).items(), key=lambda kv: str(kv[0])):
        if not isinstance(reason, str):
            problems.append(f"{label} analyzer {name} has a malformed skip reason ({reason!r})")
        elif reason.strip().lower().startswith("error"):
            problems.append(f"{label} analyzer {name} failed ({reason})")
    return problems


def _count_problems(payload: Mapping[str, Any], label: str) -> list[str]:
    total = payload.get("open_count")
    listed = len(payload["issues"])
    if isinstance(total, bool) or not isinstance(total, int) or total < 0:
        return [f"{label} checklist has no valid open_count"]
    if total != listed:
        return [(
            f"{label} checklist is incomplete or inconsistent: open_count {total} != "
            f"{listed} listed issues"
        )]
    return []


def checklist_problems(payload: Any, label: str) -> list[str]:
    """Reasons a checklist cannot be trusted as a complete analysis result."""
    if payload is None:
        return [f"{label} checklist is missing or unreadable"]
    if not isinstance(payload, Mapping) or not isinstance(payload.get("issues"), list):
        return [f"{label} checklist is not an EasyScanPKG checklist (no issues list)"]
    return (
        _issue_entry_problems(payload["issues"], label)
        + _analyzer_problems(payload, label)
        + _count_problems(payload, label)
    )


def _sources(payload: Mapping[str, Any]) -> set[str]:
    run = payload.get("sources_run")
    return {str(item).strip() for item in run} if isinstance(run, list) else set()


def _public(item: Mapping[str, Any], path: str) -> dict[str, Any]:
    return {
        "source": str(item.get("source") or "sonar"),
        "rule": str(item.get("rule") or "unknown"),
        "severity": str(item.get("severity") or ""),
        "file": path,
        "line": item.get("line"),
        "message": _norm_message(item.get("message")),
    }


def _key(item: Mapping[str, Any], path: str) -> tuple[str, str, str, str]:
    return (
        str(item.get("source") or "sonar"),
        str(item.get("rule") or "unknown"),
        path,
        _norm_message(item.get("message")),
    )


def _line_number(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.isascii() and value.isdigit():
        return int(value)
    return None


def _sort_key(entry: Mapping[str, Any]) -> tuple[str, int, str]:
    return (str(entry["file"]), _line_number(entry["line"]) or 0, str(entry["rule"]))


def _pick(
    bucket: list[dict[str, Any]],
    stage: str,
    path: str,
    head_line: int | None,
    mapping: dict[str, list[tuple[int, int, int, int]]],
) -> int | None:
    for pos, previous in enumerate(bucket):
        if stage == "any":
            return pos
        base_line = _line_number(previous["line"])
        if base_line is None or head_line is None:
            continue
        if stage == "same" and base_line == head_line:
            return pos
        if stage == "mapped" and map_base_line(mapping, path, base_line) == head_line:
            return pos
    return None


def _match(
    base_buckets: dict[tuple[str, str, str, str], list[dict[str, Any]]],
    head_items: list[tuple[str, dict[str, Any], Mapping[str, Any]]],
    mapping: dict[str, list[tuple[int, int, int, int]]],
) -> set[int]:
    """Pair head issues with base issues; return indexes of matched head issues.

    Preference order: the base issue's line maps through the diff to the head
    line; the line number is unchanged; anything else, in order. This keeps a
    new duplicate from taking the identity of an old issue that moved.
    """
    matched: set[int] = set()
    for stage in ("mapped", "same", "any"):
        for index, (path, entry, item) in enumerate(head_items):
            if index in matched:
                continue
            bucket = base_buckets.get(_key(item, path))
            if not bucket:
                continue
            pick = _pick(bucket, stage, path, _line_number(item.get("line")), mapping)
            if pick is None:
                continue
            previous = bucket.pop(pick)
            entry["base_file"] = previous["file"]
            entry["base_line"] = previous["line"]
            matched.add(index)
    return matched


def _classify(
    result: dict[str, Any],
    base_cl: Mapping[str, Any],
    head_cl: Mapping[str, Any],
    renames: dict[str, str],
    changed_files: set[str],
    lines: dict[str, set[int]],
    mapping: dict[str, list[tuple[int, int, int, int]]],
) -> dict[str, Any]:
    """Fill result with new, fixed and unchanged issues."""
    base_buckets: dict[tuple[str, str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for item in base_cl["issues"]:
        path = _norm_path(item.get("file"))
        base_buckets[_key(item, renames.get(path, path))].append(_public(item, path))

    head_items = []
    for item in head_cl["issues"]:
        path = _norm_path(item.get("file"))
        head_items.append((path, _public(item, path), item))
    matched = _match(base_buckets, head_items, mapping)

    new: list[dict[str, Any]] = []
    unchanged: list[dict[str, Any]] = []
    for index, (path, entry, item) in enumerate(head_items):
        if index in matched:
            unchanged.append(entry)
            continue
        line = _line_number(item.get("line"))
        if line is None or line == 0:
            entry["on_changed_line"] = True if path in changed_files else None
        else:
            entry["on_changed_line"] = line in lines.get(path, set())
        new.append(entry)
    fixed = [entry for bucket in base_buckets.values() for entry in bucket]

    new.sort(key=_sort_key)
    fixed.sort(key=_sort_key)
    unchanged.sort(key=_sort_key)
    result["new"] = new
    result["fixed"] = fixed
    result["unchanged"] = unchanged
    result["counts"] = {
        "new": len(new),
        "fixed": len(fixed),
        "unchanged": len(unchanged),
        "new_on_changed_lines": sum(1 for e in new if e.get("on_changed_line") is True),
    }
    result["verdict"] = "fail" if new else "pass"
    return result


def compare_checklists(
    base_cl: Any,
    head_cl: Any,
    *,
    repo: Path,
    base_ref: str,
    head_ref: str = "HEAD",
) -> dict[str, Any]:
    """Compare the merge-base checklist with the head checklist."""
    result: dict[str, Any] = {
        "schema": SCHEMA,
        "verdict": "error",
        "base_ref": base_ref,
        "head_ref": head_ref,
        "merge_base": None,
        "head_commit": None,
        "renames": {},
        "counts": {"new": 0, "fixed": 0, "unchanged": 0, "new_on_changed_lines": 0},
        "new": [],
        "fixed": [],
        "unchanged": [],
        "errors": [],
    }
    errors = checklist_problems(base_cl, "base") + checklist_problems(head_cl, "head")
    if not errors and _sources(base_cl) != _sources(head_cl):
        errors.append(
            "analyzers differ between base and head: "
            f"base ran {sorted(_sources(base_cl))}, head ran {sorted(_sources(head_cl))}"
        )
    renames: dict[str, str] = {}
    changed_files: set[str] = set()
    lines: dict[str, set[int]] = {}
    mapping: dict[str, list[tuple[int, int, int, int]]] = {}
    try:
        mb = merge_base(repo, base_ref, head_ref)
        head_commit = resolve_commit(repo, head_ref)
        renames, changed_files = renames_and_changes(repo, mb, head_commit)
        lines = changed_lines(repo, mb, head_commit)
        mapping = line_mapping(repo, mb, head_commit)
        result["merge_base"] = mb
        result["head_commit"] = head_commit
        result["renames"] = dict(sorted(renames.items()))
    except GitError as exc:
        errors.append(str(exc))
    if errors:
        result["errors"] = errors
        return result

    return _classify(result, base_cl, head_cl, renames, changed_files, lines, mapping)



def exit_code(result: Mapping[str, Any]) -> int:
    verdict = str(result.get("verdict"))
    if verdict == "pass":
        return 0
    if verdict == "fail":
        return 3
    return 2


def _cell(value: Any) -> str:
    text = str(value if value is not None else "-")
    text = text.replace("|", "\\|").replace("\n", " ").replace("\r", " ")
    # File names that are not valid UTF-8 arrive as lone surrogates; show them escaped.
    return text.encode("utf-8", "backslashreplace").decode("utf-8")


def _changed_text(flag: Any) -> str:
    if flag is True:
        return "yes"
    if flag is False:
        return "no"
    return "unknown"


def render_markdown(result: Mapping[str, Any]) -> str:
    verdict = str(result.get("verdict", "error")).upper()
    counts = result["counts"]
    tick = chr(96)
    base_ref = f"{tick}{_cell(result.get('base_ref'))}{tick}"
    merge = f"{tick}{_cell(result.get('merge_base'))}{tick}"
    head_ref = f"{tick}{_cell(result.get('head_ref'))}{tick}"
    head_commit = f"{tick}{_cell(result.get('head_commit'))}{tick}"
    out = [
        "# Pull-request analysis",
        "",
        f"**Verdict: {verdict}**",
        "",
        f"- Base ref: {base_ref} (merge base {merge})",
        f"- Head ref: {head_ref} ({head_commit})",
        (f"- New: {counts['new']} (on changed lines: {counts['new_on_changed_lines']}), "
         f"fixed: {counts['fixed']}, unchanged: {counts['unchanged']}"),
        "",
    ]
    if result.get("errors"):
        out += ["## Errors", "", "The comparison is incomplete, so this is not a pass.", ""]
        out += [f"- {_cell(e)}" for e in result["errors"]]
        out.append("")
        return "\n".join(out)
    if result.get("renames"):
        out += ["## Renamed files", ""]
        out += [f"- {tick}{_cell(k)}{tick} -> {tick}{_cell(v)}{tick}"
                for k, v in result["renames"].items()]
        out.append("")
    sections = (("New issues", "new", True), ("Fixed issues", "fixed", False),
                ("Unchanged issues", "unchanged", False))
    for title, name, extra in sections:
        rows = result.get(name) or []
        out += [f"## {title} ({len(rows)})", ""]
        if not rows:
            out += ["None.", ""]
            continue
        cols = ["Severity", "Source", "Rule", "File", "Line"]
        if extra:
            cols.append("On changed line")
        cols.append("Message")
        out.append("| " + " | ".join(cols) + " |")
        out.append("|" + "---|" * len(cols))
        for e in rows:
            cells = [e.get("severity"), e.get("source"), e.get("rule"), e.get("file"), e.get("line")]
            if extra:
                cells.append(_changed_text(e.get("on_changed_line")))
            cells.append(e.get("message"))
            out.append("| " + " | ".join(_cell(c) for c in cells) + " |")
        out.append("")
    return "\n".join(out)
