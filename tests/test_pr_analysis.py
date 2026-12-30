"""Tests for pull-request issue comparison (lib/pr_analysis.py, bin/easyscan-pr)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import pr_analysis as pa


def issue(rule: str, file: str, line, message: str, source: str = "sonar", severity: str = "MAJOR") -> dict:
    return {"source": source, "rule": rule, "file": file, "line": line, "message": message,
            "severity": severity, "type": "CODE_SMELL", "status": "OPEN"}


def checklist(issues: list[dict], run=("sonar",), skipped=None, open_count=None) -> dict:
    return {
        "schema": "easyscan.issue-checklist/v2",
        "open_count": len(issues) if open_count is None else open_count,
        "sources_run": list(run),
        "sources_skipped": dict(skipped or {}),
        "issues": issues,
    }


def git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True,
                          text=True).stdout.strip()


class RepoFixture:
    """A tiny git repo: main commit, then a feature branch."""

    def __init__(self, root: Path) -> None:
        self.repo = root
        git(root, "init", "-q", "-b", "main")
        git(root, "config", "user.email", "t@example.invalid")
        git(root, "config", "user.name", "t")

    def write(self, name: str, text: str) -> None:
        (self.repo / name).write_text(text, encoding="utf-8")

    def commit(self, msg: str) -> str:
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "-m", msg)
        return git(self.repo, "rev-parse", "HEAD")


BASE_PY = "".join(f"x{i} = {i}\n" for i in range(1, 21))


class CompareTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.fx = RepoFixture(Path(self._tmp.name))
        self.fx.write("a.py", BASE_PY)
        self.fx.write("old_name.py", "def f():\n    return 1\n")
        self.base = self.fx.commit("base")
        git(self.fx.repo, "checkout", "-q", "-b", "feature")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def compare(self, base_cl: dict, head_cl: dict, **kw) -> dict:
        return pa.compare_checklists(base_cl, head_cl, repo=self.fx.repo, base_ref="main",
                                     head_ref="HEAD", **kw)

    def test_new_issue_on_changed_line_is_reported(self) -> None:
        lines = BASE_PY.splitlines()
        lines[4] = "x5 = eval('5')"
        self.fx.write("a.py", "\n".join(lines) + "\n")
        self.fx.commit("add issue")
        result = self.compare(checklist([issue("python:S1", "a.py", 10, "Old smell")]),
                              checklist([issue("python:S1", "a.py", 10, "Old smell"),
                                         issue("python:S5334", "a.py", 5, "Use of eval")]))
        self.assertEqual(result["verdict"], "fail")
        self.assertEqual(result["counts"]["new"], 1)
        self.assertEqual(result["counts"]["unchanged"], 1)
        self.assertEqual(result["new"][0]["rule"], "python:S5334")
        self.assertTrue(result["new"][0]["on_changed_line"])

    def test_same_issue_moved_by_inserted_lines_is_unchanged(self) -> None:
        self.fx.write("a.py", "# header\n# header 2\n" + BASE_PY)
        self.fx.commit("insert header")
        result = self.compare(checklist([issue("python:S1", "a.py", 10, "Old smell")]),
                              checklist([issue("python:S1", "a.py", 12, "Old smell")]))
        self.assertEqual(result["verdict"], "pass")
        self.assertEqual(result["counts"], {"new": 0, "fixed": 0, "unchanged": 1,
                                            "new_on_changed_lines": 0})

    def test_issue_in_renamed_file_is_unchanged(self) -> None:
        git(self.fx.repo, "mv", "old_name.py", "new_name.py")
        self.fx.commit("rename")
        result = self.compare(checklist([issue("python:S2", "old_name.py", 2, "Return constant")]),
                              checklist([issue("python:S2", "new_name.py", 2, "Return constant")]))
        self.assertEqual(result["verdict"], "pass")
        self.assertEqual(result["counts"]["unchanged"], 1)
        self.assertEqual(result["renames"], {"old_name.py": "new_name.py"})

    def test_fixed_issue_is_listed(self) -> None:
        self.fx.write("a.py", BASE_PY + "y = 1\n")
        self.fx.commit("append")
        result = self.compare(checklist([issue("python:S1", "a.py", 3, "Old smell")]), checklist([]))
        self.assertEqual(result["verdict"], "pass")
        self.assertEqual(result["counts"]["fixed"], 1)
        self.assertEqual(result["fixed"][0]["rule"], "python:S1")

    def test_duplicate_messages_use_multiset_matching(self) -> None:
        self.fx.write("a.py", BASE_PY + "y = 1\n")
        self.fx.commit("append")
        one = issue("python:S1", "a.py", 3, "Old smell")
        two = issue("python:S1", "a.py", 7, "Old smell")
        result = self.compare(checklist([one]), checklist([one, two]))
        self.assertEqual(result["counts"]["new"], 1)
        self.assertEqual(result["counts"]["unchanged"], 1)

    def test_new_issue_on_unchanged_line_is_new_but_flagged(self) -> None:
        self.fx.write("a.py", BASE_PY + "y = 1\n")
        self.fx.commit("append")
        result = self.compare(checklist([]), checklist([issue("python:S9", "a.py", 2, "Drift")]))
        self.assertEqual(result["counts"]["new"], 1)
        self.assertFalse(result["new"][0]["on_changed_line"])
        self.assertEqual(result["counts"]["new_on_changed_lines"], 0)

    def test_whitespace_only_message_change_matches(self) -> None:
        result = self.compare(checklist([issue("python:S1", "a.py", 3, "Old  smell")]),
                              checklist([issue("python:S1", "a.py", 3, "Old smell")]))
        self.assertEqual(result["counts"]["unchanged"], 1)


class CompletenessTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.fx = RepoFixture(Path(self._tmp.name))
        self.fx.write("a.py", BASE_PY)
        self.fx.commit("base")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def compare(self, base_cl, head_cl, base_ref="main") -> dict:
        return pa.compare_checklists(base_cl, head_cl, repo=self.fx.repo, base_ref=base_ref,
                                     head_ref="HEAD")

    def test_scanner_error_on_head_is_error_not_pass(self) -> None:
        result = self.compare(checklist([]), checklist([], skipped={"semgrep": "error: crashed"}))
        self.assertEqual(result["verdict"], "error")
        self.assertTrue(any("semgrep" in e for e in result["errors"]))

    def test_no_analyzer_ran_is_error(self) -> None:
        result = self.compare(checklist([], run=()), checklist([]))
        self.assertEqual(result["verdict"], "error")

    def test_different_analyzer_sets_is_error(self) -> None:
        result = self.compare(checklist([], run=("sonar", "ruff")), checklist([], run=("sonar",)))
        self.assertEqual(result["verdict"], "error")

    def test_truncated_issue_list_is_error(self) -> None:
        result = self.compare(checklist([], open_count=4), checklist([]))
        self.assertEqual(result["verdict"], "error")

    def test_missing_checklist_is_error(self) -> None:
        result = self.compare(None, checklist([]))
        self.assertEqual(result["verdict"], "error")

    def test_bad_git_ref_is_error(self) -> None:
        result = self.compare(checklist([]), checklist([]), base_ref="no-such-ref")
        self.assertEqual(result["verdict"], "error")

    def test_disabled_scanner_on_both_sides_is_not_error(self) -> None:
        result = self.compare(checklist([], skipped={"valgrind": "disabled"}),
                              checklist([], skipped={"valgrind": "disabled"}))
        self.assertEqual(result["verdict"], "pass")


class CliTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.fx = RepoFixture(self.root)
        self.fx.write("a.py", BASE_PY)
        self.fx.commit("base")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def run_cli(self, base_cl, head_cl) -> subprocess.CompletedProcess:
        bp = self.root / "base.json"
        hp = self.root / "head.json"
        if base_cl is None:
            bp.unlink(missing_ok=True)
        else:
            bp.write_text(json.dumps(base_cl), encoding="utf-8")
        hp.write_text(json.dumps(head_cl), encoding="utf-8")
        return subprocess.run(
            [sys.executable, str(ROOT / "bin" / "easyscan-pr"), "--repo", str(self.root),
             "--base", "main", "--head", "HEAD", "--base-issues", str(bp),
             "--head-issues", str(hp), "--json-out", str(self.root / "out.json"),
             "--md-out", str(self.root / "out.md")],
            capture_output=True, text=True, check=False)

    def test_cli_pass_fail_and_error_exit_codes(self) -> None:
        ok = self.run_cli(checklist([]), checklist([]))
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertEqual(json.loads((self.root / "out.json").read_text())["verdict"], "pass")
        self.assertIn("PASS", (self.root / "out.md").read_text())

        bad = self.run_cli(checklist([]), checklist([issue("python:S1", "a.py", 1, "New")]))
        self.assertEqual(bad.returncode, 3, bad.stderr)
        self.assertIn("python:S1", (self.root / "out.md").read_text())

        missing = self.run_cli(None, checklist([]))
        self.assertEqual(missing.returncode, 2)
        self.assertEqual(json.loads((self.root / "out.json").read_text())["verdict"], "error")
        self.assertIn("ERROR", (self.root / "out.md").read_text())

    def test_cli_invalid_json_is_error(self) -> None:
        (self.root / "base.json").write_text("{not json", encoding="utf-8")
        (self.root / "head.json").write_text(json.dumps(checklist([])), encoding="utf-8")
        proc = subprocess.run(
            [sys.executable, str(ROOT / "bin" / "easyscan-pr"), "--repo", str(self.root),
             "--base", "main", "--base-issues", str(self.root / "base.json"),
             "--head-issues", str(self.root / "head.json"),
             "--json-out", str(self.root / "out.json")],
            capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 2, proc.stderr)


class ReviewRegressionTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.fx = RepoFixture(Path(self._tmp.name))
        self.fx.write("a.py", BASE_PY)
        self.base = self.fx.commit("base")
        git(self.fx.repo, "checkout", "-q", "-b", "feature")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def compare(self, base_cl, head_cl, base_ref="main") -> dict:
        return pa.compare_checklists(base_cl, head_cl, repo=self.fx.repo, base_ref=base_ref,
                                     head_ref="HEAD")

    def test_diverged_base_uses_merge_base_not_base_tip(self) -> None:
        self.fx.write("a.py", BASE_PY + "feature = 1\n")
        self.fx.commit("feature change")
        git(self.fx.repo, "checkout", "-q", "main")
        self.fx.write("a.py", "main_only = 1\n" + BASE_PY)
        main_tip = self.fx.commit("main advances")
        git(self.fx.repo, "checkout", "-q", "feature")
        result = self.compare(checklist([]),
                              checklist([issue("python:S1", "a.py", 6, "On unchanged line"),
                                         issue("python:S2", "a.py", 21, "On feature line")]))
        self.assertEqual(result["merge_base"], self.base)
        self.assertNotEqual(result["merge_base"], main_tip)
        flags = {e["rule"]: e["on_changed_line"] for e in result["new"]}
        self.assertEqual(flags, {"python:S1": False, "python:S2": True})

    def test_malformed_sources_skipped_is_error(self) -> None:
        head = checklist([])
        head["sources_skipped"] = ["error: semgrep crashed"]
        self.assertEqual(self.compare(checklist([]), head)["verdict"], "error")

    def test_non_object_issue_entry_is_error(self) -> None:
        head = checklist([])
        head["issues"] = ["bad"]
        head["open_count"] = 1
        self.assertEqual(self.compare(checklist([]), head)["verdict"], "error")

    def test_issue_without_rule_is_error(self) -> None:
        bad = issue("", "a.py", 1, "x")
        self.assertEqual(self.compare(checklist([]), checklist([bad]))["verdict"], "error")

    def test_blank_sources_run_is_error(self) -> None:
        self.assertEqual(self.compare(checklist([]), checklist([], run=("",)))["verdict"], "error")

    def test_missing_or_invalid_open_count_is_error(self) -> None:
        for value in (None, "0", True, -1):
            head = checklist([])
            head["open_count"] = value
            self.assertEqual(self.compare(checklist([]), head)["verdict"], "error", value)
        head = checklist([])
        del head["open_count"]
        self.assertEqual(self.compare(checklist([]), head)["verdict"], "error")

    def test_filename_with_space_marks_changed_line(self) -> None:
        self.fx.write("has space.py", BASE_PY)
        self.fx.commit("add spaced file")
        lines = BASE_PY.splitlines()
        lines[3] = "x4 = 99"
        self.fx.write("has space.py", "\n".join(lines) + "\n")
        self.fx.commit("edit spaced file")
        result = self.compare(checklist([]), checklist([issue("python:S1", "has space.py", 4, "New")]))
        self.assertTrue(result["new"][0]["on_changed_line"])

    def test_filename_with_tab_marks_changed_line(self) -> None:
        name = "has\ttab.py"
        self.fx.write(name, BASE_PY)
        self.fx.commit("add tab file")
        lines = BASE_PY.splitlines()
        lines[3] = "x4 = 99"
        self.fx.write(name, "\n".join(lines) + "\n")
        self.fx.commit("edit tab file")
        result = self.compare(checklist([]), checklist([issue("python:S1", name, 4, "New")]))
        self.assertTrue(result["new"][0]["on_changed_line"])

    def test_external_diff_and_noprefix_config_do_not_hide_changed_lines(self) -> None:
        git(self.fx.repo, "config", "diff.external", "/bin/true")
        git(self.fx.repo, "config", "diff.noprefix", "true")
        lines = BASE_PY.splitlines()
        lines[3] = "x4 = 99"
        self.fx.write("a.py", "\n".join(lines) + "\n")
        self.fx.commit("edit")
        result = self.compare(checklist([]), checklist([issue("python:S1", "a.py", 4, "New")]))
        self.assertTrue(result["new"][0]["on_changed_line"])

    def test_non_utf8_content_does_not_crash(self) -> None:
        (self.fx.repo / "latin.py").write_bytes(b"# caf\xe9\nx = 1\n")
        self.fx.commit("latin-1 file")
        (self.fx.repo / "latin.py").write_bytes(b"# caf\xe9\nx = 2\n")
        self.fx.commit("edit latin-1 file")
        result = self.compare(checklist([]), checklist([issue("python:S1", "latin.py", 2, "New")]))
        self.assertEqual(result["verdict"], "fail")
        self.assertTrue(result["new"][0]["on_changed_line"])

    def test_new_duplicate_above_old_one_is_the_new_issue(self) -> None:
        lines = BASE_PY.splitlines()
        lines.insert(1, "dup = 1")
        self.fx.write("a.py", "\n".join(lines) + "\n")
        self.fx.commit("insert duplicate")
        old = issue("python:S1", "a.py", 8, "Same")
        moved_old = issue("python:S1", "a.py", 9, "Same")
        added = issue("python:S1", "a.py", 2, "Same")
        result = self.compare(checklist([old]), checklist([added, moved_old]))
        self.assertEqual(result["counts"]["new"], 1)
        self.assertEqual(result["new"][0]["line"], 2)
        self.assertTrue(result["new"][0]["on_changed_line"])

    def test_file_level_issue_on_changed_file(self) -> None:
        self.fx.write("a.py", BASE_PY + "y = 1\n")
        self.fx.commit("append")
        result = self.compare(checklist([]), checklist([issue("python:S1", "a.py", 0, "File issue")]))
        self.assertTrue(result["new"][0]["on_changed_line"])


class Round2RegressionTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.fx = RepoFixture(Path(self._tmp.name))
        self.fx.write("a.py", BASE_PY)
        self.fx.commit("base")
        git(self.fx.repo, "checkout", "-q", "-b", "feature")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def edit_line(self, name: str, index: int = 3) -> None:
        path = self.fx.repo / name
        lines = path.read_bytes().split(b"\n")
        lines[index] = b"x4 = 99"
        path.write_bytes(b"\n".join(lines))
        self.fx.commit("edit " + repr(name))

    def check_changed(self, name: str) -> None:
        self.fx.write(name, BASE_PY)
        self.fx.commit("add file")
        self.edit_line(name)
        result = pa.compare_checklists(
            checklist([]), checklist([issue("python:S1", name, 4, "New")]),
            repo=self.fx.repo, base_ref="main", head_ref="HEAD")
        self.assertEqual(result["verdict"], "fail", result["errors"])
        self.assertTrue(result["new"][0]["on_changed_line"], name)

    def test_quoted_filename_with_space_and_quote(self) -> None:
        self.check_changed('a " b.py')

    def test_filename_with_space_and_tab(self) -> None:
        self.check_changed("has space\ttab.py")

    def test_non_utf8_filename(self) -> None:
        name = os.fsdecode(b"caf\xe9.py")
        try:
            self.check_changed(name)
        except (UnicodeEncodeError, OSError) as exc:
            self.skipTest(f"file system rejects this name: {exc}")

    def test_form_feed_inside_added_line_does_not_fake_hunks(self) -> None:
        lines = BASE_PY.splitlines()
        lines[3] = "x4 = '\x0c@@ -1 +1,10 @@'"
        self.fx.write("a.py", "\n".join(lines) + "\n")
        self.fx.commit("form feed")
        result = pa.compare_checklists(
            checklist([]), checklist([issue("python:S1", "a.py", 10, "Elsewhere")]),
            repo=self.fx.repo, base_ref="main", head_ref="HEAD")
        self.assertFalse(result["new"][0]["on_changed_line"])

    def test_unicode_digit_line_does_not_crash(self) -> None:
        self.fx.write("a.py", BASE_PY + "y = 1\n")
        self.fx.commit("append")
        result = pa.compare_checklists(
            checklist([]), checklist([issue("python:S1", "a.py", "\u00b2", "Odd line")]),
            repo=self.fx.repo, base_ref="main", head_ref="HEAD")
        self.assertEqual(result["verdict"], "fail")


class Round3RegressionTests(unittest.TestCase):
    def test_cli_markdown_with_non_utf8_filename(self) -> None:
        name = os.fsdecode(b"caf\xe9.py")
        renamed = os.fsdecode(b"caf\xe9_new.py")
        escaped = "caf\\udce9.py"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fx = RepoFixture(root)
            try:
                fx.write("a.py", BASE_PY)
                (root / name).write_bytes(BASE_PY.encode())
                fx.commit("base with non-utf8 name")
                git(root, "checkout", "-q", "-b", "feature")
                git(root, "mv", name, renamed)
                fx.commit("rename")
            except (UnicodeEncodeError, OSError) as exc:
                self.skipTest(f"file system rejects this name: {exc}")
            (root / "base.json").write_text(json.dumps(checklist([])), encoding="utf-8")
            (root / "head.json").write_text(json.dumps(checklist([])), encoding="utf-8")
            env = dict(os.environ, LC_ALL="C.UTF-8", PYTHONIOENCODING="utf-8")
            cli = [sys.executable, str(ROOT / "bin" / "easyscan-pr"), "--repo", str(root),
                   "--base", "main", "--base-issues", str(root / "base.json"),
                   "--head-issues", str(root / "head.json")]
            proc = subprocess.run(
                [*cli, "--json-out", str(root / "out.json"), "--md-out", str(root / "out.md")],
                capture_output=True, text=True, check=False, env=env)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertNotIn("UnicodeEncodeError", proc.stderr)
            markdown = (root / "out.md").read_text(encoding="utf-8")
            self.assertIn("Verdict: PASS", markdown)
            self.assertIn(escaped, markdown)
            self.assertEqual(json.loads((root / "out.json").read_text())["renames"],
                             {name: renamed})
            stdout_only = subprocess.run(cli, capture_output=True, text=True, check=False, env=env)
            self.assertEqual(stdout_only.returncode, 0, stdout_only.stderr)
            self.assertNotIn("UnicodeEncodeError", stdout_only.stderr)
            self.assertIn(escaped, stdout_only.stdout)

    def test_backslash_in_filename_is_not_a_separator(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fx = RepoFixture(Path(tmp))
            fx.write("a.py", BASE_PY)
            fx.commit("base")
            git(fx.repo, "checkout", "-q", "-b", "feature")
            name = "with\\backslash.py"
            fx.write(name, BASE_PY)
            fx.commit("add")
            lines = BASE_PY.splitlines()
            lines[3] = "x4 = 99"
            fx.write(name, "\n".join(lines) + "\n")
            fx.commit("edit")
            result = pa.compare_checklists(
                checklist([]), checklist([issue("python:S1", name, 4, "New")]),
                repo=fx.repo, base_ref="main", head_ref="HEAD")
            self.assertTrue(result["new"][0]["on_changed_line"])


class SkipReasonShapeTests(unittest.TestCase):
    def test_non_text_skip_reasons_are_errors(self) -> None:
        for reason in ({"status": "error"}, ["error: crashed"], None, 3):
            head = checklist([], skipped={"semgrep": reason})
            problems = pa.checklist_problems(head, "head")
            self.assertTrue(problems, reason)
            self.assertIn("malformed skip reason", problems[0])

    def test_text_skip_reasons_disabled_and_unknown_are_not_errors(self) -> None:
        for reason in ("disabled", "unknown-scanner"):
            self.assertEqual(pa.checklist_problems(checklist([], skipped={"semgrep": reason}), "head"), [])


class Round4RegressionTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.fx = RepoFixture(Path(self._tmp.name))
        self.fx.write("a.py", BASE_PY)
        self.fx.commit("base")
        git(self.fx.repo, "checkout", "-q", "-b", "feature")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def compare(self, base_cl: dict, head_cl: dict) -> dict:
        return pa.compare_checklists(base_cl, head_cl, repo=self.fx.repo, base_ref="main",
                                     head_ref="HEAD")

    def test_explicit_null_sources_skipped_is_error(self) -> None:
        for side in ("base", "head"):
            bad = checklist([])
            bad["sources_skipped"] = None
            base_cl, head_cl = (bad, checklist([])) if side == "base" else (checklist([]), bad)
            result = self.compare(base_cl, head_cl)
            self.assertEqual(result["verdict"], "error", side)
            self.assertEqual(pa.exit_code(result), 2, side)
            self.assertTrue(any("malformed sources_skipped" in e for e in result["errors"]), side)

    def test_absent_sources_skipped_is_allowed(self) -> None:
        base_cl, head_cl = checklist([]), checklist([])
        del base_cl["sources_skipped"]
        del head_cl["sources_skipped"]
        result = self.compare(base_cl, head_cl)
        self.assertEqual(result["verdict"], "pass", result["errors"])
        self.assertEqual(pa.exit_code(result), 0)

    def test_dot_and_dot_space_file_paths_are_errors(self) -> None:
        for path in (".", "./ ", "./", "././"):
            result = self.compare(checklist([]), checklist([issue("python:S1", path, 1, "x")]))
            self.assertEqual(result["verdict"], "error", repr(path))
            self.assertEqual(pa.exit_code(result), 2, repr(path))


if __name__ == "__main__":
    unittest.main()

