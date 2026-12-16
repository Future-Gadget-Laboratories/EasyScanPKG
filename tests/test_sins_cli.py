"""CLI contract tests for sins."""

from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from sins.cli import _example_path, _run_examples, main
from sins.exitcodes import ERROR, FINDINGS, LOOP_STOP, OK, select_exit_code
from sins.rules import RuleError, load_rule
from report_style import display_width


RULE = '''id = "sample-sin"
version = 1
phrase = "leave a bad marker"
description = "sample"
language = "text"
severity = "major"
mortal = {mortal}
mortal_threshold = {threshold}
engine = "regex"
[paths]
include = ["**/*.txt"]
[match]
pattern = "bad"
[examples]
bad = ["bad"]
good = ["good"]
'''


def invoke(*args: str) -> tuple[int, str]:
    output = io.StringIO()
    with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
        return main(list(args)), output.getvalue()


def capture_scan(*args: str, tty: bool = False) -> tuple[int, str, str]:
    output = io.StringIO()
    errors = io.StringIO()
    with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors), \
            patch.object(output, "isatty", return_value=tty):
        code = main(["scan", *args])
    return code, output.getvalue(), errors.getvalue()


class CliTests(unittest.TestCase):
    def test_scan_exit_codes_threshold_any_and_engine_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            rules = Path(tmp) / "rules"
            rules.mkdir()
            rule = rules / "rule.toml"
            (repo / "sample.txt").write_text("bad\n", encoding="utf-8")
            rule.write_text(RULE.format(mortal="false", threshold=1), encoding="utf-8")
            self.assertEqual(invoke("scan", "--repo", str(repo), "--rules-dir", str(rules))[0], OK)
            self.assertEqual(invoke("scan", "--repo", str(repo), "--rules-dir", str(rules), "--fail-on", "any")[0], FINDINGS)
            (repo / "sample.txt").write_text("bad\nbad\n", encoding="utf-8")
            self.assertEqual(invoke("scan", "--repo", str(repo), "--rules-dir", str(rules))[0], FINDINGS)
            self.assertEqual(invoke("scan", "--repo", str(repo), "--rules-dir", str(rules), "--fail-on", "any")[0], FINDINGS)
            rule.write_text(RULE.format(mortal="true", threshold=20), encoding="utf-8")
            self.assertEqual(invoke("scan", "--repo", str(repo), "--rules-dir", str(rules))[0], FINDINGS)
            self.assertEqual(invoke("scan", "--repo", str(repo), "--rules-dir", str(rules), "--fail-on", "new")[0], ERROR)
            rule.write_text(RULE.format(mortal="true", threshold=0).replace('engine = "regex"', 'engine = "opengrep"'), encoding="utf-8")
            self.assertEqual(invoke("scan", "--repo", str(repo), "--rules-dir", str(rules))[0], ERROR)
            self.assertEqual(invoke("scan", "--repo", str(repo / "missing"))[0], ERROR)

    def test_rule_examples_follow_include_path_and_suffix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pack = Path(tmp) / "rules"
            pack.mkdir()
            for rule_id, language, include in (
                ("header-sin", "cpp", '["**/*.hpp"]'),
                ("nested-sin", "python", '["src/**/*.py"]'),
            ):
                rule = RULE.format(mortal="false", threshold=0).replace("sample-sin", rule_id)
                rule = rule.replace('language = "text"', f'language = "{language}"')
                rule = rule.replace('include = ["**/*.txt"]', f"include = {include}")
                (pack / f"{rule_id}.toml").write_text(rule, encoding="utf-8")
                self.assertEqual(invoke("test", "--rules-dir", str(pack), "--rule", rule_id)[0], OK)

            directory_rule = RULE.format(mortal="false", threshold=0).replace("sample-sin", "directory-sin")
            directory_rule = directory_rule.replace('include = ["**/*.txt"]', 'include = ["src/"]')
            (pack / "directory.toml").write_text(directory_rule, encoding="utf-8")
            self.assertEqual(invoke("test", "--rules-dir", str(pack), "--rule", "directory-sin")[0], OK)

    def test_example_paths_reject_absolute_and_parent_segments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pack = Path(tmp) / "rules"
            pack.mkdir()
            for rule_id, include in (("parent-sin", "../*.txt"), ("absolute-sin", "/tmp/*.txt")):
                rule = RULE.format(mortal="false", threshold=0).replace("sample-sin", rule_id)
                rule = rule.replace('include = ["**/*.txt"]', f'include = ["{include}"]')
                path = pack / f"{rule_id}.toml"
                path.write_text(rule, encoding="utf-8")
                self.assertEqual(invoke("test", "--rules-dir", str(pack), "--rule", rule_id)[0], ERROR)
                with self.assertRaisesRegex(RuleError, "unsafe example pattern"):
                    _example_path(load_rule(path))

            safe_rule = load_rule(pack / "parent-sin.toml")
            temp_dir = tempfile.TemporaryDirectory
            with patch("sins.cli.tempfile.TemporaryDirectory",
                       side_effect=lambda prefix: temp_dir(dir=tmp, prefix=prefix)):
                with patch("sins.cli._example_path", return_value=Path("../escaped.txt")):
                    with self.assertRaisesRegex(RuleError, "escapes temporary repo"):
                        _run_examples(safe_rule)
            self.assertFalse((Path(tmp) / "escaped.txt").exists())

    def test_count_list_version_and_json_outputs(self) -> None:
        rc, version_out = invoke("--version", "--json")
        self.assertEqual(rc, OK)
        self.assertIn("rules_version", json.loads(version_out))
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            (repo / "a.txt").write_text("bad\n", encoding="utf-8")
            rules = Path(tmp) / "rules"
            rules.mkdir()
            (rules / "r.toml").write_text(RULE.format(mortal="false", threshold=0), encoding="utf-8")
            (rules / "ast.toml").write_text(RULE.format(mortal="false", threshold=0).replace("sample-sin", "ast-sin")
                .replace('engine = "regex"', 'engine = "ast-grep"').replace('[match]\npattern = "bad"',
                '[match]\nrule = { kind = "except_clause" }'), encoding="utf-8")
            rc_count, count_out = invoke("count", "--repo", str(repo), "--rules-dir", str(rules),
                "--rule", "sample-sin", "--format", "json")
            self.assertEqual(rc_count, FINDINGS)
            report = json.loads(count_out)
            self.assertEqual(report["schema"], "fgl-sins/report@1")
            self.assertEqual(set(report), {
                "schema", "repo", "ref", "rules_version", "generated_at", "engine_versions",
                "totals", "policy_tampering", "warnings", "engine_errors", "sins", "findings", "errors",
            })
            self.assertEqual(report["totals"], {
                "findings": 1, "unforgiven": 1, "new": 0, "mortal_over": 1, "sins_with_findings": 1,
            })
            self.assertEqual(set(report["sins"][0]), {
                "id", "phrase", "mortal", "threshold", "count_total", "count_forgiven",
                "count_unforgiven", "count_new", "by_path", "fixable",
            })
            self.assertEqual(set(report["findings"][0]), {
                "sin", "path", "line", "col", "end_line", "end_col", "severity",
                "message", "forgiven", "fingerprint", "new", "fix",
            })
            for fmt in ("json", "html"):
                with self.subTest(fmt=fmt):
                    rc_dash, dash_out = invoke("scan", "--repo", str(repo), "--rules-dir", str(rules),
                        "--rule", "sample-sin", "--json", "-", "--format", fmt)
                    self.assertEqual(rc_dash, FINDINGS)
                    self.assertEqual(json.loads(dash_out)["totals"]["findings"], 1)
                    self.assertEqual(dash_out.count('"schema"'), 1)
            rc_list, list_out = invoke("list", "--repo", str(repo), "--rules-dir", str(rules))
            self.assertEqual(rc_list, OK)
            self.assertIn("ast-sin", list_out)
            self.assertEqual(invoke("scan", "--repo", str(repo), "--rules-dir", str(repo / "missing"))[0], ERROR)

    def test_omitted_threshold_is_unlimited_and_explicit_overrun_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            (repo / "sample.txt").write_text("bad\nbad\nbad\n", encoding="utf-8")
            rules = Path(tmp) / "rules"
            rules.mkdir()
            rule = rules / "rule.toml"
            without_threshold = RULE.format(mortal="false", threshold=0).replace("mortal_threshold = 0\n", "")
            rule.write_text(without_threshold, encoding="utf-8")
            self.assertEqual(invoke("scan", "--repo", str(repo), "--rules-dir", str(rules))[0], OK)
            rule.write_text(RULE.format(mortal="false", threshold=1), encoding="utf-8")
            self.assertEqual(invoke("scan", "--repo", str(repo), "--rules-dir", str(rules))[0], FINDINGS)

    def test_fail_on_new_does_not_create_json_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            output = Path(tmp) / "report.json"
            self.assertEqual(invoke("scan", "--repo", str(repo), "--fail-on", "new", "--json", str(output))[0], ERROR)
            self.assertFalse(output.exists())

    def test_json_file_also_prints_table_and_new_refuses_dangling_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            output = Path(tmp) / "report.json"
            rc, stdout = invoke("scan", "--repo", str(repo), "--json", str(output))
            self.assertEqual(rc, OK)
            self.assertRegex(stdout.splitlines()[0], r"^SIN\s+SEV(?:ERITY)?\s+COUNT\b")
            self.assertTrue(output.is_file())
            rule_dir = Path(tmp) / "pack" / "text"
            rule_dir.mkdir(parents=True)
            (rule_dir / "dangling.toml").symlink_to(rule_dir / "missing.toml")
            self.assertEqual(invoke("new", "dangling", "--language", "text", "--out", str(Path(tmp) / "pack"))[0], ERROR)

    def test_precedence_and_examples_and_scaffold(self) -> None:
        self.assertEqual((OK, FINDINGS, ERROR, LOOP_STOP), (0, 1, 2, 3))
        self.assertEqual(select_exit_code(error=True, loop_stop=True, findings=True), ERROR)
        self.assertEqual(select_exit_code(loop_stop=True, findings=True), LOOP_STOP)
        self.assertEqual(select_exit_code(findings=True), FINDINGS)
        self.assertEqual(select_exit_code(), OK)
        with tempfile.TemporaryDirectory() as tmp:
            old = Path.cwd()
            os.chdir(tmp)
            try:
                self.assertEqual(invoke("test")[0], OK)
                output, text = invoke("new", "fresh-rule", "--language", "text", "--out", str(Path(tmp) / "pack"))
                self.assertEqual(output, OK)
                created = Path(text.strip())
                self.assertEqual(invoke("test", "--rules-dir", str(created.parent.parent))[0], ERROR)
                self.assertEqual(invoke("new", "fresh-rule", "--language", "text", "--out", str(Path(tmp) / "pack"))[0], ERROR)
            finally:
                os.chdir(old)


class ScanOutputTests(unittest.TestCase):
    def setUp(self) -> None:
        working = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.repo = working / "demo"
        self.repo.mkdir()
        self.path = "界-cafe\u0301-with-a-long-name-<tag>|name.txt"
        (self.repo / self.path).write_text(
            "bad TODO\nbad bad\nbad # sins: forgive sample-sin -- accepted\n", encoding="utf-8")
        (self.repo / "a.txt").write_text("bad TODO\n", encoding="utf-8")
        rules = working / "rules"
        rules.mkdir()
        rule = RULE.format(mortal="true", threshold=0)
        rule = rule.replace("leave a bad marker", 'leave a bad marker | <tag>')
        (rules / "sample.toml").write_text(rule + '\n[fix]\nkind="template"\ntemplate="good"\n', encoding="utf-8")
        self.args = ("--repo", str(self.repo), "--rules-dir", str(rules),
                     "--rule", "todo-without-owner", "--rule", "sample-sin")

    def test_default_output_at_60_and_120_columns(self) -> None:
        fixtures = Path(__file__).parent / "fixtures"
        for width in (60, 120):
            with self.subTest(width=width), patch.dict(os.environ, {"COLUMNS": str(width), "TERM": "xterm"}):
                code, output, errors = capture_scan(*self.args)
                self.assertEqual(code, 1)
                self.assertEqual(errors, "")
                self.assertEqual(output, (fixtures / f"sins-scan-{width}.txt").read_text(encoding="utf-8"))
                self.assertNotIn("\x1b", output)
                self.assertNotIn("sins-summary", output)
                self.assertTrue(all(display_width(line) <= width for line in output.splitlines()[:-1]))
                header, major, minor = output.splitlines()[:3]
                self.assertEqual(major.index("yes"), minor.index("no", minor.index("∞")))
                self.assertEqual(header.index("TOP PATHS" if width == 120 else "PATHS"), major.index("界"))

    def test_color_requires_tty_and_respects_environment(self) -> None:
        for env, tty, expected in (
            ({"TERM": "xterm"}, True, True),
            ({"TERM": "xterm", "NO_COLOR": ""}, True, True),
            ({"TERM": "xterm", "NO_COLOR": "0"}, True, False),
            ({"TERM": "dumb"}, True, False),
            ({"TERM": "xterm"}, False, False),
        ):
            with self.subTest(env=env, tty=tty), patch.dict(os.environ):
                os.environ.pop("NO_COLOR", None)
                os.environ.update(env)
                os.environ["COLUMNS"] = "80"
                _, output, _ = capture_scan(*self.args, tty=tty)
                self.assertEqual("\x1b[" in output, expected)
                totals = next(line for line in output.splitlines() if line.startswith("Totals:"))
                self.assertTrue(totals.endswith("Verdict: \x1b[31mFAIL\x1b[0m" if expected else "Verdict: FAIL"))
                self.assertEqual(totals.count("\x1b["), 2 if expected else 0)

    def test_no_color_matches_uncolored_fixtures_on_a_tty(self) -> None:
        fixtures = Path(__file__).parent / "fixtures"
        for width in (60, 120):
            env = {"COLUMNS": str(width), "TERM": "xterm", "NO_COLOR": "1"}
            with self.subTest(width=width), patch.dict(os.environ, env):
                code, output, errors = capture_scan(*self.args, tty=True)
                self.assertEqual((code, errors), (FINDINGS, ""))
                self.assertEqual(output, (fixtures / f"sins-scan-{width}.txt").read_text(encoding="utf-8"))

    def test_narrow_terminal_keeps_table_rows_on_one_line(self) -> None:
        for width, table_width in ((40, 40), (13, 13), (8, 13)):
            with self.subTest(width=width), patch.dict(os.environ, {"COLUMNS": str(width)}):
                _, output, _ = capture_scan(*self.args)
                lines = output.splitlines()
                self.assertTrue(lines[3].startswith("Totals:"))
                self.assertTrue(all(display_width(line) <= table_width for line in lines[:3]))
                self.assertTrue(all(display_width(line) <= width for line in lines[3:-1]))

    def test_detail_lists_only_unforgiven_findings_in_order(self) -> None:
        _, output, _ = capture_scan(*self.args, "--detail")
        details = output.split("Unforgiven findings:\n")[1].split("\n\n")[0].splitlines()
        self.assertEqual(details, [
            "a.txt:1:1  MAJOR  sample-sin  leave a bad marker | <tag>",
            f"{self.path}:1:1  MAJOR  sample-sin  leave a bad marker | <tag>",
            f"{self.path}:2:1  MAJOR  sample-sin  leave a bad marker | <tag>",
            f"{self.path}:2:5  MAJOR  sample-sin  leave a bad marker | <tag>",
            "a.txt:1:5  MINOR  todo-without-owner  leave TODO notes without an owner",
            f"{self.path}:1:5  MINOR  todo-without-owner  leave TODO notes without an owner",
        ])
        self.assertEqual(output.splitlines()[-1], "sins: demo FAIL, 6 findings (4 mortal, 4 fixable), 0 engine errors")

    def test_markdown_and_html_group_and_escape_findings(self) -> None:
        _, markdown, _ = capture_scan(*self.args, "--format", "markdown")
        self.assertIn("**sins: demo FAIL", markdown)
        self.assertIn("### a.txt\n\n#### sample-sin", markdown)
        self.assertIn(r"&lt;tag&gt;\|name.txt:2:5 | **MAJOR** | leave a bad marker \| &lt;tag&gt;", markdown)
        self.assertNotIn("name.txt:3:1", markdown)
        _, html, _ = capture_scan(*self.args, "--format", "html")
        self.assertIn('<p class="fail"><strong>sins: demo FAIL', html)
        self.assertIn("<details open><summary><code>a.txt</code></summary>", html)
        self.assertIn('<div class="rule"><strong><code>sample-sin</code></strong>', html)
        self.assertIn('<span class="badge MAJOR">MAJOR</span>', html)
        self.assertIn("&lt;tag&gt;|name.txt:2:5</code> leave a bad marker | &lt;tag&gt;", html)
        self.assertNotIn("<tag>", html)
        self.assertNotIn("name.txt:3:1", html)

    def test_markdown_and_html_escape_terminal_controls(self) -> None:
        repo = self.repo.with_name("demo\x1b[0m")
        self.repo.rename(repo)
        path = repo / "alert\x1b[31m.txt"
        path.write_text("bad\n", encoding="utf-8")
        rules = Path(self.args[3])
        rule = RULE.format(mortal="true", threshold=0)
        rule = rule.replace("leave a bad marker", r"bad marker \u009b31m")
        (rules / "sample.toml").write_text(rule, encoding="utf-8")
        for fmt, backslash in (("markdown", r"\\"), ("html", "\\")):
            with self.subTest(fmt=fmt):
                code, output, errors = capture_scan("--repo", str(repo), *self.args[2:], "--format", fmt)
                self.assertEqual((code, errors), (FINDINGS, ""))
                self.assertNotIn("\x1b", output)
                self.assertNotIn("\x9b", output)
                self.assertIn(f"demo{backslash}x1b", output)
                self.assertEqual(output.count(f"alert{backslash}x1b"), 2)
                self.assertIn(f"bad marker {backslash}x9b31m", output)

    def test_summary_line_preserves_text_ending_and_json_stdout(self) -> None:
        expected = "sins-summary verdict=FAIL unforgiven=6 new=0 errors=0 exit=1"
        code, output, errors = capture_scan(*self.args, "--summary-line")
        self.assertEqual((code, errors), (1, ""))
        self.assertEqual(output.splitlines()[-2], expected)
        self.assertTrue(output.splitlines()[-1].startswith("sins: demo FAIL,"))
        for args in (("--json", "-"), ("--format", "json")):
            with self.subTest(args=args):
                code, stdout, stderr = capture_scan(*self.args, *args, "--summary-line")
                self.assertEqual(code, 1)
                self.assertEqual(json.loads(stdout)["totals"]["unforgiven"], 6)
                self.assertEqual(stderr, expected + "\n")

    def test_missing_ast_grep_marks_failed_rule_and_preserves_exit_precedence(self) -> None:
        stderr = ("sins: ast-grep failed for py-bare-except: ast-grep not installed at "
                  "/nonexistent/ast-grep; run `sins engines install`\n")
        repo_args = ("--repo", str(self.repo))
        todo_args = (*repo_args, "--rule", "todo-without-owner")
        single = self.repo.parent / "single"
        single.mkdir()
        (single / "a.txt").write_text("TODO\n", encoding="utf-8")
        single_args = ("--repo", str(single), "--rule", "todo-without-owner")
        with patch.dict(os.environ, {"SINS_AST_GREP": "/nonexistent/ast-grep", "COLUMNS": "80"}):
            code, output, errors = capture_scan(*todo_args)
            self.assertEqual((code, errors), (0, ""))
            self.assertEqual(output.splitlines()[-1], "sins: demo PASS, 2 findings (0 mortal, 0 fixable), 0 engine errors")
            for args, verdict, count, one_liner in (
                (repo_args, "INCOMPLETE", 0, "sins: demo INCOMPLETE, 0 findings (0 mortal, 0 fixable), 1 engine error"),
                (todo_args, "FAIL", 2, "sins: demo FAIL, 2 findings (0 mortal, 0 fixable), 1 engine error"),
                (self.args, "FAIL", 6, "sins: demo FAIL, 6 findings (4 mortal, 4 fixable), 1 engine error"),
                (single_args, "FAIL", 1, "sins: single FAIL, 1 finding (0 mortal, 0 fixable), 1 engine error"),
            ):
                summary = f"sins-summary verdict={verdict} unforgiven={count} new=0 errors=1 exit=2"
                for format_name in ("text", "markdown", "html"):
                    with self.subTest(count=count, format=format_name):
                        code, output, errors = capture_scan(
                            *args, "--rule", "py-bare-except", "--summary-line", "--format", format_name,
                        )
                        self.assertEqual(code, 2)
                        self.assertIn("Result not trustworthy: 1 engine error; some rules did not run.", output)
                        self.assertIn("ast-grep/py-bare-except", output)
                        self.assertIn(one_liner, output)
                        if format_name == "text":
                            self.assertEqual(errors, stderr)
                            row = next(line for line in output.splitlines() if line.startswith("py-bare-except"))
                            self.assertEqual(row.split()[2], "ERROR")
                            self.assertEqual(output.splitlines()[-2:], [summary, one_liner])
                        else:
                            self.assertEqual(errors, stderr + summary + "\n")


if __name__ == "__main__":
    unittest.main()
