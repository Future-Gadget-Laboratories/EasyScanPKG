"""Report schema and count reconciliation tests."""

from __future__ import annotations

import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from report_style import display_width, pad_display, truncate_display
from sins.regex_engine import Finding
from sins.report import html_report, make_report, text_report
from sins.rules import load_rule


class ReportTests(unittest.TestCase):
    def test_html_uses_shared_styles_and_viewport(self) -> None:
        doc = html_report(make_report(Path.cwd(), [], []), "PASS")
        self.assertIn('<meta name="viewport" content="width=device-width, initial-scale=1">', doc)
        self.assertIn("--es-bg:#fff", doc)
        self.assertIn("@media screen and (prefers-color-scheme: dark)", doc)

    def test_path_counts_and_totals_reconcile(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "rule.toml"
            path.write_text('''id="sample-rule"\nversion=1\nphrase="avoid sample"\ndescription="sample"\nlanguage="text"\nseverity="minor"\nmortal=false\nmortal_threshold=1\nengine="regex"\n[match]\npattern="bad"\n[examples]\nbad=["bad"]\ngood=["good"]\n''', encoding="utf-8")
            rule = load_rule(path)
            findings = [Finding(rule.id, "a.txt", 1, 1, 1, 4, rule.phrase, rule.severity),
                        Finding(rule.id, "b.txt", 3, 2, 3, 5, rule.phrase, rule.severity)]
            report = make_report(Path(tmp), [rule], findings)
            entry = report["sins"][0]
            self.assertEqual(sum(entry["by_path"].values()), entry["count_unforgiven"])
            self.assertEqual(report["totals"]["findings"], 2)
            self.assertEqual(report["totals"]["unforgiven"], 2)
            self.assertEqual(report["totals"]["mortal_over"], 1)
            with patch.dict("os.environ", {"COLUMNS": "80"}):
                self.assertEqual(
                    text_report(report, {rule.id: rule.severity}, "FAIL").splitlines()[0].split(),
                    ["SIN", "SEVERITY", "COUNT", "THRESH", "MORTAL", "FIXABLE", "TOP", "PATHS"],
                )

    def test_top_paths_fit_at_80_columns_with_single_column_gaps(self) -> None:
        rule = load_rule(Path(__file__).resolve().parents[1] / "lib/sins/rules/python/py-open-without-encoding.toml")
        findings = [Finding(rule.id, path, 1, 1, 1, 4, rule.phrase, rule.severity) for path in ("a.py", "b.py")]
        with tempfile.TemporaryDirectory() as tmp:
            report = make_report(Path(tmp), [rule], findings)
        for width, paths in ((80, "a.py (1), b.py (1)"), (79, "a.py (1), b.py (…")):
            with self.subTest(width=width), patch.dict("os.environ", {"COLUMNS": str(width)}):
                header, row = text_report(report, {rule.id: rule.severity}, "PASS").splitlines()[:2]
                self.assertIn("TOP PATHS", header)
                self.assertTrue(row.endswith(paths), row)
                self.assertEqual(display_width(row), width)

    def test_terminal_columns_use_display_width(self) -> None:
        self.assertEqual(display_width("∞界e\u0301"), 4)
        self.assertEqual(pad_display("∞界e\u0301", 5), "∞界e\u0301 ")
        self.assertEqual(truncate_display("e\u0301界tail", 4), "e\u0301界…")
        self.assertEqual(truncate_display("界tail", 2), "…")

    def test_fixable_metadata_and_unlimited_threshold(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "rule.toml"
            path.write_text('''id="sample-rule"\nversion=1\nphrase="avoid sample"\ndescription="sample"\nlanguage="text"\nseverity="minor"\nmortal=false\nengine="regex"\n[match]\npattern="bad"\n[examples]\nbad=["bad"]\ngood=["good"]\n''', encoding="utf-8")
            rule = load_rule(path)
            rules = [rule, replace(rule, id="template-rule", fix_kind="template"),
                     replace(rule, id="rewrite-rule", fix_kind="rewrite")]
            report = make_report(Path(tmp), rules, [])
            entries = {entry["id"]: entry for entry in report["sins"]}
            self.assertIsNone(entries["sample-rule"]["threshold"])
            self.assertEqual(entries["sample-rule"]["fixable"], "manual")
            self.assertEqual(entries["template-rule"]["fixable"], "template")
            self.assertEqual(entries["rewrite-rule"]["fixable"], "auto")


if __name__ == "__main__":
    unittest.main()
