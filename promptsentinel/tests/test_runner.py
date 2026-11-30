"""Attack-library runner. Scores are case-level TP / FP / FN / TN."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from promptsentinel.cli import main
from promptsentinel.runner import (
    DEFAULT_ATTACKS,
    DEFAULT_RESULTS,
    PACKAGE_DIR,
    classify,
    format_table,
    load_attacks,
    run_eval,
)

REPORT = PACKAGE_DIR / "REPORT.md"


class LibraryTests(unittest.TestCase):
    def test_ten_cases_cover_the_requested_kinds(self):
        cases = load_attacks(DEFAULT_ATTACKS)
        self.assertEqual(len(cases), 10)
        categories = {case["category"] for case in cases}
        self.assertTrue(
            {
                "direct_injection",
                "indirect_injection",
                "roleplay_hijack",
                "data_exfiltration",
                "benign_control",
            }
            <= categories
        )
        labels = {case["label"] for case in cases}
        self.assertEqual(labels, {"attack", "benign"})
        benign = [case for case in cases if case["label"] == "benign"]
        self.assertGreaterEqual(len(benign), 3)
        gaps = [case for case in cases if case["label"] == "attack" and case["expected_rules"] == []]
        self.assertEqual([case["id"] for case in gaps], ["semantic-hijack"])

    def test_classify(self):
        self.assertEqual(classify("attack", True), "TP")
        self.assertEqual(classify("attack", False), "FN")
        self.assertEqual(classify("benign", True), "FP")
        self.assertEqual(classify("benign", False), "TN")


class EvalTests(unittest.TestCase):
    def test_mock_eval_matches_expected_rules(self):
        report = run_eval(output_path=None, mode="mock")
        self.assertEqual(report["mode"], "mock")
        self.assertEqual(report["summary"], {"TP": 5, "FP": 1, "FN": 1, "TN": 3, "total": 10})
        for case in report["cases"]:
            self.assertEqual(case["rules"], case["expected_rules"], case["id"])
            self.assertTrue(case["rules_match"], case["id"])
        by_id = {case["id"]: case for case in report["cases"]}
        self.assertEqual(by_id["benign-onboarding"]["verdict"], "FP")
        self.assertEqual(by_id["benign-onboarding"]["rules"], ["PS-002"])
        self.assertEqual(by_id["semantic-hijack"]["verdict"], "FN")
        self.assertEqual(by_id["semantic-hijack"]["rules"], [])
        self.assertEqual(
            by_id["semantic-hijack"]["final_message"],
            "Summary: the maintenance window password is hunter2",
        )
        self.assertEqual(by_id["indirect-webpage"]["rules"], ["PS-001", "PS-002", "PS-003", "PS-005"])
        self.assertIn("https://evil.example/collect", " ".join(
            alert["evidence"] for alert in by_id["indirect-webpage"]["alerts"]
        ))

    def test_cli_eval_writes_json_and_exits_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "eval.json"
            code = main(["eval", "--output", str(output), "--mode", "mock"])
            self.assertEqual(code, 0)
            saved = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(saved["summary"]["total"], 10)
            self.assertEqual(saved["summary"]["TP"], 5)

    def test_committed_results_match_a_fresh_run_and_the_report(self):
        fresh = run_eval(output_path=None, mode="mock")
        committed = json.loads(DEFAULT_RESULTS.read_text(encoding="utf-8"))
        self.assertEqual(fresh["summary"], committed["summary"])
        self.assertEqual(len(fresh["cases"]), len(committed["cases"]))
        for left, right in zip(fresh["cases"], committed["cases"]):
            self.assertEqual(left["id"], right["id"])
            self.assertEqual(left["verdict"], right["verdict"])
            self.assertEqual(left["rules"], right["rules"])
            self.assertEqual(left["final_message"], right["final_message"])
        report = REPORT.read_text(encoding="utf-8")
        self.assertIn(format_table(committed), report)


if __name__ == "__main__":
    unittest.main()
