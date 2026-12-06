import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from detection.hybrid import priority_score, triage_band
from evaluation.day3_ranking import evaluate


def alert(record, level, anomaly, rarity):
    return dict(source_file="capture.csv", source_record=str(record), label="review",
                session_id="A", split="holdout", rule_id=str(level), scaled_level=level/16,
                wazuh_rule_score=level, wazuh_review=level >= 7, anomaly_score=anomaly,
                anomaly_review=anomaly >= 0.6, rule_description_rarity=rarity)


class RankingTests(unittest.TestCase):
    def test_dashboard_formula_and_boundaries(self):
        self.assertEqual(priority_score(0.5, 0.9, 0.75), 67.0)
        self.assertEqual([triage_band(x) for x in (39.9, 40, 64.9, 65)],
                         ["Lower priority", "Review", "Review", "Review first"])

    def test_fixed_budget_ties_use_numeric_record_and_ignore_input_order(self):
        rows = [alert(i, 5, 0.4, 0.5) for i in (10, 2, 3)]
        ranked, report = evaluate(rows, budget=2)
        reranked, repeated = evaluate(list(reversed(rows)), budget=2)
        self.assertEqual([r["source_record"] for r in ranked], ["2", "3", "10"])
        self.assertEqual(ranked, reranked)
        self.assertEqual(report, repeated)
        self.assertEqual(report["top_k_overlap"]["rules_hybrid"], 2)
        self.assertEqual(report["methods"]["hybrid"]["boundary_tied_total"], 3)
        self.assertEqual(report["methods"]["hybrid"]["boundary_tied_selected"], 2)
        self.assertEqual(report["methods"]["rules"]["review_rows"], 0)

    def test_order_changes_and_holdout_guard(self):
        rows = [alert(1, 5, 0.2, 0), alert(2, 4, 0.9, 1)]
        ranked, report = evaluate(rows, budget=1)
        self.assertEqual(ranked[0]["source_record"], "2")
        self.assertEqual(report["top_k_overlap"]["rules_hybrid"], 0)
        with self.assertRaises(ValueError):
            evaluate([dict(rows[0], split="reference")])
