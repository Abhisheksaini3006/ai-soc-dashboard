import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from evaluation.day2_baselines import CONFIG, EVIDENCE, compare, wazuh_baseline
from ingest.normalize_wazuh_exports import session_for, unmatched


def event(session, level="3", rule="10", record="1"):
    row = dict.fromkeys(EVIDENCE, "")
    row.update(session_id=session, agent_name="endpoint", timestamp_display="2026-11-28T03:00:00",
               rule_id=rule, rule_description="Example alert", rule_level=level, label="review",
               source_file=session + ".csv", source_record=record, event_record_id=record,
               channel="Security")
    return row


class BaselineTests(unittest.TestCase):
    def setUp(self):
        self.config = dict(json.loads(CONFIG.read_text()), reference_sessions=["A"], holdout_sessions=["B"])
        self.rows = [event("A", str(2 + i % 8), str(i % 3), str(i + 1)) for i in range(30)]
        self.rows.append(event("B", "7", "unseen", "31"))

    def test_eval_rows_and_labels_do_not_affect_fit_or_threshold(self):
        before, cutoff = compare(self.rows, self.config)
        extra = [dict(self.rows[-1], source_record=str(100 + i)) for i in range(40)]
        changed = [dict(row, label="test") for row in self.rows + extra]
        after, cutoff2 = compare(changed, self.config)
        self.assertEqual(cutoff, cutoff2)
        for original, repeated in zip(before, after):
            self.assertEqual(dict(original, label="test"), repeated)
        self.assertEqual(before[-1]["rule_id_rarity"], 1)
        self.assertTrue(all(r["anomaly_review"] == (r["anomaly_score"] >= cutoff) for r in before))

    def test_rules_only_uses_native_level(self):
        self.assertEqual(wazuh_baseline(event("B", "6"), 7), (6, False))
        self.assertEqual(wazuh_baseline(event("A", "7", "999"), 7), (7, True))
        with self.assertRaises(ValueError):
            wazuh_baseline(event("B", ""), 7)

    def test_rejects_split_overlap_and_unassigned_rows(self):
        with self.assertRaises(ValueError):
            compare(self.rows, dict(self.config, holdout_sessions=["A", "B"]))
        with self.assertRaises(ValueError):
            compare(self.rows + [event("C")], self.config)

    def test_preserves_distinct_records_and_surplus_copies(self):
        a, b = event("A", record="41"), event("A", record="42")
        self.assertEqual(unmatched([a, a, b], [a], True), [a, b])
        blank = dict(a, event_record_id="")
        self.assertEqual(unmatched([blank], [blank], True), [blank])
        self.assertEqual(unmatched([blank, blank], [a], False), [blank])

    def test_unidentified_export_does_not_inherit_a_session(self):
        self.assertEqual(session_for("unidentified.csv", {}), ("", "review"))


if __name__ == "__main__":
    unittest.main()
