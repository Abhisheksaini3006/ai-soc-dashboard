"""Run the frozen December 2 comparison on normalized Wazuh alerts."""
import csv
import json
import math
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from detection.alert_features import AlertFeatures
from detection.isolation_forest import fit_forest, score_forest

INPUT = ROOT / "data/interim/wazuh_events_normalized.csv"
CONFIG = ROOT / "config/day2_baselines.json"
SCORES = ROOT / "data/processed/day2_baseline_scores.csv"
SUMMARY = ROOT / "reports/metrics/day2_baselines.json"
EVIDENCE = ("source_file", "source_record", "session_id", "agent_name", "timestamp_display",
            "timestamp_utc", "label", "rule_id", "rule_level", "rule_description", "event_id",
            "event_record_id")
FEATURES = ("scaled_level", "rule_description_rarity", "event_id_rarity", "rule_id_rarity")


def wazuh_baseline(row, min_level):
    level = int(row["rule_level"])
    if not row["rule_id"].strip() or not 0 <= level <= 16:
        raise ValueError(f"Invalid Wazuh rule fields at {row['source_file']} record {row['source_record']}")
    return level, level >= min_level


def compare(rows, config):
    reference = set(config["reference_sessions"])
    holdout = set(config["holdout_sessions"])
    present = {row["session_id"] for row in rows}
    if not reference or not holdout or reference & holdout or present != reference | holdout:
        raise ValueError(f"Check session assignments against input sessions {sorted(present)}")
    reference_rows = [row for row in rows if row["session_id"] in reference]
    features = AlertFeatures(reference_rows)
    rules = [wazuh_baseline(row, config["rule_review_min_level"]) for row in rows]
    matrix = [features.transform(row, level) for row, (level, _) in zip(rows, rules)]
    reference_indices = [i for i, row in enumerate(rows) if row["session_id"] in reference]
    model = fit_forest([matrix[i] for i in reference_indices], trees=config["forest_trees"],
                       sample_size=config["forest_sample_size"], seed=config["forest_seed"])
    scores = score_forest(model, matrix)
    sorted_reference = sorted(scores[i] for i in reference_indices)
    q = config["reference_quantile"]
    if not 0 < q <= 1:
        raise ValueError("reference_quantile must be in (0, 1]")
    cutoff = sorted_reference[math.ceil(q * len(sorted_reference)) - 1]
    output = []
    for row, vector, (level, elevated), score in zip(rows, matrix, rules, scores):
        result = {k: row[k] for k in EVIDENCE}
        result.update(split="reference" if row["session_id"] in reference else "holdout",
                      wazuh_rule_score=level, wazuh_review=elevated,
                      anomaly_score=score, anomaly_review=score >= cutoff)
        result.update(zip(FEATURES, vector))
        output.append(result)
    return output, cutoff


def counts(rows):
    return {"rows": len(rows), "wazuh_review": sum(r["wazuh_review"] for r in rows),
            "anomaly_review": sum(r["anomaly_review"] for r in rows),
            "both_review": sum(r["wazuh_review"] and r["anomaly_review"] for r in rows)}


def main():
    config = json.loads(CONFIG.read_text(encoding="utf-8"))
    with INPUT.open(newline="", encoding="utf-8-sig") as stream:
        source = list(csv.DictReader(stream))
    rows, cutoff = compare(source, config)
    report = {
        "settings": config, "reference_score_cutoff_inclusive": cutoff,
        "by_split": {split: counts([r for r in rows if r["split"] == split])
                     for split in ("reference", "holdout")},
        "by_session": {sid: counts([r for r in rows if r["session_id"] == sid])
                       for sid in sorted({r["session_id"] for r in rows})},
        "labels": dict(Counter(r["label"] for r in rows)),
        "missing_fields": {k: sum(not r[k] for r in rows) for k in EVIDENCE},
    }
    SCORES.parent.mkdir(parents=True, exist_ok=True)
    SUMMARY.parent.mkdir(parents=True, exist_ok=True)
    with SCORES.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)
    SUMMARY.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Scored {len(rows)} alerts. Held-out counts: {report['by_split']['holdout']}")


if __name__ == "__main__":
    main()
