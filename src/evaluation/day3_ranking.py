"""Evaluate the three rankings on the frozen Day 2 holdout."""
import csv
import json
import sys
from collections import Counter
from itertools import combinations
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from detection.hybrid import REVIEW, REVIEW_FIRST, priority_score, triage_band
from evaluation.day2_baselines import CONFIG, INPUT, compare

RANKINGS = ROOT / "data/processed/day3_holdout_rankings.csv"
RESULTS = ROOT / "reports/metrics/day3_ranking.json"
METHODS = {
    "rules": ("wazuh_rule_score", "wazuh_review"),
    "forest": ("anomaly_score", "anomaly_review"),
    "hybrid": ("hybrid_score", "hybrid_review"),
}


def source_key(row):
    return row["source_file"], int(row["source_record"])


def evaluate(rows, budget=20):
    """Compare review loads and exact top-k queues with one common tie-break."""
    if budget < 1 or not rows or any(r["split"] != "holdout" for r in rows):
        raise ValueError("Expected held-out rows and a positive review budget")
    if len({source_key(r) for r in rows}) != len(rows):
        raise ValueError("Source references must be unique")
    for row in rows:
        score = priority_score(row["scaled_level"], row["anomaly_score"], row["rule_description_rarity"])
        row.update(hybrid_score=score, hybrid_review=score >= REVIEW, hybrid_band=triage_band(score))

    k = min(budget, len(rows))
    queues = {}
    summary = {"rows": len(rows), "top_k": k, "labels": dict(Counter(r["label"] for r in rows)),
               "methods": {}, "by_session": {}, "top_k_overlap": {}}
    for method, (score, flag) in METHODS.items():
        ordered = sorted(rows, key=lambda r: (-r[score], *source_key(r)))
        for rank, row in enumerate(ordered, 1):
            row[method + "_rank"] = rank
        top = ordered[:k]
        queues[method] = {source_key(r) for r in top}
        boundary = top[-1][score]
        summary["methods"][method] = {
            "review_rows": sum(r[flag] for r in rows),
            "top_k_rule_ids": len({r["rule_id"] for r in top}),
            "boundary_score": boundary,
            "boundary_tied_total": sum(r[score] == boundary for r in rows),
            "boundary_tied_selected": sum(r[score] == boundary for r in top),
        }
    for a, b in combinations(queues, 2):
        summary["top_k_overlap"][a + "_" + b] = len(queues[a] & queues[b])
    for sid in sorted({r["session_id"] for r in rows}):
        subset = [r for r in rows if r["session_id"] == sid]
        summary["by_session"][sid] = {"rows": len(subset), **{
            method: sum(r[flag] for r in subset) for method, (_, flag) in METHODS.items()
        }}
    summary["hybrid_review_first"] = sum(r["hybrid_score"] >= REVIEW_FIRST for r in rows)
    summary["hybrid_bands"] = dict(Counter(r["hybrid_band"] for r in rows))
    summary["label_based_metrics"] = {
        "precision": None, "recall": None, "false_positive_rate": None, "precision_at_k": None,
        "reason": "This capture has no adjudicated per-alert outcomes."
    }
    return sorted(rows, key=lambda r: r["hybrid_rank"]), summary


def main():
    config = json.loads(CONFIG.read_text(encoding="utf-8"))
    with INPUT.open(newline="", encoding="utf-8-sig") as stream:
        scored, cutoff = compare(list(csv.DictReader(stream)), config)
    rows, summary = evaluate([row for row in scored if row["split"] == "holdout"])
    summary.update(reference_rows=len(scored) - len(rows), settings=config,
                   forest_review_cutoff=cutoff, hybrid_review_cutoff=REVIEW,
                   hybrid_review_first_cutoff=REVIEW_FIRST,
                   tie_break="source filename ascending, then numeric CSV record ascending")
    RANKINGS.parent.mkdir(parents=True, exist_ok=True)
    RESULTS.parent.mkdir(parents=True, exist_ok=True)
    with RANKINGS.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=rows[0])
        writer.writeheader()
        writer.writerows(rows)
    RESULTS.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"Evaluated {len(rows)} held-out alerts. Review counts:")
    for method, metrics in summary["methods"].items():
        print(method, metrics["review_rows"])


if __name__ == "__main__":
    main()
