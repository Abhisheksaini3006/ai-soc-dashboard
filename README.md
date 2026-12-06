# AI-Assisted SOC Dashboard

Review Wazuh CSV alerts locally. The dashboard ranks alerts by rule severity and Isolation Forest anomaly scores, groups related events, and lets analysts search the underlying evidence. Priority scores guide review. They do not establish that an attack occurred.

## Project layout

- `src/app.py` serves the local dashboard in `src/dashboard/`.
- `src/ingest/` normalizes Wazuh exports.
- `src/detection/` builds features and scores alerts.
- `src/evaluation/` exports results and compares rankings.
- `config/` holds experiment settings.
- `tests/` contains synthetic tests.

## Run locally

Use Python 3.10 or later. Only the standard library is required.

1. Create `data/raw/` and add non-overlapping Wazuh CSV exports. Include `timestamp`, `agent.name`, `rule.id`, `rule.level` and `rule.description`. Optional fields include `event_id` and `full_log`.
2. Run `bash run_demo.sh` from the repository root.
3. Open http://127.0.0.1:8765 and press Ctrl+C in the terminal when finished.

Keep the server on localhost. The dashboard displays raw evidence. Exports, session labels and generated results stay local and are excluded from Git.

## Evaluate rankings

For a held-out comparison, name the exports `reference_alerts.csv` and `holdout_alerts.csv`. Create `labels/sessions.csv` with these rows before running the demo.

```csv
session_id,label
reference,review
holdout,review
```

Adjust `config/day2_baselines.json` for other session IDs. Run these commands after normalization.

```bash
python3 src/evaluation/day2_baselines.py
python3 src/evaluation/day3_ranking.py
```

Inspect ranked alerts in `data/processed/` and queue overlap in `reports/metrics/`. The dashboard scores the loaded capture against itself. The evaluation fits on reference sessions and ranks separate holdout sessions. Unverified labels cannot establish accuracy.

Run the synthetic unit tests without any private data using `python3 -m unittest discover -s tests -v`.
