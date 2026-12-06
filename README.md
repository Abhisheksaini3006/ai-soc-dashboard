# AI-Assisted SOC Dashboard

**Threat detection and investigation for Wazuh alert exports**

Wazuh generates alerts. This local dashboard helps a security operations center (SOC) analyst answer two questions when reviewing an export.

- **Which alert should I investigate first?** The dashboard ranks alerts by severity, unusual activity, and pattern rarity.
- **What evidence explains it?** Open a group of repeated events, inspect individual records, and trace them back to the original CSV.

In a [controlled SSH test](#ssh-investigation), an account lockout ranked **4th out of 460 alerts** under hybrid scoring. The analyst could then examine 41 failed sign-ins together.

**Python 3.10+** · **Standard library only** · **Offline CSV analysis**

## Quick start

Clone the repository with an account that has access, or download the ZIP and open the extracted folder. On Linux or macOS, run the following from the project root.

```bash
mkdir -p data/raw
# Place your Wazuh CSV exports in data/raw/ before starting.
bash run_demo.sh
```

Open [the dashboard](http://127.0.0.1:8765). Press **Ctrl+C** to stop the server. Restart the launcher after changing the input files.

<details>
<summary><strong>Try it without private logs</strong></summary>

In a fresh checkout, run this example from the project root. It creates 40 routine events and one failed login. The script uses exclusive file creation to protect existing files.

```bash
mkdir -p data/raw
python3 - <<'PY'
import csv

with open('data/raw/demo.csv', 'x', newline='') as output:
    writer = csv.writer(output)
    writer.writerow(['timestamp', 'agent.name', 'rule.id', 'rule.level', 'rule.description', 'event_id'])
    for second in range(40):
        writer.writerow([f'2025-01-01T12:00:{second:02d}Z', 'endpoint-01', 1001, 3, 'Session opened', 4624])
    writer.writerow(['2025-01-01T12:01:00Z', 'endpoint-01', 1002, 8, 'Failed login', 4625])
PY
bash run_demo.sh
```

Search for **4625** to find the failed login. Compare its severity and rarity with the routine events. A single failed login is a lead for review. It does not establish an intrusion. Move `demo.csv` out of the input folder before analyzing real exports.

</details>

## How the dashboard works

1. **Collect alerts.** In the lab, Wazuh monitored Windows and Kali Linux virtual machines during sign-ins, failed authentication attempts, software installations, and process execution. When activity matched a rule, Wazuh generated an alert. We exported those alerts as CSV files for offline analysis.
2. **Normalize the exports.** Python maps equivalent headers such as `rule.id` and `rule_id` to one field. Each normalized record keeps its source filename and original CSV record number. We reconciled known overlaps between lab exports to avoid counting the same event twice. The repository ships with an empty overlap list, so use non-overlapping files unless you configure specific pairs.
3. **Score each alert.** Wazuh supplies the rule level. Isolation Forest measures how unusual a combination of severity, rule frequency, description rarity, and event ID rarity looks relative to the reference data.
4. **Set the review order.** The hybrid score combines severity, anomaly score, and rarity. Filter the queue by host or review band, then inspect the explanation for a high-ranking alert.
5. **Investigate repeated activity.** The dashboard groups alerts from the same agent and session with the same rule description in fixed ten-minute windows. Open a group to inspect sample records. Evidence search returns up to six matches for a host, rule ID, event ID, account, process, or phrase. Check adjacent windows when an event falls near a boundary.

## SSH investigation

During an authorized SSH password-guessing test with Hydra, the Windows VM recorded **41 failed sign-ins in 50.77 seconds** (Event ID `4625`). Windows also recorded an account lockout (Event ID `4740`), which temporarily blocked sign-in for the affected account.

The dashboard grouped the 41 failures together. The lockout had a different rule description, so it appeared separately. An analyst could start with the lockout, identify the account, then compare nearby failures by host, time, and username. The failures involved more than one account. Their timing alone cannot establish that a password was guessed successfully.

For a source check, the lockout points to **record 119** in the full Windows export. In the normalized data and held-out rankings, `source_file` identifies the export and `source_record` counts data records starting at 1 after the header.

## How priority is calculated

| Signal | Weight | Meaning |
| --- | ---: | --- |
| Wazuh severity | 50% | Rule level divided by 16, capped at 1 |
| Isolation Forest | 30% | How unusual the alert appears relative to the reference data |
| Pattern rarity | 20% | How infrequently the rule ID and description occur relative to the most common values |

The dashboard multiplies the weighted sum by 100 and rounds to one decimal place. Scores of **65 or higher** appear under **Review first**, scores from **40 to below 65** under **Review**, and scores **below 40** under **Lower priority**.

### Worked example from the lockout

| Signal | Calculation | Points |
| --- | --- | ---: |
| Wazuh rule level 9 | 50 × (9 / 16) | 28.125 |
| Isolation Forest score | 30 × 0.654617 | 19.639 |
| Rule and description rarity | 20 × 1.0 | 20.000 |
| **Hybrid priority** | **Rounded to one decimal place** | **67.8 / 100** |

The lockout entered **Review first**. The score describes review priority, not the probability of compromise.

## Lab results

We used November sessions as the reference and held back **460 December alerts** across two sessions of 230 alerts each. The following results come from the private lab exports. The synthetic quick start demonstrates the workflow with different data.

| Method | Selection threshold | Alerts selected | Lockout rank |
| --- | --- | ---: | ---: |
| Wazuh severity | Rule level ≥ 7 | 6 | 4th |
| Isolation Forest | At or above the reference 90th percentile (≈ 0.60843) | 406 | 168th |
| Hybrid review | Score ≥ 40 | 460 | 4th |
| Hybrid review first | Score ≥ 65 | 6 | 4th |

**What would an analyst see in the first 20 alerts?** Wazuh and hybrid ranking returned the same 20 records in this run. Isolation Forest shared 14 of those records and placed the lockout outside the first 20. Ties at the cutoff make membership sensitive to record order.

The hybrid threshold of 40 included every alert, so it did not reduce the queue. Raising the cutoff to 65 narrowed the first pass to six records. The reference percentile also admitted most December alerts because it was calculated on earlier sessions. These figures measure workload and ranking agreement. All 460 labels remained provisional.

## Data and privacy

Use non-overlapping CSV exports with headers. Include `timestamp`, `agent.name`, `rule.id`, `rule.level`, and `rule.description`. Optional fields such as `event_id`, `user.name`, `process.name`, and `full_log` provide investigation context. The normalizer preserves displayed timestamps and leaves UTC blank when the export omits it.

The server binds to localhost by default. Keep it local because the interface can display raw evidence. Git ignores the data, labels, evidence, and reports directories. Review any files you share separately for hostnames, usernames, addresses, and credentials.

## Compare ranking methods

The interactive dashboard scores the current capture against itself. For a separate evaluation, fit the model on reference sessions and rank unseen holdout sessions using Wazuh severity, Isolation Forest, and the hybrid score.

1. Start with two independent exports in `data/raw/` named `reference_alerts.csv` and `holdout_alerts.csv`. Keep unrelated CSVs outside this folder.
2. Create `labels/sessions.csv` with the following contents. For other session IDs, update [the evaluation settings](config/day2_baselines.json) and use the session ID followed by an underscore in each filename.

```csv
session_id,label
reference,review
holdout,review
```

3. Run the comparison from the project root.

```bash
python3 src/ingest/normalize_wazuh_exports.py
python3 src/evaluation/day2_baselines.py
python3 src/evaluation/day3_ranking.py
```

| Output | What to inspect |
| --- | --- |
| `data/processed/wazuh_triage_ranked.csv` | Dashboard scores and source references generated by the launcher |
| `data/processed/wazuh_alert_clusters.csv` | Groups of related alerts generated by the launcher |
| `data/processed/day3_holdout_rankings.csv` | Each held-out alert's rank under all three methods |
| `reports/metrics/day3_ranking.json` | Review queue sizes and overlap among the top 20 alerts |

Queue overlap shows where methods agree. Measuring precision, recall, or false-positive reduction requires independently verified labels. The provisional `review` label cannot support those claims.

## Development

[Ingestion](src/ingest/) prepares the records. [Detection](src/detection/) builds features and scores alerts. [The Python server](src/app.py) serves the [dashboard](src/dashboard/), while [evaluation scripts](src/evaluation/) generate exports and compare rankings.

Run the [unit tests](tests/) without Wazuh or private data.

```bash
python3 -m unittest discover -s tests -v
```
