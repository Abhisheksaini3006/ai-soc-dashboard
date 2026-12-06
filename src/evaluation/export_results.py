"""Export reproducible prototype rankings and heuristic clusters to project artifacts."""
from __future__ import annotations
import csv, json, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from app import EVENTS, CLUSTERS, summary

proc=ROOT/'data/processed'; metrics=ROOT/'reports/metrics'
proc.mkdir(parents=True,exist_ok=True);metrics.mkdir(parents=True,exist_ok=True)
fields=['evidence_ref','timestamp_display','timestamp_utc','agent_name','session_id','label','event_id','event_record_id','channel','provider_name','rule_id','rule_level','rule_description','file_path','process_name','user_name','raw_log','anomaly_score','anomaly_flag','rarity_score','priority_score','triage','explanation','source_file']
with (proc/'wazuh_triage_ranked.csv').open('w',newline='',encoding='utf-8') as f:
 w=csv.DictWriter(f,fieldnames=fields,extrasaction='ignore');w.writeheader();w.writerows(sorted(EVENTS,key=lambda x:-x['priority_score']))
cluster_fields=['incident_id','agent_name','session_id','start','end','family','count','priority_score','triage','anomaly_count','labels','evidence','limit']
with (proc/'wazuh_alert_clusters.csv').open('w',newline='',encoding='utf-8') as f:
 w=csv.DictWriter(f,fieldnames=cluster_fields,extrasaction='ignore');w.writeheader()
 for c in CLUSTERS:
  item=dict(c);item['labels']=';'.join(c['labels']);item['evidence']=';'.join(x['ref'] for x in c['evidence']);w.writerow(item)
with (metrics/'prototype_summary.json').open('w',encoding='utf-8') as f:
 json.dump(summary(),f,indent=2,ensure_ascii=False)
print(f'Exported {len(EVENTS)} ranked rows and {len(CLUSTERS)} heuristic clusters.')
print(f'Wrote {proc.relative_to(ROOT)} and {metrics.relative_to(ROOT)}.')
