"""Local SOC alert triage dashboard. Start with: python3 src/app.py"""
from __future__ import annotations
import csv, json, math, os, re
from collections import Counter, defaultdict
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs
from detection.isolation_forest import fit_scores
from detection.alert_features import AlertFeatures
from detection.hybrid import priority_score, triage_band

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / 'data/interim/wazuh_events_normalized.csv'
HTML = ROOT / 'src/dashboard/index.html'
HOST = os.environ.get('SOC_DASHBOARD_HOST', '127.0.0.1')
PORT = int(os.environ.get('SOC_DASHBOARD_PORT', '8765'))


def number(value, default=0.0):
    try: return float(value)
    except (TypeError, ValueError): return default


def load_events():
    if not DATA.exists(): return []
    with DATA.open(encoding='utf-8-sig', newline='') as f:
        rows = list(csv.DictReader(f))
    features = AlertFeatures(rows)
    matrix = [features.transform(row, number(row['rule_level'])) for row in rows]
    anomaly=fit_scores(matrix)
    # A transparent alert ranking: rule severity, anomaly score, and pattern rarity.
    # This is triage ranking, not a maliciousness probability.
    for i,x in enumerate(rows):
        x['_index']=i+1
        x['evidence_ref']=x['event_record_id'] or f"row-{i+1:04d}"
        x['anomaly_score']=round(anomaly[i],4)
        rarity=matrix[i][1]
        x['rarity_score']=round(rarity,4)
        x['priority_score']=priority_score(matrix[i][0], anomaly[i], rarity)
        level=number(x['rule_level'])
        x['rule_cue']='High rule level' if level>=12 else ('Elevated rule level' if level>=7 else 'Rule alert')
        x['anomaly_cue']='Unusual alert pattern' if anomaly[i]>=.60 else 'Common alert pattern'
        if rarity>=.8: x['explanation']='Rare rule/description in this capture; inspect source evidence.'
        elif level>=7: x['explanation']=f"Rule level {int(level)} contributes to priority; validate the event details."
        else: x['explanation']='Priority is based on this alert’s rule level and capture frequency.'
        x['triage']=triage_band(x['priority_score'])
    # contamination is deliberately a display choice for surfacing a manageable top slice
    scores=sorted(x['anomaly_score'] for x in rows)
    cutoff=scores[max(0, math.ceil(len(scores)*.90)-1)] if scores else 1
    for x in rows: x['anomaly_flag']=x['anomaly_score']>=cutoff
    return rows

EVENTS=load_events()


def dt_key(row):
    for value in (row.get('timestamp_utc'), row.get('timestamp_display')):
        if value:
            try: return datetime.fromisoformat(value.replace('Z','+00:00')).timestamp()
            except ValueError:
                try: return datetime.strptime(value, '%b %d, %Y @ %H:%M:%S.%f').timestamp()
                except ValueError: pass
    return 0


def incidents():
    # Heuristic clusters: same endpoint + session + rule description within 10 minutes.
    bins=defaultdict(list)
    for x in EVENTS:
        t=dt_key(x); bucket=int(t//600) if t else x['_index']
        family=x['rule_description'] or f"Rule {x['rule_id']}"
        bins[(x['agent_name'],x['session_id'],bucket,family)].append(x)
    out=[]
    for i,(key,items) in enumerate(bins.items(),1):
        items.sort(key=lambda x:dt_key(x))
        top=max(items,key=lambda x:x['priority_score'])
        out.append({'incident_id':f'CL-{i:03d}','agent_name':key[0],'session_id':key[1],
          'start':items[0]['timestamp_display'],'end':items[-1]['timestamp_display'],
          'family':key[3],'count':len(items),'priority_score':top['priority_score'],
          'triage':top['triage'],'anomaly_count':sum(1 for x in items if x['anomaly_flag']),
          'labels':sorted(set(x['label'] for x in items)),
          'evidence':[{'ref':x['evidence_ref'],'time':x['timestamp_display'],'rule_id':x['rule_id'],'level':x['rule_level'],'description':x['rule_description']} for x in items[:8]],
          'limit':'Heuristic time-and-rule cluster; not a confirmed security incident.'})
    return sorted(out,key=lambda x:(-x['priority_score'],-x['count']))

CLUSTERS=incidents()

def summary():
    agents=Counter(x['agent_name'] for x in EVENTS)
    desc=Counter(x['rule_description'] for x in EVENTS)
    levels=Counter(int(number(x['rule_level'])) for x in EVENTS)
    return {'total_alerts':len(EVENTS),'hosts':len(agents),'sessions':len(set(x['session_id'] for x in EVENTS)),
      'clusters':len(CLUSTERS),'ranked_top_slice':sum(x['anomaly_flag'] for x in EVENTS),
      'labels':'All captured records are provisional review labels; no ground-truth classes are confirmed.',
      'top_rules':[{'name':k or 'Unspecified rule','count':v} for k,v in desc.most_common(8)],
      'level_counts':[{'level':k,'count':v} for k,v in sorted(levels.items())],
      'hosts_data':[{'name':k,'count':v} for k,v in agents.items()],
      'priority_mix':{k:sum(x['triage']==k for x in EVENTS) for k in ['Review first','Review','Lower priority']},
      'cutoff_note':'Anomaly highlight uses the 90th-percentile cut point for a review queue; ties may place slightly more than 10% in the queue. It is not a validated threshold.'}


def filtered_events(query):
    items=EVENTS
    host=query.get('host',['all'])[0]
    if host!='all': items=[x for x in items if x['agent_name']==host]
    q=query.get('q',[''])[0].strip().lower()
    if q: items=[x for x in items if q in ' '.join(x.get(k,'') for k in ['rule_description','agent_name','rule_id','event_id','session_id','file_path','process_name','user_name','raw_log']).lower()]
    triage=query.get('triage',['all'])[0]
    if triage!='all': items=[x for x in items if x['triage']==triage]
    return sorted(items,key=lambda x:(-x['priority_score'],dt_key(x)))

STOP={'what','happened','show','find','tell','me','the','for','from','with','alerts','alert','events','event','highest','top','priority','please','summarize'}
def answer(query):
    terms=[w.lower() for w in re.findall(r'[A-Za-z0-9_-]+',query) if w.lower() not in STOP]
    candidates=EVENTS
    if terms:
        candidates=[x for x in EVENTS if all(term in ' '.join(x.get(k,'') for k in ['rule_description','agent_name','rule_id','event_id','session_id','file_path','process_name','user_name','raw_log']).lower() for term in terms)]
    if any(w in query.lower() for w in ('highest','top','priority')) and not terms: candidates=EVENTS
    candidates=sorted(candidates,key=lambda x:-x['priority_score'])[:6]
    if not candidates:
        return {'answer':'I could not find matching records in the collected evidence. Try a host name, rule ID, event ID, or phrase from a rule description.','evidence':[],'mode':'Evidence-only search; no outside facts are added.'}
    summary_text='Found '+str(len(candidates))+' matching record'+('s' if len(candidates)!=1 else '')+'. All rows are provisional review data; these matches do not confirm malicious activity.'
    evidence=[{'ref':x['evidence_ref'],'agent':x['agent_name'],'time':x['timestamp_display'],'rule_id':x['rule_id'],'level':x['rule_level'],'description':x['rule_description'],'file_path':x.get('file_path',''),'process_name':x.get('process_name',''),'user_name':x.get('user_name',''),'priority':x['priority_score']} for x in candidates]
    return {'answer':summary_text,'evidence':evidence,'mode':'Evidence-only search; no outside facts are added.'}

class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def send_json(self,obj,status=200):
        data=json.dumps(obj,ensure_ascii=False).encode()
        self.send_response(status); self.send_header('Content-Type','application/json; charset=utf-8'); self.send_header('Content-Length',str(len(data))); self.end_headers(); self.wfile.write(data)
    def do_GET(self):
        u=urlparse(self.path)
        if u.path=='/':
            data=HTML.read_bytes(); self.send_response(200); self.send_header('Content-Type','text/html; charset=utf-8'); self.send_header('Content-Length',str(len(data))); self.end_headers(); self.wfile.write(data); return
        if u.path=='/api/summary': return self.send_json(summary())
        if u.path=='/api/events':
            q=parse_qs(u.query); items=filtered_events(q); page=max(1,int(q.get('page',['1'])[0])); size=min(100,max(10,int(q.get('size',['40'])[0])))
            return self.send_json({'total':len(items),'page':page,'size':size,'events':items[(page-1)*size:page*size]})
        if u.path=='/api/incidents':
            q=parse_qs(u.query); clusters=CLUSTERS; host=q.get('host',['all'])[0]
            if host!='all': clusters=[c for c in clusters if c['agent_name']==host]
            return self.send_json({'total':len(clusters),'incidents':clusters[:150]})
        return self.send_json({'error':'Not found'},404)
    def do_POST(self):
        if self.path!='/api/ask': return self.send_json({'error':'Not found'},404)
        try:
            body=json.loads(self.rfile.read(int(self.headers.get('Content-Length','0'))))
            return self.send_json(answer(str(body.get('query',''))))
        except Exception as exc: return self.send_json({'error':str(exc)},400)

if __name__=='__main__':
    if not EVENTS: raise SystemExit('No normalized events found. Run python3 src/ingest/normalize_wazuh_exports.py first.')
    server=ThreadingHTTPServer((HOST,PORT),Handler)
    print(f'SOC triage dashboard ready at http://{HOST}:{PORT}')
    print(f'Loaded {len(EVENTS)} provisional Wazuh alerts; stop with Ctrl+C.')
    server.serve_forever()
