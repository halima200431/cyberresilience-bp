"""Contrôle du service actif. Pas d'inférence parallèle ni de rejeu."""
import http.client
import json
import sqlite3
import time
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
R=ROOT/'demo_lab/sensors/runtime'

def utc(t):
    return datetime.fromtimestamp(t,timezone.utc).isoformat()

def report(folder):
    return json.loads((R/folder/'latest.json').read_bytes())

def main():
    t=time.time()
    path=ROOT/f'docs/validation2026/continu-{int(t)}.json'
    data={'start':utc(t),'requests':[],'scores':[],'rf':[],'operational':False}
    def save():
        tmp=path.with_suffix('.tmp')
        tmp.write_text(json.dumps(data,indent=2,allow_nan=False),encoding='utf8')
        tmp.replace(path)
    for i in range(3):
        if i:time.sleep(31)
        with closing(http.client.HTTPConnection('127.0.0.1',8080,timeout=5)) as client:
            sent=time.time()
            client.request('HEAD','/',headers={'Connection':'close'})
            response=client.getresponse()
            # Drain the HEAD response before sleeping, so the socket is released
            # within this capture, even if the server closes its side first.
            with response:
                response.read()
            data['requests'].append(dict(method='HEAD /',utc=utc(sent),window_end=utc((int(sent)//30+1)*30),
                                         status=response.status,elapsed_ms=round((time.time()-sent)*1000,3)))
            if response.status!=200:raise RuntimeError('HTTP')
        save()
    expected={r['window_end'] for r in data['requests']}
    while time.time()<t+260:
        v=report('v81_qualified_snapshot')
        a=report('coverage_audit')
        if v['live_scoring_ready'] or a['authorized_zero_count']:raise RuntimeError('unexpected input policy')
        scores=[s for s in v['scores'] if s['window_end_utc'] in expected]
        if len(scores)==len(expected) or time.time()>t+255:
            data.update(scores=scores,training=v.get('training_comparison_status'),window_states=v.get('window_states'),
                        coverage=a['coverage'],audit_utc=a['generated_utc'],score_audit_utc=v.get('audit_generated_utc'),
                        delivery={k:x['delivery'] for k,x in a.get('sources',{}).items()},
                        counters=a.get('suricata_sampled_counters'),event_to_index=v.get('event_to_index_latency'),
                        window_summary_mismatches=a.get('window_summary_mismatches'),reconciliation_ms=a.get('reconciliation_ms'),
                        feature_audit_ms=report('feature_engineering').get('feature_audit_ms'))
            break
        time.sleep(1)
    for name,table in [('rf_bank_live_experiment','batches'),('v81_qualified_snapshot','scores')]:
        with closing(sqlite3.connect((R/name/'scores.sqlite3').as_uri()+'?mode=ro',uri=True)) as db:
            data[table+'_total']=db.execute('SELECT count(*) FROM '+table).fetchone()[0]
            if table=='batches':
                for payload, in db.execute('SELECT payload FROM batches WHERE created>=? ORDER BY created',(utc(t),)):
                    batch=json.loads(payload)
                    if any(batch['capture_start_utc']<=r['utc']<=batch['capture_end_utc'] for r in data['requests']):
                        data['rf'].append(batch)
            else:
                data['persisted']=sum(db.execute('SELECT count(*) FROM scores WHERE input_sha256=?',(s['input_sha256'],)).fetchone()[0] for s in data['scores'])
    data['end']=utc(time.time())
    save()
    print(path,[s['window_end_to_score_seconds'] for s in data['scores']],len(data['rf']),flush=True)
    if len(data['scores'])!=len(expected) or data['persisted']!=len(expected):raise SystemExit(1)

if __name__=='__main__':main()
