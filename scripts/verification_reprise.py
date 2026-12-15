"""Contrôle non destructif des sauvegardes et du rapprochement après reprise."""
import json,sqlite3,sys,statistics,re
from contextlib import closing
from pathlib import Path
from time import time_ns
from datetime import datetime,timezone
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from demo_lab.sensors import coverage_audit_v2 as audit
R=ROOT/'demo_lab/sensors/runtime'
D=ROOT/'docs/validation2026'

def check(source,backup,tables):
    counts={}
    with closing(sqlite3.connect(source.resolve().as_uri()+'?mode=ro',uri=True)) as db:
        db.execute('ATTACH DATABASE ? AS old',(backup.resolve().as_uri()+'?mode=ro',))
        db.execute('BEGIN')
        for name in ['main','old']:
            if db.execute('PRAGMA '+name+'.quick_check').fetchall()!=[('ok',)]:raise ValueError('integrity')
        for table in tables:
            counts[table]=dict(before=db.execute('SELECT COUNT(*) FROM old.'+table).fetchone()[0],
                               after=db.execute('SELECT COUNT(*) FROM main.'+table).fetchone()[0],
                               missing_or_modified=db.execute('SELECT COUNT(*) FROM (SELECT * FROM old.'+table+' EXCEPT SELECT * FROM main.'+table+')').fetchone()[0])
    return counts

def wazuh():
    def read(*args):
        return audit.native.docker_text('exec','resilix-bank-sensors-wazuh-1',*args)[0]
    state=json.loads(read('cat','/var/ossec/var/run/wazuh-logcollector.state'))['interval']
    fields={f['location'].split('/')[-1]:dict(events=f['events'],drops=[t['drops'] for t in f['targets']]) for f in state['files'] if f['location'] in ('/sensor/bank/application.jsonl','/sensor/bank/http.jsonl','/sensor/suricata/eve.json')}
    analysis=read('cat','/var/ossec/var/run/wazuh-analysisd.state')
    counters={k:int(v) for k,v in re.findall(r"^(events_received|events_dropped|alerts_written)='(\d+)'",analysis,re.M)}
    now=datetime.now(timezone.utc)
    native,issues,total,_=audit.native_rows('wazuh',now.replace(hour=0,minute=0,second=0,microsecond=0).timestamp(),now.timestamp(),{})
    with closing(sqlite3.connect(audit.fe.DB.as_uri()+'?mode=ro',uri=True)) as db:
        same=0
        for oid,x in native.items():
            r=db.execute('select data from observations where id=?',(oid,)).fetchone()
            if r and audit.signature(json.loads(r[0]))==x['digest']:same+=1
    return dict(interval_start=state['start'],interval_end=state['end'],inputs=fields,analysis=counters,
                active_file_records=total,dated_today=len(native),identical_in_store=same,issues=issues)

def main():
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('series', nargs='*', type=int, default=[1797307320,1797307414])
    args = parser.parse_args()
    backup=R/'reprise/20261215T035933'
    rows={}
    for name,db,tables in [('live_pipeline','observations.sqlite3',['observations']),('v81_qualified_snapshot','scores.sqlite3',['scores']),('rf_bank_live_experiment','scores.sqlite3',['batches'])]:
        rows.update(check(R/name/db,backup/name/db,tables))
    rows.update(check(ROOT/'data/resilix.sqlite3',backup/'backend.sqlite3',['alerts','detections','surveillance_v81','soar_incidents','soar_audit','soar_status_events']))
    with closing(sqlite3.connect((backup/'v81_qualified_snapshot/scores.sqlite3').as_uri()+'?mode=ro',uri=True)) as db:
        old=[json.loads(r[0])['window_end_to_score_seconds'] for r in db.execute('select payload from scores')]
    old=[d for d in old if 0<=d<=180]
    tests=[json.loads((D/f'continu-{i}.json').read_text()) for i in args.series]
    if any(t.get('persisted') != 3 or len(t['scores']) != 3 or
           {s['window_end_utc'] for s in t['scores']} != {r['window_end'] for r in t['requests'] if r['status']==200}
           for t in tests):
        raise ValueError('Série incomplète')
    scores=[s for t in tests for s in t['scores']]
    if len({s['window_end_utc'] for s in scores}) != 3 * len(tests):
        raise ValueError('Fenêtres dupliquées')
    median=lambda k:statistics.median(s[k] for s in scores)
    stats={k:median(k) for k in ['window_end_to_score_seconds','close_to_pipeline_s','pipeline_to_audit_s','audit_to_transform_s','transform_and_inference_ms']}
    result=dict(utc=datetime.now(timezone.utc).isoformat(),database=rows,wazuh=wazuh(),previous_recent_n=len(old),
                previous_recent_median_s=statistics.median(old),new_n=len(scores),new_medians=stats,
                descriptive_change_pct=100*(1-stats['window_end_to_score_seconds']/statistics.median(old)),live_scoring_ready=False)
    print(result)
    result['series'] = args.series
    output = D / ('controle_reprise_' + str(time_ns()) + '.json')
    output.write_text(json.dumps(result,indent=2,allow_nan=False),encoding='utf8')
    print(output)
    if any(x['missing_or_modified'] for x in rows.values()):raise SystemExit(1)
if __name__=='__main__':main()
