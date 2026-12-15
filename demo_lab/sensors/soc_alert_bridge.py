"""Local defensive SOC alert bridge. No attack generation, intervention or model inference."""
import argparse
from contextlib import closing
from datetime import datetime, timezone
import getpass
import hashlib
import json
import math
import os
from pathlib import Path
import re
import sqlite3
import time

import httpx
from dotenv import load_dotenv
from demo_lab.scripts.collection_guard import single_writer

ROOT = Path(__file__).resolve().parents[2]
PIPELINE = ROOT / 'demo_lab/sensors/runtime/live_pipeline'
STATE = ROOT / 'demo_lab/sensors/runtime/soc_alert_bridge'
RULE = 'bank-auth-refusal-v1'
WIDTH = 60
HOLD = 15
LOOKBACK = 300
CAP = 5000
API = 'http://127.0.0.1:8010'


def utc(t):
    return datetime.fromtimestamp(t, timezone.utc).isoformat(timespec='seconds').replace('+00:00','Z')


def valid_event(row):
    oid, event_time, raw = row
    if not isinstance(oid, str) or not re.fullmatch(r'bank-[0-9a-f]{64}', oid):
        return None
    try:
        d = json.loads(raw)
        if (not isinstance(d,dict) or d.get('observation_id') != oid or d.get('source') != 'application'
                or d.get('kind') != 'application' or type(event_time) not in (float,int)
                or not math.isfinite(event_time) or d.get('event_time') != event_time):
            return None
        f = d['fields']
        if f.get('event') != 'login_refused' or f.get('route') != '/login':
            return None
        reason, rid = f.get('reason_code'), f.get('request_id')
        if reason not in ('credentials','rate_limit') or not isinstance(rid,str) or not re.fullmatch(r'[0-9a-f]{32}',rid):
            return None
        return event_time, rid, reason
    except (ValueError, TypeError, KeyError, AttributeError):
        return None


def candidates(rows, start, end):
    buckets = {}
    for row in rows:
        parsed = valid_event(row)
        if parsed is None:
            continue
        t, rid, reason = parsed
        if not start <= t < end:
            continue
        b = int(t // WIDTH) * WIDTH
        groups = buckets.setdefault(b, {'credentials': set(), 'rate_limit': set()})
        groups[reason].add(rid)
    for b, g in sorted(buckets.items()):
        if len(g['credentials']) < 5 and not g['rate_limit']:
            continue
        # Immutable per rule/window: late arrivals cannot change the API payload.
        key = hashlib.sha256(f'{RULE}:SVC-PORTAL-DEMO:{b}'.encode()).hexdigest()
        alert = {'schema_version':'1.0','event_id':'soc-live-'+key,'alert_id':'ALT-LIVE-'+key,
                 'detector':'baseline','model_version':RULE,'predicted_label':'ATTACK',
                 'attack_score':1.0,'severity':'medium','service_id':'SVC-PORTAL-DEMO',
                 'attack_type':'Brute Force','attack_type_source':'soc_qualification',
                 'timestamp':utc(b+WIDTH),'simulation':True}
        yield alert


def source_rows(pipeline, now):
    report = json.loads((pipeline/'latest.json').read_text(encoding='utf-8'))
    if report.get('scope') != 'LOCAL_BANK_DIAGNOSTIC_ONLY' or report.get('state') != 'RUNNING':
        raise ValueError('pipeline unavailable')
    stamp = datetime.fromisoformat(report['generated_utc'].replace('Z','+00:00'))
    if stamp.tzinfo is None or not -5 <= now-stamp.timestamp() <= 180:
        raise ValueError('stale pipeline')
    end = int((now-HOLD)//WIDTH)*WIDTH
    start = end-LOOKBACK
    uri = (pipeline/'observations.sqlite3').resolve().as_uri()+'?mode=ro'
    with closing(sqlite3.connect(uri,uri=True,timeout=3)) as db:
        db.execute('PRAGMA query_only=ON')
        rows = db.execute('SELECT id,event_time,data FROM observations WHERE event_time>=? AND event_time<? ORDER BY event_time,id LIMIT ?', (start,end,CAP+1)).fetchall()
    if len(rows)>CAP:
        raise ValueError('bounded input exceeded')
    return rows,start,end


def receipts(path):
    db = sqlite3.connect(path,timeout=5)
    db.execute('CREATE TABLE IF NOT EXISTS delivery (event_id TEXT PRIMARY KEY, status TEXT NOT NULL)')
    db.commit()
    return db


def deliver(client, db, alert):
    key=alert['event_id']
    prior=db.execute('SELECT status FROM delivery WHERE event_id=?',(key,)).fetchone()
    if prior:
        return 'already_recorded' if prior[0]=='accepted' else 'conflict'
    try:
        r=client.post('/api/v1/alerts',json=alert)
    except httpx.RequestError:
        return 'unconfirmed'
    if r.status_code in (200,201):
        try:
            if r.json()!=alert:
                return 'unconfirmed'
        except ValueError:
            return 'unconfirmed'
        status='created' if r.status_code==201 else 'replayed'
        with db:
            db.execute('INSERT INTO delivery VALUES (?,?)',(key,'accepted'))
        return status
    if r.status_code==409:
        # Never overwrite or produce a different identifier for a conflict.
        with db:
            db.execute('INSERT INTO delivery VALUES (?,?)',(key,'conflict'))
        return 'conflict'
    return 'http_'+str(r.status_code)


def cycle(client, db, pipeline, now):
    rows,start,end=source_rows(pipeline,now)
    report={'status':'RUNNING','observations_read':len(rows),'eligible_windows':0,'created':0,'replayed':0,'already_recorded':0,'conflict':0,'unconfirmed':0}
    for alert in candidates(rows,start,end):
        report['eligible_windows']+=1
        status=deliver(client,db,alert)
        report[status]=report.get(status,0)+1
        if status not in ('created','replayed','already_recorded'):
            report['status']='DELIVERY_ATTENTION'
            if status != 'conflict':
                break
    return report


def write_report(state, report):
    payload={'scope':'LOCAL_BANK_RULE_ALERTS_ONLY','generated_utc':utc(time.time()),'rule':RULE,
             'score_semantics':'binary rule fired, not probability','auto_intervention':False,**report}
    tmp=state/'latest.tmp'
    tmp.write_text(json.dumps(payload,allow_nan=False),encoding='utf-8')
    tmp.replace(state/'latest.json')
    print(json.dumps(payload,allow_nan=False),flush=True)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--once',action='store_true')
    p.add_argument('--interval',type=int,default=15)
    a=p.parse_args()
    if not 10<=a.interval<=120:
        p.error('interval 10..120')
    load_dotenv(ROOT/'.env',override=False)
    if os.getenv('SIMULATION_MODE','').lower()!='true':
        raise SystemExit('SIMULATION_MODE=true required')
    token=os.getenv('API_TOKEN','') or getpass.getpass('API_TOKEN existant (saisie masquee): ')
    if not token.strip():
        raise SystemExit('API_TOKEN required')
    STATE.mkdir(parents=True,exist_ok=True)
    try:
        with single_writer(STATE/'bridge.lock'), closing(receipts(STATE/'receipts.sqlite3')) as db, httpx.Client(base_url=API,headers={'Authorization':'Bearer '+token},timeout=15,trust_env=False,follow_redirects=False) as client:
            while True:
                try:
                    report=cycle(client,db,PIPELINE,time.time())
                except (OSError,ValueError,KeyError,TypeError,AttributeError,sqlite3.Error):
                    report={'status':'WAITING_PIPELINE_OR_STORE'}
                write_report(STATE,report)
                if a.once:
                    return 0 if report['status']=='RUNNING' else 1
                time.sleep(a.interval)
    except KeyboardInterrupt:
        print('Bridge stopped; receipts retained.',flush=True)
        return 0
    except (OSError,RuntimeError,sqlite3.Error):
        print('Bridge blocked (lock or local store).',flush=True)
        return 1

if __name__=='__main__':
    raise SystemExit(main())
