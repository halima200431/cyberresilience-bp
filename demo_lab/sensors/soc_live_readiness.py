"""Local simulated SOC readiness, evidence review and qualified escalation only.
Does not generate traffic, infer attack labels, approve decisions or perform interventions.
"""
import argparse
from collections import Counter
from contextlib import closing
from datetime import datetime, timezone
import getpass
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import time

import httpx
from jsonschema.exceptions import ValidationError as SchemaError
from pydantic import ValidationError as ModelError
from dotenv import load_dotenv
from demo_lab.scripts.collection_guard import single_writer
from demo_lab.sensors.soc_alert_bridge import source_rows
from api.schemas import Alert, validator
from api.soc_grc import prepare_soar_payload

ROOT = Path(__file__).resolve().parents[2]
RUNTIME = ROOT / 'demo_lab/sensors/runtime'
STATE = RUNTIME / 'soc_live_readiness'
SCOPE = 'LOCAL_SIMULATED_SOC_READINESS'


def stamp(t):
    return datetime.fromtimestamp(t, timezone.utc).isoformat()


def epoch(s):
    d = datetime.fromisoformat(s.replace('Z', '+00:00'))
    if d.tzinfo is None:
        raise ValueError('timestamp without timezone')
    return d.timestamp()


def fresh(path, now, age=180):
    try:
        if path.stat().st_size > 2_000_000:
            return None
        d = json.loads(path.read_text(encoding='utf-8'))
        if isinstance(d, dict) and -5 <= now-epoch(d['generated_utc']) <= age:
            return d
    except (OSError, ValueError, TypeError, AttributeError, KeyError):
        pass
    return None


def evidence(rows, start, end):
    counts = Counter()
    seen = set()
    for oid, t, raw in rows:
        try:
            d = json.loads(raw)
            if oid in seen or not start <= t < end or d['observation_id'] != oid or d['event_time'] != t:
                continue
            f = d['fields']; s = d['source']; k = d['kind']
            if not isinstance(f, dict):
                continue
            seen.add(oid)
            if s == 'application' and k == 'application' and f.get('event') in ('login_refused', 'request_refused', 'transfer_refused'):
                counts['application_refusals'] += 1
            elif s == 'nginx' and k == 'http_access' and f.get('path') != '/health' and type(f.get('status')) is int and 500 <= f['status'] <= 599:
                counts['http_5xx'] += 1
            elif s == 'suricata' and k == 'ids_observation' and f.get('time_basis') == 'sensor_timestamp' and f.get('quality') == 'UNQUALIFIED_SIGNAL':
                counts['suricata_review'] += 1
            elif s == 'wazuh' and k == 'manager_observation' and f.get('quality') == 'UNQUALIFIED_SIGNAL' and f.get('time_basis') == 'original_log_time' and f.get('relayed_suricata') is False:
                counts['wazuh_review'] += 1
            elif s == 'aminer' and k == 'analysis_observation' and f.get('quality') == 'UNQUALIFIED_SIGNAL' and f.get('training_mode') is False and f.get('time_basis') == 'aminer_detection_timestamp':
                counts['aminer_review'] += 1
            elif s == 'tstat' and k == 'flow_observation' and f.get('flow_kind') == 'tcp_nocomplete.csv' and f.get('time_basis') == 'flow_end':
                counts['tstat_incomplete'] += 1
        except (ValueError, TypeError, KeyError, AttributeError):
            continue
    return {k: counts[k] for k in ('application_refusals','http_5xx','suricata_review','wazuh_review','aminer_review','tstat_incomplete')}


def eligible(a, now):
    # Only persisted, explicitly SOC-qualified laboratory alerts; raw scores are not alerts.
    try:
        Alert.model_validate(a)
        validator('alert').validate(a)
        return (a['simulation'] is True and a['attack_type_source'] == 'soc_qualification'
                and 0 <= now-epoch(a['timestamp']) <= 300)
    except (ValueError, TypeError, KeyError, AttributeError, SchemaError, ModelError):
        return False


def local_db(path):
    db = sqlite3.connect(path, timeout=5)
    db.execute('CREATE TABLE IF NOT EXISTS review (alert_id TEXT PRIMARY KEY, digest TEXT NOT NULL, payload TEXT NOT NULL)')
    db.commit()
    return db


def remember(db, aid, digest, result):
    with db:
        db.execute('INSERT OR REPLACE INTO review VALUES(?,?,?)', (aid,digest,json.dumps(result,allow_nan=False)))


def review(client, db, alert, allow):
    aid = alert['alert_id']
    digest = hashlib.sha256(json.dumps(alert,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    iid = 'INC-AUTO-'+hashlib.sha256(aid.encode()).hexdigest()
    old = db.execute('SELECT digest,payload FROM review WHERE alert_id=?',(aid,)).fetchone()
    if old:
        return json.loads(old[1]) if old[0] == digest else {'status':'CONFLICT'}
    result = {'alert_id':aid,'incident_id':iid,'severity':alert['severity'],'attack_type':alert['attack_type'],'timestamp':alert['timestamp'],'detector':alert['detector'],'model_version':alert['model_version']}
    try:
        r = client.post('/api/v1/grc/incidents/evaluate',json={'alert_id':aid,'incident_id':iid})
        if r.status_code != 200:
            return dict(result,status='EVALUATION_HTTP_'+str(r.status_code))
        d = r.json(); decision = d['opa_decision']
        if d['source_alert'] != alert or decision['incident_id'] != iid:
            raise ValueError('correlation')
        expected = prepare_soar_payload(alert,d)
        if d['soar_payload'] != expected:
            raise ValueError('payload mismatch')
        if decision['execution_allowed'] is not False or decision['human_approval_required'] is not True:
            raise ValueError('approval boundary')
        result.update(action=decision['recommended_action'],risk_id=decision['risk_id'],status='EVALUATED')
        if expected is None:
            remember(db,aid,digest,result)
            return result
        if not allow:
            return dict(result,status='CRISIS_REVIEW_NOT_ENABLED')
        if alert['severity'] != 'critical' or decision['classification'] != 'critical' or decision['escalation_required'] is not True:
            raise ValueError('critical boundary')
        # Reserve before the POST: an ambiguous response must not be automatically resent.
        remember(db,aid,digest,dict(result,status='DISPATCH_UNCONFIRMED'))
        response = client.post('/api/v1/incidents',json=expected)
        status = 'CRISIS_REVIEW_RECORDED' if response.status_code in (200,201) and response.json() == expected else 'DISPATCH_ATTENTION'
        result['status'] = status
        remember(db,aid,digest,result)
        return result
    except (httpx.HTTPError, ValueError, KeyError, TypeError, AttributeError, SchemaError, ModelError):
        old = db.execute('SELECT payload FROM review WHERE alert_id=?',(aid,)).fetchone()
        return json.loads(old[0]) if old else dict(result,status='EVALUATION_UNCONFIRMED')


def cycle(client, db, now, allow, runtime=RUNTIME):
    report = {'scope':SCOPE,'generated_utc':stamp(now),'mode':'simulation','human_approval_required':True,'execution_allowed':False,'auto_crisis_review':allow,'signals':None,'decisions':[],'status':'RUNNING'}
    try:
        rows,start,end = source_rows(runtime/'live_pipeline',now)
        report.update(signals=evidence(rows,start,end),window_start_utc=stamp(start),window_end_utc=stamp(end))
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error):
        report['status']='PIPELINE_UNAVAILABLE'
        return report
    rf = fresh(runtime/'rf_bank_live_experiment/latest.json',now,90)
    report['rf'] = {k:rf.get(k) for k in ('status','frames','data_bearing_flows','scored_flows','training_equivalence','capture_start_utc','capture_end_utc')} if rf else None
    try:
        r=client.get('/api/v1/alerts');r.raise_for_status();alerts=r.json()
        if not isinstance(alerts,list) or len(alerts)>10000:
            raise ValueError('alert list bound')
        candidates=[a for a in alerts if eligible(a,now)]
        report['recent_qualified_alerts']=len(candidates)
        for a in candidates[:20]:
            report['decisions'].append(review(client,db,a,allow))
        if len(candidates)>20:
            report['status']='REVIEW_CAP_REACHED'
    except (httpx.HTTPError, ValueError, TypeError, KeyError):
        report['status']='API_UNAVAILABLE'
    return report


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--once',action='store_true')
    p.add_argument('--allow-qualified-crisis-review',action='store_true')
    a=p.parse_args()
    load_dotenv(ROOT/'.env',override=False)
    if os.getenv('SIMULATION_MODE','').lower()!='true':
        raise SystemExit('SIMULATION_MODE=true required')
    if a.allow_qualified_crisis_review and os.getenv('SOAR_DISPATCH_ENABLED','false').lower()!='true':
        raise SystemExit('SOAR_DISPATCH_ENABLED=true required for automatic crisis review')
    token=os.getenv('API_TOKEN','') or getpass.getpass('API_TOKEN existant (saisie masquee): ')
    if not token.strip():
        raise SystemExit('API_TOKEN required')
    STATE.mkdir(parents=True,exist_ok=True)
    try:
        with single_writer(STATE/'review.lock'), closing(local_db(STATE/'reviews.sqlite3')) as db, httpx.Client(base_url='http://127.0.0.1:8010',headers={'Authorization':'Bearer '+token},timeout=15,trust_env=False,follow_redirects=False) as client:
            while True:
                result=cycle(client,db,time.time(),a.allow_qualified_crisis_review)
                tmp=STATE/'latest.tmp';tmp.write_text(json.dumps(result,allow_nan=False),encoding='utf-8');tmp.replace(STATE/'latest.json')
                print(json.dumps(result,allow_nan=False),flush=True)
                if a.once:return 0 if result['status']=='RUNNING' else 1
                time.sleep(15)
    except KeyboardInterrupt:
        return 0

if __name__=='__main__':
    raise SystemExit(main())
