"""Exercise-only Splunk scope. Accepted transport and verified indexing are independent."""
import os
import base64
import json
from getpass import getpass
from datetime import datetime
from urllib.parse import urlsplit
from demo_lab.scripts.collection_guard import Receipts
from simulation.exercise import directory, events, read, save, now
from splunk.publish_v81 import send_envelopes

SOURCE='resilix:exercise'
TYPE='resilix:exercise:observation'
ALERT_TYPES=('resilix:exercise:prealert','resilix:exercise:alert','resilix:exercise:qualification')
INDEX='resilix_alerts'


def envelope(r):
    directory(r['run_id'])
    if r['simulation'] is not True or r['execution_allowed'] is not False:
        raise ValueError('scope')
    sourcetype=r.get('sourcetype',TYPE)
    if sourcetype not in (TYPE,*ALERT_TYPES):
        raise ValueError('sourcetype')
    return dict(index=INDEX,source=SOURCE,sourcetype=sourcetype,
                time=datetime.fromisoformat(r['available_utc']).timestamp(),event=r)


def allowed(env):
    try:
        url=urlsplit(env['SPLUNK_HEC_URL'])
        return (env.get('SPLUNK_ENABLED','').lower()=='true' and env.get('SPLUNK_INDEX')==INDEX and
                url.hostname in ('localhost','127.0.0.1','::1') and url.port==8088)
    except (KeyError,ValueError):
        return False


def publish(folder,rows,env=None):
    try:
        if not allowed(os.environ if env is None else env):
            raise ValueError('scope')
        with Receipts(folder/'hec.sqlite') as receipts:
            if receipts.unresolved():
                raise RuntimeError('pending')
            batch=[envelope(r) for r in rows if receipts.begin(r['event_id'])]
            if batch:
                send_envelopes(batch)
                for obj in batch:
                    receipts.accepted(obj['event']['event_id'])
            count=receipts.db.execute("select count(*) from deliveries where state='accepted'").fetchone()[0]
        save(folder/'delivery.json',dict(accepted=count,utc=now()))
        return True
    except Exception as exc:
        save(folder/'delivery.json',dict(read(folder/'delivery.json',{}),blocked=type(exc).__name__,utc=now()))
        return False


def query(uid,sourcetype=TYPE):
    directory(uid)
    if sourcetype not in (TYPE,*ALERT_TYPES):
        raise ValueError('sourcetype')
    return f'index={INDEX} source="{SOURCE}" sourcetype="{sourcetype}" earliest=0 "{uid}" | spath | where run_id="{uid}"'


def alert_query(uid):
    directory(uid)
    types=' OR '.join(f'sourcetype="{t}"' for t in ALERT_TYPES)
    return f'index={INDEX} source="{SOURCE}" ({types}) earliest=0 "{uid}" | spath | where run_id="{uid}"'


def verify(uid,user,password):
    from demo_lab.sensors.live_pipeline import search_local,container_pin
    folder=directory(uid)
    if not user or ':' in user or not password:
        raise ValueError('credentials')
    auth='Basic '+base64.b64encode((user+':'+password).encode()).decode()
    from simulation.exercise import alerts
    expected={e['event_id']:e for e in events(folder)}
    pin=container_pin('resilix-splunk',8089)
    result=search_local(pin,auth,'search '+query(uid)+' | fields _raw')
    actual=[json.loads(r['_raw']) for r in result]
    ok=bool(expected) and len(actual)==len(expected) and {e['event_id']:e for e in actual}==expected
    # Pre-alerts, alerts and SOC qualifications are checked separately from the observations.
    signals={a['event_id']:a for a in alerts(folder)}
    for path in folder.glob('qualification-*.json'):
        q=read(path)
        signals[q['event_id']]=q
    found=[json.loads(r['_raw']) for r in search_local(pin,auth,'search '+alert_query(uid)+' | fields _raw')]
    alerts_ok={a['event_id']:a for a in found}==signals
    report=dict(verified=ok and alerts_ok,indexed=len(actual),expected=len(expected),
                signals_indexed=len(found),signals_expected=len(signals),signals_verified=alerts_ok,utc=now())
    save(folder/'indexed.json',report)
    return report


if __name__=='__main__':
    from simulation.exercise import history
    import sys
    runs=sys.argv[1:] or [history()[0].parent.name]
    print('RESILIX AI - Verification locale Splunk, lecture seule',runs)
    user=input('Compte Splunk local : ').strip()
    password=getpass('Mot de passe local : ')
    success=True
    for uid in runs:
        result=verify(uid,user,password)
        print(uid,result)
        success=success and result['verified']
    raise SystemExit(0 if success else 1)
