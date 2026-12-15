"""Forward new RESILIX BANK Docker JSON logs to local Splunk HEC.
Only lab observations; no inference, no incident dispatch, no replay or retry.
"""
from datetime import datetime, timezone
from getpass import getpass
import hashlib
import json
import math
import os
import subprocess
from urllib.parse import urlsplit

from dotenv import load_dotenv
from demo_lab.scripts.manage import LAB, ROOT
from splunk.publish_v81 import send_envelopes, SplunkError
from demo_lab.scripts.collection_guard import single_writer, Receipts

FIELDS = {
    'http_access': {'kind','component','simulation','timestamp','timestamp_unix_s','request_id','method','path','status','duration_s','response_bytes','peer_ip','peer_port','server_port','protocol','upstream_duration_s'},
    'application': {'kind','component','simulation','timestamp','event','request_id','route','actor_ref','reason_code','entity_ref'},
}
COMPONENTS = {'http_access':'nginx','application':'resilix_bank'}


def envelope(line):
    try:
        row = json.loads(line)
        if not isinstance(row, dict): return None
        kind = row.get('kind')
        if kind not in FIELDS or row.get('component') != COMPONENTS[kind] or row.get('simulation') is not True:
            return None
        dt = datetime.fromisoformat(row['timestamp'].replace('Z','+00:00'))
        if dt.tzinfo is None: return None
        epoch = row.get('timestamp_unix_s', dt.timestamp()) if kind == 'http_access' else dt.timestamp()
        if type(epoch) not in (float, int) or not math.isfinite(epoch) or abs(epoch-dt.timestamp())>2:
            return None
        clean = {k:v for k,v in row.items() if k in FIELDS[kind]}
        # All expected fields are scalar. Ignore unexpected nested payloads.
        if any(v is not None and type(v) not in (str,int,float,bool) for v in clean.values()): return None
        clean['observation_id'] = 'bank-' + hashlib.sha256(json.dumps(clean,sort_keys=True,separators=(',',':'),allow_nan=False).encode()).hexdigest()
        return dict(index='resilix_web',source='resilix:bank:'+kind,sourcetype='resilix:bank:'+kind,time=epoch,event=clean)
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError):
        return None


def main():
    runtime = LAB/'runtime'
    try:
        with single_writer(runtime/'forward_splunk.lock'), Receipts(runtime/'forward_splunk.sqlite3') as receipts:
            if receipts.unresolved():
                print('BLOCKED: unresolved HEC receipts. Verify indexation manually; no replay.', flush=True)
                return 1
            return run(receipts)
    except (RuntimeError, OSError) as exc:
        print('BLOCKED: collector or receipt store unavailable (' + type(exc).__name__ + ')', flush=True)
        return 1


def run(receipts):
    load_dotenv(ROOT/'.env', override=True)
    url = urlsplit(os.getenv('SPLUNK_HEC_URL',''))
    if url.scheme != 'https' or url.hostname not in ('localhost','127.0.0.1') or url.port != 8088 or url.path != '/services/collector/event':
        raise SystemExit('Expected local HTTPS HEC on port 8088 in root .env')
    if not (LAB/'.env').exists(): raise SystemExit('Start demo_lab first.')
    if not (os.getenv('SPLUNK_HEC_CERT_SHA256') or os.getenv('SPLUNK_CA_BUNDLE')):
        raise SystemExit('Configure existing local HEC certificate pin or trusted CA first.')
    token = getpass('Dedicated resilix_web HEC token: ').strip()
    if not token: raise SystemExit('No token supplied.')
    os.environ['SPLUNK_HEC_TOKEN'] = token
    command = ['docker','compose','--project-name','resilix-demo-lab','--env-file',str(LAB/'.env'),'-f',str(LAB/'docker-compose.yml'),'logs','--follow','--tail','0','--no-color','--no-log-prefix','nginx','webapp']
    # Never pass the HEC token or other root .env secrets to Docker.
    child_env = {k:v for k,v in os.environ.items() if not k.startswith(('SPLUNK_','API_TOKEN','N8N_','REVIEWER_'))}
    child = subprocess.Popen(command,cwd=LAB,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,encoding='utf-8',errors='replace',env=child_env)
    print('Listening for NEW bank logs. Open the bank in your browser. Ctrl+C stops forwarding.',flush=True)
    sent=0
    try:
        for line in child.stdout:
            item=envelope(line)
            if item is None: continue
            event_id = item['event']['observation_id']
            if not receipts.begin(event_id):
                print('Duplicate skipped:', event_id, flush=True)
                continue
            try:
                send_envelopes([item])
            except SplunkError as exc:
                print(f'HEC delivery not confirmed; stopped after {sent} accepted events: {exc}',flush=True)
                print('Check Splunk before any manual replay. No automatic retry.',flush=True)
                return 1
            receipts.accepted(event_id)
            sent+=1
            print(f'HEC accepted #{sent}: {item["event"]["kind"]} {item["event"]["observation_id"]}',flush=True)
        print(f'Docker log stream ended (exit={child.wait()}); accepted={sent}',flush=True)
        return 1
    except KeyboardInterrupt:
        print(f'Stopped. HEC accepted={sent}',flush=True)
        return 0
    finally:
        if child.poll() is None:
            child.terminate()
            try: child.wait(timeout=5)
            except subprocess.TimeoutExpired: child.kill(); child.wait()
        if child.stdout: child.stdout.close()

if __name__ == '__main__': raise SystemExit(main())
