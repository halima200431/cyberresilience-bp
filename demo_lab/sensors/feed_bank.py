"""Forward existing sanitized RESILIX BANK logs to local Wazuh/AMiner files."""
import argparse
from datetime import datetime, timezone
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import sys

HERE=Path(__file__).resolve().parent
LAB=HERE.parent
BANK=HERE/'runtime'/'bank'
sys.path.insert(0, str(LAB.parent))
from demo_lab.scripts.collection_guard import single_writer

# Reuse allowlisted telemetry; never copy request bodies, passwords, cookies or unknown fields.
HTTP={'kind','component','simulation','timestamp','timestamp_unix_s','request_id','method','path','status','duration_s','response_bytes','peer_ip','peer_port','server_port','protocol','upstream_duration_s'}
APP={'kind','component','simulation','timestamp','event','request_id','route','actor_ref','reason_code'}

def normalized(line):
    try: obj=json.loads(line)
    except (TypeError,json.JSONDecodeError): return None
    if not isinstance(obj,dict) or obj.get('simulation') is not True: return None
    if obj.get('kind')=='http_access' and obj.get('component')=='nginx':
        result={k:obj[k] for k in HTTP if k in obj}
        # Refuse unsafe paths rather than retain query strings or unbounded raw URL.
        if not re.fullmatch(r'/[A-Za-z0-9_./{}-]{0,200}',str(result.get('path',''))): return None
        return 'http.jsonl',result
    if obj.get('kind')=='application' and obj.get('component')=='resilix_bank':
        result={k:obj[k] for k in APP if k in obj}
        if not re.fullmatch(r'[a-z_]{1,80}',str(result.get('event',''))): return None
        if result.get('route') and not re.fullmatch(r'/[A-Za-z0-9_./{}-]{0,200}',str(result['route'])): return None
        return 'application.jsonl',result
    return None

def apache_line(obj):
    # Render actual observed HTTP record in AMiner's documented Apache syntax.
    addr=str(ipaddress.ip_address(obj['peer_ip']))
    date=datetime.fromisoformat(obj['timestamp'].replace('Z','+00:00'))
    if date.tzinfo is None: raise ValueError('missing timezone')
    date=date.astimezone(timezone.utc)
    # English month names, independent of Windows locale.
    month='Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec'.split()[date.month-1]
    stamp=f'{date.day:02d}/{month}/{date.year}:{date:%H:%M:%S} +0000'
    method=obj['method']; path=obj['path']; protocol=obj['protocol']
    if method not in ('GET','POST','HEAD','PUT','DELETE','OPTIONS','PATCH') or not re.fullmatch(r'/[A-Za-z0-9_./{}-]{0,200}',path) or protocol not in ('HTTP/1.0','HTTP/1.1','HTTP/2.0','HTTP/2'): raise ValueError('unsupported HTTP record')
    status=obj['status']; size=obj['response_bytes']
    if type(status) is not int or not 100<=status<=599 or type(size) is not int or size<0: raise ValueError('invalid HTTP fields')
    # Identity/referer/user agent unavailable: use conventional missing-value marker, not model features.
    return f'{addr} - - [{stamp}] "{method} {path} {protocol}" {status} {size} "-" "-"\n'

def main():
    if not BANK.is_dir(): raise SystemExit('Run setup.py start first')
    try:
        with single_writer(BANK.parent/'feed_bank.lock'):
            run()
    except RuntimeError as exc:
        raise SystemExit(str(exc)) from None


def run():
    ap=argparse.ArgumentParser(description=__doc__); ap.add_argument('--max-mb',type=int,default=50); a=ap.parse_args()
    if not 1<=a.max_mb<=200: raise SystemExit('max-mb must be 1..200')
    if not BANK.is_dir(): raise SystemExit('Run setup.py start first')
    paths={n:BANK/n for n in ('http.jsonl','application.jsonl','access.log')}
    cmd=['docker','compose','--project-name','resilix-demo-lab','--env-file',str(LAB/'.env'),'-f',str(LAB/'docker-compose.yml'),'logs','--follow','--no-color','--no-log-prefix','--tail','0','nginx','webapp']
    count=0
    with subprocess.Popen(cmd,cwd=LAB,stdout=subprocess.PIPE,text=True,encoding='utf-8',errors='replace') as proc:
        try:
            print('Feeding new bank logs only; keep this terminal open.',flush=True)
            for line in proc.stdout:
                record=normalized(line)
                if record is None: continue
                if any(p.stat().st_size>=a.max_mb*1024*1024 for p in paths.values()): raise RuntimeError('File limit reached; stop and archive local run; no silent truncation.')
                name,obj=record
                with paths[name].open('a',encoding='utf-8',newline='\n') as f: f.write(json.dumps(obj,ensure_ascii=False)+'\n')
                if name=='http.jsonl':
                    try: access=apache_line(obj)
                    except (ValueError,KeyError) as e: print('AMiner parse skipped:',e,flush=True); continue
                    with paths['access.log'].open('a',encoding='utf-8',newline='\n') as f:f.write(access)
                count+=1
                print('Fed bank event',count,name,flush=True)
            raise RuntimeError('Docker log stream ended. Restart only after checking for gaps.')
        except KeyboardInterrupt: print('Feed stopped; coverage ends now.')
        finally:
            if proc.poll() is None: proc.terminate()

if __name__=='__main__':main()
