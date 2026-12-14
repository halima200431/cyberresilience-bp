"""Deploy only local laboratory sensors; never modify bank, Splunk or model."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parent
RUNTIME = HERE / 'runtime'
STATE = RUNTIME / 'binding.json'

def docker(*args, capture=False, check=True, env=None):
    return subprocess.run(['docker', *map(str,args)], cwd=HERE, check=check,
                          capture_output=capture, text=True, encoding='utf-8', errors='replace', env=env)

def bank_binding():
    r = docker('inspect','resilix-demo-lab-nginx-1',capture=True)
    c = json.loads(r.stdout)[0]
    labels=c['Config']['Labels']
    if not c['State']['Running'] or labels.get('com.docker.compose.project')!='resilix-demo-lab' or labels.get('com.docker.compose.service')!='nginx':
        raise ValueError('Start the original RESILIX BANK nginx first')
    networks=c['NetworkSettings']['Networks']
    front=[v['IPAddress'] for k,v in networks.items() if k=='resilix-demo-lab_bank_frontend']
    if len(front)!=1 or not ipaddress.ip_address(front[0]).is_private: raise ValueError('Bank frontend network missing')
    return {'BANK_NGINX_ID':c['Id'],'BANK_FRONT_IP':front[0]}

def compose(binding,*args,learn=None,capture=False,check=True):
    env={**os.environ,**binding}
    env['AMINER_LEARN']=learn or 'true'
    return docker('compose','-f',HERE/'compose.yaml',*args,capture=capture,check=check,env=env)

def prepare_dirs():
    for folder in ('tstat','suricata','bank','exports'):
        (RUNTIME/folder).mkdir(parents=True,exist_ok=True)
    for file in ('application.jsonl','http.jsonl','access.log'):
        (RUNTIME/'bank'/file).touch(exist_ok=True)
    (RUNTIME/'suricata'/'eve.json').touch(exist_ok=True)

def read_state():
    return json.loads(STATE.read_text())

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=['start','status','stop','detect','export'])
    a=p.parse_args()
    if a.action=='start':
        prepare_dirs()
        binding=bank_binding()
        if STATE.exists() and read_state()!=binding:
            raise ValueError('Bank container changed. Stop sensors using setup.py stop, then run start again.')
        STATE.write_text(json.dumps(binding,indent=2),encoding='utf-8')
        compose(binding,'config','--quiet')
        compose(binding,'build')
        compose(binding,'up','-d','--no-build')
        compose(binding,'ps','-a')
        print('START REQUESTED. Check status and logs; start feed_bank.py in a second terminal. AMiner learns only benign traffic.')
    else:
        binding=read_state()
        if a.action=='stop':
            compose(binding,'down') # no -v: retain all observations and baseline
            STATE.unlink()
        elif a.action=='status':
            compose(binding,'ps','-a')
            compose(binding,'logs','--tail','12')
        elif a.action=='detect':
            if bank_binding()!=binding: raise ValueError('Bank container changed; restart sensors')
            compose(binding,'up','-d','--no-deps','--force-recreate','aminer',learn='false')
            print('AMiner detection requested. Verify its logs. Baseline must have been learned from benign traffic.')
        elif a.action=='export':
            from datetime import datetime,timezone
            out=RUNTIME/'exports'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
            out.mkdir()
            # Only native alert output from the local lab; no fabricated event or coverage.
            r=compose(binding,'exec','-T','wazuh','cat','/var/ossec/logs/alerts/alerts.json',capture=True,check=False)
            if r.returncode==0: (out/'wazuh_native.jsonl').write_text(r.stdout,encoding='utf-8')
            else: print('Wazuh alert export unavailable; do not interpret as zero alerts')
            r=compose(binding,'logs','--no-log-prefix','--no-color','aminer',capture=True,check=False)
            if r.returncode==0: (out/'aminer_native.log').write_text(r.stdout,encoding='utf-8')
            else: print('AMiner export unavailable')
            print('Export:',out,'; Tstat and EVE are under runtime. Raw files, not sealed V8.1 windows.')
    return 0

if __name__=='__main__':
    try: raise SystemExit(main())
    except (OSError,ValueError,subprocess.CalledProcessError,KeyError) as e: raise SystemExit(f'BLOCKED: {e}')
