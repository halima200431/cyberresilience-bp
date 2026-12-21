"""Windows local lab supervisor. Explicit start, cooperative stop, read-only inventory.
No Docker mutation, secret persistence or model scoring. Bounded retries for diagnostics.
"""
import argparse
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from demo_lab.scripts.collection_guard import single_writer

ROOT = Path(__file__).resolve().parents[1]
STATE = ROOT / 'demo_lab/sensors/runtime/soc_manager'
# Fixed commands. Passive loopback capture requires explicit opt-in.
SERVICES = {
    'feed': ('demo_lab.sensors.feed_bank', (), False),
    'hec_bank': ('demo_lab.scripts.forward_splunk', (), False),
    'hec_native': ('demo_lab.sensors.forward_native_splunk', ('--interval','10'), False),
    'suricata_rotation': ('demo_lab.sensors.rotate_suricata', (), False),
    'pipeline': ('demo_lab.sensors.live_pipeline', ('--interval','10','--holdback','30'), False),
    'features': ('demo_lab.sensors.feature_engineering', ('--interval','10'), False),
    'coverage': ('demo_lab.sensors.coverage_audit_v2', ('--interval','15'), False),
    'v81': ('ai.proactive_v81.qualified_snapshot', ('--allow-snapshot-experiment','--interval','15'), True),
    'rf': ('demo_lab.sensors.rf_live', ('--interval','30'), False),
    'rf_audit': ('demo_lab.sensors.rf_feature_validation', ('--interval','30'), False),
    'soc': ('app.launch_soc_live', (), False),
    'readiness': ('demo_lab.sensors.soc_live_readiness', (), False),
    'bridge': ('demo_lab.sensors.soc_alert_bridge', (), False),
    'rf_bank': ('demo_lab.sensors.rf_bank_live_experiment', ('--allow-local-bank-experiment',), False),
    'review_journal': ('app.bank_review', (), False),
    'monitor': ('app.soc_manager', ('monitor',), False),
}
CONTAINERS = ('resilix-demo-lab-nginx-1','resilix-demo-lab-webapp-1','resilix-splunk',
              'resilix-bank-sensors-suricata-1','resilix-bank-sensors-tstat-1',
              'resilix-bank-sensors-wazuh-1','resilix-bank-sensors-aminer-1','resilix-opa','resilix-soar-n8n-1')
SCOPE = 'LOCAL_SERVICE_INVENTORY_ONLY'
TOKEN = re.compile(r'^[a-f0-9]{32}$')

def atomic(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp=path.with_name(path.name+'.'+uuid.uuid4().hex+'.tmp')
    try:
        tmp.write_text(json.dumps(data,ensure_ascii=True),encoding='utf-8')
        os.replace(tmp,path)
    finally:
        tmp.unlink(missing_ok=True)

def process_rows():
    # Do not print or persist command lines; they can contain credentials.
    command = "$ErrorActionPreference='Stop'; @(Get-CimInstance Win32_Process -Filter \"Name='python.exe' OR Name='pythonw.exe'\" | Select-Object ProcessId,CommandLine) | ConvertTo-Json -Compress"
    r=subprocess.run(['powershell.exe','-NoProfile','-NonInteractive','-Command',command],capture_output=True,text=True,encoding='utf-8',errors='replace',timeout=20,check=True)
    data=json.loads(r.stdout or '[]'); return [data] if isinstance(data,dict) else data

def matches(cmd, module):
    # Match exact module or script basename, including direct script invocations.
    cmd=cmd.replace('\\','/').lower(); module=module.lower()
    return bool(re.search(r'(?<!\S)-m\s+'+re.escape(module)+r'(?=\s|$|["\'])',cmd) or
                re.search(r'(?:/|\s|["\'])'+re.escape(module.rsplit('.',1)[-1])+r'\.py(?=\s|$|["\'])',cmd))

def classify(rows):
    found={k:[] for k in SERVICES}; workers={k:set() for k in SERVICES}
    legacy=[]
    for row in rows:
        cmd=row.get('CommandLine') or ''
        pid=row.get('ProcessId')
        if type(pid) is not int: continue
        m=re.search(r'(?<!\S)-m\s+app\.soc_manager\s+worker\s+(\w+)\s+([a-f0-9]{32})(?=\s|$)',cmd)
        if m and m[1] in workers:
            workers[m[1]].add(m[2]);continue
        for k,(module,_,_) in SERVICES.items():
            if k=='monitor' and not re.search(r'app\.soc_manager\s+monitor\b',cmd):continue
            if matches(cmd,module):found[k].append(pid)
        # Independent legacy API/UI cannot be adopted or killed by this tool.
        if re.search(r'(?<!\S)(?:api\.main:app|api\.soc_live_main:app)(?=\s|$)',cmd) or re.search(r'(?i)streamlit\s+run\s+["\']?(?:[^\r\n]*[/\\])?(?:main|soc_live)\.py(?=\s|$|["\'])',cmd):
            found['soc'].append(pid)
        if any(matches(cmd,m) for m in ('demo_lab.sensors.coverage_audit','ai.proactive_v81.live_v81','demo_lab.sensors.rf_network_features','demo_lab.sensors.rf_network_features_v2')):legacy.append(pid)
    return found,workers,legacy

def container_states():
    r=subprocess.run(['docker','ps','-a','--format','{{.Names}}\t{{.State}}'],capture_output=True,text=True,encoding='utf-8',errors='replace',timeout=15,check=True)
    result={k:'ABSENT' for k in CONTAINERS}
    for line in r.stdout.splitlines():
        name,sep,state=line.partition('\t')
        if sep and name in result:result[name]='RUNNING' if state.strip().lower()=='running' else 'NOT_RUNNING'
    return result

def snapshot():
    try:
        found,workers,legacy=classify(process_rows()); processes={k:{'state':'PRESENT' if found[k] else 'STARTING_OR_WAITING' if workers[k] else 'ABSENT','managed_console':bool(workers[k])} for k in SERVICES}; legacy_present=bool(legacy)
    except (OSError,ValueError,TypeError,subprocess.SubprocessError):
        processes={k:{'state':'UNKNOWN','managed_console':False} for k in SERVICES};legacy_present=None
    try: docker=container_states()
    except (OSError,ValueError,subprocess.SubprocessError):docker={k:'UNKNOWN' for k in CONTAINERS}
    return {'scope':SCOPE,'generated_epoch':time.time(),'processes':processes,'containers':docker,'legacy_process_present':legacy_present}

def read_status(runtime, now):
    # Allowlisted, bounded projection: no PIDs, commands or secrets exposed.
    try:
        f=Path(runtime)/'soc_manager/latest.json'
        if f.stat().st_size>65536:return None
        d=json.loads(f.read_text(encoding='utf-8')); t=d['generated_epoch']
        if d['scope']!=SCOPE or type(t) not in (float,int) or not 0<=now-t<=60:return None
        p=d['processes']; c=d['containers']
        return {'generated_utc':datetime.fromtimestamp(t,timezone.utc).isoformat(),
                'processes':[{'service':k,'state':p[k]['state'],'managed_console':p[k]['managed_console'] is True} for k in SERVICES if k in p and p[k]['state'] in ('PRESENT','STARTING_OR_WAITING','ABSENT','UNKNOWN')],
                'containers':[{'service':k,'state':c[k]} for k in CONTAINERS if c[k] in ('RUNNING','NOT_RUNNING','ABSENT','UNKNOWN')],
                'legacy_process_present':d.get('legacy_process_present') if type(d.get('legacy_process_present')) is bool else None}
    except (OSError,ValueError,TypeError,KeyError,OverflowError):return None

def report():
    data=snapshot();atomic(STATE/'latest.json',data);return data

def monitor():
    with single_writer(STATE/'monitor.lock'):
        while True:
            d=report();print(json.dumps(d,ensure_ascii=True),flush=True);time.sleep(15)

def start(py,pyv,bank=False):
    py,pyv=str(Path(py).resolve()),str(Path(pyv).resolve())
    # Refuse if inventory is uncertain; do not recreate existing containers or reset AMiner.
    with single_writer(STATE/'operation.lock'):
        if any(v!='RUNNING' for v in container_states().values()):raise RuntimeError('Docker: demarrer/verifier les conteneurs existants avant les processus Python. Aucun conteneur modifie.')
        found,workers,legacy=classify(process_rows())
        if legacy:raise RuntimeError('Ancien audit ou extracteur actif : arreter uniquement les anciennes instances manuellement avant Start.')
        for k,(module,_,v81) in SERVICES.items():
            if not Path(pyv if v81 else py).is_file():raise RuntimeError('Interpreteur introuvable: '+k)
        for k in SERVICES:
            if k=='rf_bank' and not bank:continue
            if found[k] or workers[k]:print(k+': instance presente, conservee');continue
            session=uuid.uuid4().hex
            # Separate visible console per service for its existing masked credential prompt.
            env=dict(os.environ,RESILIX_MANAGED_CONSOLE=session)
            exe=pyv if SERVICES[k][2] else py
            subprocess.Popen([exe,'-m','app.soc_manager','worker',k,session],cwd=ROOT,env=env,creationflags=subprocess.CREATE_NEW_CONSOLE)
            print(k+': console demandee (pas une preuve de disponibilite)')
            time.sleep(.8)

def worker(key,token):
    if not TOKEN.fullmatch(token) or os.getenv('RESILIX_MANAGED_CONSOLE')!=token or os.name!='nt':raise RuntimeError('Worker reserve au lancement en console dediee')
    module,args,_=SERVICES[key]
    folder=STATE/'sessions'/token;folder.mkdir(parents=True,exist_ok=False)
    marker=folder/'stop.request'; atomic(folder/'service.json',{'service':key})
    # Keep stdin in this console. Existing programs manage credentials and locks themselves.
    interrupted=False
    def on_interrupt(*_):
        nonlocal interrupted
        interrupted=True
    signal.signal(signal.SIGINT,on_interrupt)
    entry=[str(ROOT/'ai/proactive_v81/qualified_snapshot.py')] if key=='v81' else ['-m',module]
    def launch():
        return subprocess.Popen([sys.executable,'-u',*entry,*args],cwd=ROOT,env={k:v for k,v in os.environ.items() if k!='RESILIX_MANAGED_CONSOLE'})
    child=launch()
    retries=0
    notified=False;deadline=None
    try:
        while True:
            if child.poll() is not None:
                if (not child.returncode or interrupted or marker.exists() or retries>=3
                        or key not in ('features','coverage','v81')):break
                retries+=1
                atomic(folder/'retry.json',{'attempt':retries,'exit_code':child.returncode})
                time.sleep(5*retries)
                if interrupted or marker.exists() or classify(process_rows())[0][key]:break
                child=launch()
                continue
            if marker.exists() and not notified:
                # CTRL_C_EVENT in this dedicated console only, not global process termination.
                import ctypes
                notified=True;deadline=time.monotonic()+20
                if not ctypes.windll.kernel32.GenerateConsoleCtrlEvent(0,0):print('Arret coopératif non confirme. Ctrl+C manuel dans cette console.',flush=True)
            if deadline and time.monotonic()>deadline:
                print('Arret non confirme : ne pas tuer ni relancer automatiquement. Ctrl+C manuel et verifier les recus.',flush=True);deadline=None
            time.sleep(.5)
        return child.returncode
    finally:
        atomic(folder/'exit.json',{'exit_code':child.poll(),'interrupted':interrupted})
        print('Service terminé. Relances de diagnostic :',retries,flush=True)

def stop():
    with single_writer(STATE/'operation.lock'):
        _,workers,_=classify(process_rows())
        for k,tokens in reversed(list(workers.items())):
            for token in tokens:
                folder=STATE/'sessions'/token
                try: owned=json.loads((folder/'service.json').read_text(encoding='utf-8'))=={'service':k}
                except (OSError,ValueError):owned=False
                if owned and not (folder/'exit.json').exists():
                    (folder/'stop.request').touch(exist_ok=True);print(k+': demande arret envoyee')
        print('Instances externes et Docker non modifies. Verifier Status; Ctrl+C manuel si une demande reste sans effet.')

def validate():
    # Read-only local integration check; one ordinary GET of bank health, no attack or mutation.
    import getpass
    import httpx
    from dotenv import load_dotenv
    load_dotenv(ROOT/'.env',override=False)
    token=os.getenv('API_TOKEN') or getpass.getpass('API_TOKEN existant (masque): ')
    if not token.strip():raise RuntimeError('API_TOKEN requis')
    checks={}
    with httpx.Client(timeout=8,trust_env=False,follow_redirects=False) as c:
        try:
            modules=c.get('http://127.0.0.1:8181/v1/policies').raise_for_status().json()['result']
            checks['opa_escalation']=any('package resilix.incident' in p['raw'] and 'escalation' in p['id'] for p in modules)
            checks['opa_priority_http_module']=any('package resilix.priority' in p['raw'] for p in modules)
        except (httpx.HTTPError,KeyError,ValueError,TypeError):
            checks['opa_inventory']=False
        for name,url,headers in [('bank','http://127.0.0.1:8080/health',{}),('ui','http://127.0.0.1:8518/_stcore/health',{}),('api_no_token','http://127.0.0.1:8010/api/v1/live/overview',{})]:
            try: checks[name]=c.get(url,headers=headers).status_code==(401 if name=='api_no_token' else 200)
            except httpx.HTTPError:checks[name]=False
        try:
            r=c.get('http://127.0.0.1:8010/api/v1/live/overview',headers={'Authorization':'Bearer '+token});r.raise_for_status();d=r.json()
            checks['api_scope']=d.get('scope')=='LOCAL_BANK_SOC_READ_ONLY' and d.get('live_scoring_ready') is False and d.get('rf_ready') is False and d.get('v81_ready') is False
            checks['pipeline_fresh']=d['health']['pipeline']['availability']=='FRESH'
            checks['bank_http_observed']=any(x['source']=='nginx' and x['kind']=='http_access' and x['health_check'] is False for x in d['pipeline']['events'])
            checks['rf_synthetic_present']=bool(d['rf']['smoke_scores']);checks['v81_history_present']=bool(d['v81']['history']['scores'])
            checks['training_reference_current']=d['v81'].get('reference_available') is True
            checks['v81_report_fresh']=d['health']['v81']['availability']=='FRESH'
        except (httpx.HTTPError,ValueError,KeyError,TypeError):checks['api_scope']=False
        try:
            # The priority route is a read-only simulation. Never create an incident.
            assessment=c.post('http://127.0.0.1:8010/api/v1/risks/prioritize',
                              headers={'Authorization':'Bearer '+token},
                              json=dict(incident_id='INC-PRIORITY',service_id='SVC-PORTAL-DEMO',
                                        attack_type='DDoS',severity='critical',simulation=True)).raise_for_status()
            decision=assessment.json()['business_priority']
            checks['opa_priority_api']=(decision['priority']=='P2' and decision['risk_score']==16
                and decision['simulation'] is True and decision['execution_allowed'] is False
                and decision['human_approval_required'] is True)
        except (httpx.HTTPError,ValueError,KeyError,TypeError):checks['opa_priority_api']=False
    print(json.dumps({'scope':'LOCAL_READ_ONLY_VALIDATION','checks':checks,'live_scoring_ready':False,'note':'Presence historique ou observation recente, pas preuve de couverture ni performance; pages metier a verifier manuellement.'},ensure_ascii=True),flush=True)

def main():
    p=argparse.ArgumentParser();sub=p.add_subparsers(dest='action',required=True)
    for name in ('status','monitor','stop','validate'):sub.add_parser(name)
    s=sub.add_parser('start');s.add_argument('--python',required=True);s.add_argument('--python-v81',required=True)
    s.add_argument('--allow-local-bank-experiment',action='store_true')
    w=sub.add_parser('worker');w.add_argument('service',choices=SERVICES);w.add_argument('token')
    a=p.parse_args()
    if os.name!='nt' and a.action!='validate':p.error('Gestion des processus reservee a Windows')
    try:
        if a.action=='status':print(json.dumps(report(),ensure_ascii=True))
        elif a.action=='monitor':monitor()
        elif a.action=='start':start(a.python,a.python_v81,a.allow_local_bank_experiment);print('Saisir les secrets dans les consoles concernees. Monitor pour suivre les etats.')
        elif a.action=='stop':stop()
        elif a.action=='validate':validate()
        else:return worker(a.service,a.token)
    except KeyboardInterrupt:return 0
    except (RuntimeError,OSError,ValueError,subprocess.SubprocessError) as e:
        print('BLOCKED: '+str(e) if isinstance(e,RuntimeError) else 'BLOCKED: '+type(e).__name__,flush=True);return 1
    return 0
if __name__=='__main__':raise SystemExit(main())
