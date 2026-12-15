"""Local exercise coordinator. No operational database writes."""
import argparse
import http.client
import json
import os
import re
import sqlite3
import subprocess
import sys
import time
import uuid
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from statistics import mean
from demo_lab.scripts.collection_guard import single_writer

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT/'demo_lab/sensors/runtime'
RUNS = RUNTIME/'exercises'
PY = ROOT.parent/'cyberresilience-bp/.venv/Scripts/python.exe'
V81 = ROOT.parent/'proactive_ait_v7/.venv-v7/Scripts/python.exe'
DONE = ('Terminé','Arrêté','Erreur')
TYPES = ('WEB','DDoS')


def now():
    return datetime.now(timezone.utc).isoformat()


def directory(uid):
    if not re.fullmatch('[0-9a-f]{32}',uid):
        raise ValueError('invalid run')
    return RUNS/uid


def save(path,obj):
    tmp = path.with_suffix('.'+uuid.uuid4().hex+'.tmp')
    tmp.write_text(json.dumps(obj,ensure_ascii=False,allow_nan=False),encoding='utf8')
    for retry in range(10):
        try:
            tmp.replace(path)
            return
        except PermissionError:
            time.sleep(.025)
    tmp.replace(path)


def read(path,default=None):
    try:
        return json.loads(path.read_bytes())
    except FileNotFoundError:
        return default


def events(folder):
    return [read(f) for f in sorted(folder.glob('event-*.json'))]


def alerts(folder):
    return [read(f) for f in sorted(folder.glob('alert-*.json'))]


def history():
    return sorted(RUNS.glob('*/state.json'),key=lambda p:read(p)['started'],reverse=True)


def control(folder,action):
    if action not in ('pause','run','stop'):
        raise ValueError('command')
    if read(folder/'control.json')!='stop':
        save(folder/'control.json',action)


def launch(kind,pace=1.0):
    from dotenv import dotenv_values
    config=dotenv_values(ROOT/'.env')
    hec={k:v for k,v in config.items() if k.startswith('SPLUNK_') and v}
    if kind not in TYPES or not .05<=pace<=10:
        raise ValueError('settings')
    uid=uuid.uuid4().hex
    folder=directory(uid)
    with single_writer(RUNS/'launch.lock'):
        for f in history():
            state=read(f)
            if state['status'] not in DONE:
                if time.time()-f.stat().st_mtime < 240:
                    raise RuntimeError('Un exercice est déjà actif.')
                state.update(status='Erreur',error='Processus sans signal depuis 240 s')
                save(f,state)
        folder.mkdir()
        save(folder/'state.json',dict(run_id=uid,kind=kind,started=now(),status='Initialisation',
             completed=0,pace=pace,simulation=True,execution_allowed=False,independent_test=False))
        args=[str(V81 if kind=='WEB' else PY),'-m','simulation.exercise','worker',uid]
        try:
            subprocess.Popen(args,cwd=ROOT,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0),
                             env=dict(os.environ,**hec,SIMULATION_MODE='true',PYTHONDONTWRITEBYTECODE='1'))
        except OSError:
            save(folder/'state.json',dict(read(folder/'state.json'),status='Erreur',error='Python indisponible'))
            raise
    return uid


def bank():
    request=dict(sent=time.time(),observed=False)
    try:
        with closing(http.client.HTTPConnection('127.0.0.1',8080,timeout=4)) as conn:
            conn.request('HEAD','/',headers={'Connection':'close'})
            with conn.getresponse() as response:
                response.read()
                request.update(http=response.status,received=time.time())
    except (OSError,http.client.HTTPException):
        request.update(error='Banque indisponible')
    return request


def match_bank(request):
    if request.get('http')!=200:
        return
    try:
        with closing(sqlite3.connect((RUNTIME/'live_pipeline/observations.sqlite3').as_uri()+'?mode=ro',uri=True)) as db:
            for oid,data in db.execute('select id,data from observations where event_time between ? and ?',
                                       (request['sent']-1,request['received']+1)):
                r=json.loads(data)
                fields=r['fields']
                if r['source']=='nginx' and fields.get('method')=='HEAD' and fields.get('path')=='/' and str(fields.get('status'))=='200':
                    request.update(observed=True,id=oid,indexed=r['index_time'])
        with closing(sqlite3.connect((RUNTIME/'rf_bank_live_experiment/scores.sqlite3').as_uri()+'?mode=ro',uri=True)) as db:
            for payload, in db.execute('select payload from batches order by created desc limit 5'):
                b=json.loads(payload)
                if (b['status']=='BANK_EXPERIMENT_SCORED' and b['drops']==0 and
                    datetime.fromisoformat(b['capture_start_utc']).timestamp()<=request['sent']<=datetime.fromisoformat(b['capture_end_utc']).timestamp()):
                    request['rf_same_batch']=b['scores']
                    break
    except (sqlite3.Error,ValueError,KeyError):
        request['check']='incomplet'


def metrics(rows):
    by={}
    for r in rows:
        k=r['scenario']
        m=by.setdefault(k,dict(T0=None,T1=None,T2=None,T3=None,first={},available_utc={}))
        if k=='Friday' and r['truth']!='DDoS':
            fp=m.setdefault('false_positives',{})
            for key,flag in r['decisions'].items():
                if flag:
                    fp[key]=fp.get(key,0)+1
        if r['T0'] is None:
            continue
        m['T0']=r['T0']
        if k!='Friday' and r['historical']-30 < r['T0']:
            m['boundary_excluded']=r['historical']
            continue
        if r['T3'] is not None:
            m['T3']=r['T3']
            continue
        for key,flag in r['decisions'].items():
            if k=='Friday' and flag and r['truth']!='DDoS':
                continue
            if flag and key not in m['first']:
                m['first'][key]=r['historical']
                m['available_utc'][key]=r['available_utc']
        m['T1']=m['first'].get('RF E0' if k=='Friday' else 'V8.1')
        m['T2']=m['first'].get('P99' if k=='Friday' else 'SIEM')
    pairs=[]
    for k,m in by.items():
        if k=='Friday' or m['T0'] is None:
            continue
        if m['T1'] is not None:
            m['ai_s']=m['T1']-m['T0']
            if m['T3'] is not None:
                m['lead_s']=m['T3']-m['T1']
        if m['T2'] is not None:
            m['rule_s']=m['T2']-m['T0']
            if m['T1'] is not None:
                m['gain_s']=m['T2']-m['T1']
                if m['T3'] is not None:
                    pairs.append(m)
    result=dict(episodes=by,pairs=len(pairs))
    if pairs:
        a,b=[mean(m[key] for m in pairs) for key in ('ai_s','rule_s')]
        result.update(MTTD_ai_s=a,MTTD_rule_s=b,reduction_pct=100*(b-a)/b if b else None)
    return result


class Stop(Exception):
    pass


def worker(uid):
    folder=directory(uid)
    state=read(folder/'state.json')
    rows=[]
    def update(**values):
        state.update(values,heartbeat=now())
        save(folder/'state.json',state)
    def wait(delay):
        while True:
            cmd=read(folder/'control.json','run')
            if cmd=='stop':
                raise Stop()
            if cmd=='pause':
                update(status='Pause')
                time.sleep(.3)
            elif delay<=0:
                return
            else:
                if state['status']=='Pause':
                    update(status='Lecture')
                tick=min(delay,.1)
                time.sleep(tick)
                delay-=tick
    try:
        with single_writer(RUNS/'worker.lock'):
            from simulation import models, prealert
            from simulation.transport import publish
            update(status='Vérification bancaire',bank=bank())
            wait(0)
            update(status='Chargement des modèles')
            stream=models.web() if state['kind']=='WEB' else models.ddos()
            update(contract=next(stream),status='Préparation des comparateurs')
            wait(0)
            from concurrent.futures import ThreadPoolExecutor
            executor=ThreadPoolExecutor(max_workers=1)
            pending=[]
            delivery=None
            emitted={a['event_id'] for a in alerts(folder)}
            for i,r in enumerate(stream,1):
                wait(0)
                stamp=now()
                r.update(seq=i,run_id=uid,event_id=f'{uid}-{i:04}',simulation=True,execution_allowed=False,
                         available_utc=stamp,kind=state['kind'],independent_test=False)
                save(folder/f'event-{i:04}.json',r)
                rows.append(r)
                if not state['bank'].get('observed') or 'rf_same_batch' not in state['bank']:
                    match_bank(state['bank'])
                phase='Précurseurs' if r['scenario']!='Friday' else 'Incident annoté'
                if r['T0'] is None:
                    phase='Contexte historique'
                if r['scenario']!='Friday' and r['T0'] is not None and r['logical_s']<30:
                    phase='Frontière exclue des délais'
                if r['T3'] is not None:
                    phase='Phase critique annotée'
                if r.get('phase') in ('A','B','D'):
                    phase={'A':'Phase A · flux normaux annotés','B':'Phase B · flux DDoS annotés','D':'Phase D · retour à la normale'}[r['phase']]
                update(status='Lecture',phase=phase,scenario=r['scenario'],completed=i,metrics=metrics(rows))
                pending.append(r)
                # Causal pre-alert / alert: model outputs only, never the annotations.
                for a in prealert.detect(rows,state['contract']):
                    if a['event_id'] not in emitted:
                        a['detected_utc']=now()
                        save(folder/f"alert-{a['scenario']}-{a['episode']:02}.json",a)
                        emitted.add(a['event_id'])
                        pending.append(a)
                        state.setdefault('alerts',[]).append({k:a[k] for k in ('event_id','scenario','historical','score','admissible','status')})
                if delivery is None or (delivery.done() and delivery.result()):
                    delivery=executor.submit(publish,folder,pending)
                    pending=[]
                wait(state['pace'])
            update(status='Finalisation')
            executor.shutdown(wait=True)
            if pending and delivery.result():
                publish(folder,pending)
            match_bank(state['bank'])
            update(status='Terminé',ended=now())
    except Stop:
        if 'executor' in locals():
            executor.shutdown(wait=True)
            if pending and delivery.result():
                publish(folder,pending)
        update(status='Arrêté',ended=now())
    except Exception as exc:
        update(status='Erreur',error=type(exc).__name__,ended=now())
        raise


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('action',choices=(*TYPES,'worker'))
    parser.add_argument('uid',nargs='?')
    parser.add_argument('--pace',type=float,default=1)
    args=parser.parse_args()
    if args.action=='worker':
        worker(args.uid)
    else:
        print(launch(args.action,args.pace))
