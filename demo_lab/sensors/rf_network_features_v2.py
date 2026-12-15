"""Launch bounded local-bank metadata capture and export 78 unvalidated candidates.
No model loading or inference, no HEC/API publication, no raw capture files.
"""
import argparse
import csv
from datetime import datetime, timezone
import hashlib
import io
import json
import math
from pathlib import Path
import re
import subprocess
import time
import uuid

from demo_lab.scripts.collection_guard import single_writer
from demo_lab.sensors import rf_live as rf
from demo_lab.sensors import setup as lab
from demo_lab.sensors import live_pipeline as pipeline

ROOT=rf.ROOT
STATE=ROOT/'demo_lab/sensors/runtime/rf_network_features'
CAPTURE_SCRIPT=Path(__file__).with_name('rf_bank_capture_v2.py')
SCOPE='LOCAL_BANK_RF_CANDIDATE_FEATURES_ONLY'
MAX_OUTPUT=2*1024*1024
MAX_EXPORTS=100
MAX_STORAGE=64*1024*1024
LIMITATIONS=[
    'Only IPv4 TCP connections with an observed opening handshake and acknowledged FIN closure or post-handshake RST, on the existing fictive bank frontend port 8080.',
    'Capture is bounded and separated into independent sessions; unfinished, boundary-crossing and long connections are excluded. Not exhaustive live coverage.',
    'Only TCP header fields and derived lengths are used; no HTTP content, user identity, IP address or PCAP is saved. Health checks are not distinguished from other requests.',
    'Candidate semantics: payload lengths, sample standard deviation, raw initial TCP windows, all observed flags, float ratios, 1 s subflow/bulk gaps, 4 data packets per bulk, 5 s activity gaps. These have NOT been shown equivalent to E0.',
    'CICIDS2017 duplicate Fwd Header Length.1 is reproduced as a duplicate of the candidate header sum; column identity is not training equivalence.',
    'Socket drops, malformed headers, timestamp regressions and other global quality issues block the entire capture. Identifiable oversize segments quarantine their entire tuple for the session, including earlier completed rows. No synthetic packet splitting. Other offload effects can remain even in retained rows.',
    'No model inference; candidate CSV is not authorized RF input. Independent matched-flow comparison with the reference exporter is required.'
]


def capture_command(binding, image_id, name, duration):
    if not re.fullmatch(r'[0-9a-f]{64}',binding['BANK_NGINX_ID']): raise ValueError('invalid verified container id')
    if not re.fullmatch(r'sha256:[0-9a-f]{64}',image_id): raise ValueError('invalid image id')
    if not re.fullmatch(r'resilix-rf-observe-[0-9a-f]{32}',name): raise ValueError('invalid temporary container name')
    if duration not in (60,120): raise ValueError('invalid duration')
    return ['docker','run','--rm','-i','--name',name,'--pull=never',
            '--network=container:'+binding['BANK_NGINX_ID'], '--cap-drop=ALL','--cap-add=NET_RAW',
            '--security-opt=no-new-privileges:true','--read-only','--memory=128m','--cpus=0.5','--pids-limit=32',
            '--log-driver=none','--entrypoint=python3',image_id,'-u','-',binding['BANK_FRONT_IP'],str(duration)]


def verified_binding():
    binding=lab.bank_binding()
    if not lab.STATE.is_file() or lab.read_state()!=binding: raise ValueError('bank binding changed or sensors not initialized')
    return binding


def collect(duration):
    binding=verified_binding()
    image=subprocess.check_output(['docker','image','inspect','--format','{{.Id}}','resilix-suricata:lab'],text=True,timeout=15).strip()
    name='resilix-rf-observe-'+uuid.uuid4().hex
    cmd=capture_command(binding,image,name,duration)
    try:
        r=subprocess.run(cmd,input=CAPTURE_SCRIPT.read_bytes(),capture_output=True,timeout=duration+40)
        if r.returncode: raise RuntimeError('local capture container failed; verify local image and Docker')
        if len(r.stdout)>MAX_OUTPUT: raise ValueError('capture output too large')
        out=json.loads(r.stdout)
    except (KeyboardInterrupt,subprocess.TimeoutExpired):
        # Only this uniquely named temporary container, not any existing service.
        try: subprocess.run(['docker','rm','-f',name],capture_output=True,timeout=10,check=False)
        except (OSError,subprocess.SubprocessError): pass
        raise
    if verified_binding()!=binding: raise ValueError('bank binding changed during capture')
    return out


def checked_capture(out, names):
    if not isinstance(out,dict) or out.get('schema_version')!=1 or out.get('capture_revision')!='04C.2' or len(names)!=78: raise ValueError('invalid capture schema')
    rows=out['rows']; counts=out['counts']; issues=out['issues']
    if not isinstance(rows,list) or len(rows)>500 or not isinstance(counts,dict) or not isinstance(issues,dict): raise ValueError('capture shape invalid')
    for vals in (counts,issues):
        if any(not isinstance(k,str) or type(v) is not int or v<0 for k,v in vals.items()): raise ValueError('invalid counter')
    if 'quarantined_tuples' not in counts: raise ValueError('missing quarantine diagnostics')
    bad=counts.get('possible_offload_or_oversize',0)
    if not 0<=counts['quarantined_tuples']<=bad<=counts.get('target_packets',0): raise ValueError('inconsistent quarantine diagnostics')
    if type(out['frames_read']) is not int or not 0<=out['frames_read']<=50000: raise ValueError('invalid frame count')
    for name in ('started_epoch','ended_epoch'):
        if type(out[name]) not in (int,float) or not math.isfinite(out[name]): raise ValueError('invalid capture timestamp')
    if not 0<=out['ended_epoch']-out['started_epoch']<=165: raise ValueError('invalid capture interval')
    if issues or type(out['socket_drops']) is not int or out['socket_drops']!=0 or type(out['socket_packets']) is not int or out['socket_packets']<0:
        return []
    if sum(counts.get(k,0) for k in ('completed_FIN','completed_RST'))!=len(rows): raise ValueError('flow total mismatch')
    for row in rows:
        if not isinstance(row,list) or len(row)!=78 or any(type(x) not in (int,float) or not math.isfinite(x) or not 0<=x<=rf.MAX_FLOAT for x in row): raise ValueError('invalid feature row')
        if row[0]!=8080 or not 0<row[1]<=120_000_000 or row[2]<1 or row[3]<1 or row[34]!=row[55]: raise ValueError('inconsistent feature row')
    return rows


def export_candidates(state, names, rows):
    folder=state/'candidate_exports'; folder.mkdir(parents=True,exist_ok=True)
    existing=list(folder.glob('*.candidate.csv'))
    if len(existing)>=MAX_EXPORTS or sum(p.stat().st_size for p in existing)>=MAX_STORAGE: raise ValueError('candidate storage limit reached; archive manually')
    data=io.StringIO(newline=''); writer=csv.writer(data,lineterminator='\n'); writer.writerow(names); writer.writerows(rows)
    raw=data.getvalue().encode('utf-8')
    if sum(p.stat().st_size for p in existing)+len(raw)>MAX_STORAGE: raise ValueError('candidate storage limit reached; archive manually')
    file=folder/(datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')+'-'+uuid.uuid4().hex[:8]+'.candidate.csv')
    tmp=file.with_suffix('.tmp')
    try:
        with tmp.open('xb') as f: f.write(raw)
        tmp.replace(file)
    finally:
        if tmp.exists(): tmp.unlink()
    return {'file':str(file.relative_to(state)),'sha256':hashlib.sha256(raw).hexdigest(),'rows':len(rows),'columns':len(names),'model_input_authorized':False}


def base_report(names):
    return {'schema_version':1,'capture_revision':'04C.2','scope':SCOPE,'generated_utc':pipeline.utc(time.time()),'status':'BLOCKED',
            'coverage':'UNVERIFIED_PARTIAL','training_equivalence':'NOT_ESTABLISHED','model_input_authorized':False,
            'live_scoring_ready':False,'rf_ready':False,'candidate_feature_count':0,'certified_features':0,
            'complete_candidate_flows':0,'quarantined_tuples':0,'capture':None,'export':None,'reason':None,'ordered_contract':names,
            'limitations':LIMITATIONS}


def report(state, names, out):
    result=base_report(names)
    rows=checked_capture(out,names)
    result['capture']={k:out[k] for k in ('started_epoch','ended_epoch','frames_read','socket_packets','socket_drops','counts','issues')}
    result['quarantined_tuples']=out['counts']['quarantined_tuples']
    if out['issues'] or out['socket_drops']!=0 or type(out['socket_drops']) is not int or type(out['socket_packets']) is not int or out['socket_packets']<0:
        result['status']='CAPTURE_QUALITY_BLOCKED'; result['reason']='capture quality not established'; return result
    if not rows:
        result['status']='NO_COMPLETE_CANDIDATE_FLOWS'; return result
    result['export']=export_candidates(state,names,rows)
    result.update(status='PARTIAL_CANDIDATE_FEATURES_EXTRACTED' if result['quarantined_tuples'] else 'CANDIDATE_FEATURES_EXTRACTED',candidate_feature_count=78,complete_candidate_flows=len(rows))
    return result


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--allow-bank-capture',action='store_true'); ap.add_argument('--duration',type=int,choices=(60,120),default=60); ap.add_argument('--once',action='store_true')
    a=ap.parse_args(); STATE.mkdir(parents=True,exist_ok=True)
    try:
        with single_writer(STATE/'rf_network_features.lock'):
            names=rf.feature_names()
            if not a.allow_bank_capture:
                out=base_report(names);out['reason']='explicit local bank capture permission required'; pipeline.atomic_json(STATE/'latest.json',out); print(out['reason']);return 2
            while True:
                print('Bank-only passive metadata capture 04C.2 started; no payload files.',flush=True)
                try: out=report(STATE,names,collect(a.duration))
                except (OSError,ValueError,RuntimeError,KeyError,TypeError,OverflowError,subprocess.SubprocessError) as e:
                    out=base_report(names);out['reason']=str(e) if type(e) in (ValueError,RuntimeError) else type(e).__name__
                pipeline.atomic_json(STATE/'latest.json',out)
                print(json.dumps({k:out[k] for k in ('status','reason','candidate_feature_count','certified_features','complete_candidate_flows','quarantined_tuples','capture','export','live_scoring_ready')},sort_keys=True),flush=True)
                if a.once or out['status']=='BLOCKED': return int(out['status'] in ('BLOCKED','CAPTURE_QUALITY_BLOCKED'))
                time.sleep(5)
    except KeyboardInterrupt:
        print('Stopped. Check report freshness.');return 0
    except (OSError,RuntimeError,ValueError) as e:
        print('BLOCKED:',type(e).__name__);return 1

if __name__=='__main__': raise SystemExit(main())
