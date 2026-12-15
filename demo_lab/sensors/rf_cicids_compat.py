"""Offline synthetic fixture compatibility audit and explicit frozen RF smoke test.
No network capture, no production inference, no retraining or alert publication.
"""
import argparse
import csv
import io
import json
import math
from pathlib import Path
import sqlite3
import time
from contextlib import closing
from demo_lab.sensors import rf_reference_lab as lab, rf_live as rf, rf_feature_validation as v, live_pipeline as pipe
from demo_lab.scripts.collection_guard import single_writer

STATE=rf.ROOT/'demo_lab/sensors/runtime/rf_cicids_compat'
VERSION='98a5ebad0df579cc8b43eedd3421b3ae87699901'
SCOPE='RF_SYNTHETIC_MODERN_REFERENCE_SMOKE_ONLY'
ALIASES={'Source IP':'Src IP','Source Port':'Src Port','Destination IP':'Dst IP','Destination Port':'Dst Port',
 'Total Fwd Packets':'Total Fwd Packet','Total Backward Packets':'Total Bwd packets',
 'Total Length of Fwd Packets':'Total Length of Fwd Packet','Total Length of Bwd Packets':'Total Length of Bwd Packet',
 'Min Packet Length':'Packet Length Min','Max Packet Length':'Packet Length Max','CWE Flag Count':'CWR Flag Count',
 'Avg Fwd Segment Size':'Fwd Segment Size Avg','Avg Bwd Segment Size':'Bwd Segment Size Avg',
 'Fwd Avg Bytes/Bulk':'Fwd Bytes/Bulk Avg','Fwd Avg Packets/Bulk':'Fwd Packet/Bulk Avg','Fwd Avg Bulk Rate':'Fwd Bulk Rate Avg',
 'Bwd Avg Bytes/Bulk':'Bwd Bytes/Bulk Avg','Bwd Avg Packets/Bulk':'Bwd Packet/Bulk Avg','Bwd Avg Bulk Rate':'Bwd Bulk Rate Avg',
 'Init_Win_bytes_forward':'FWD Init Win Bytes','Init_Win_bytes_backward':'Bwd Init Win Bytes',
 'act_data_pkt_fwd':'Fwd Act Data Pkts','min_seg_size_forward':'Fwd Seg Size Min'}
DUP='Fwd Header Length.1'

def parse_reference(raw,names,identity):
    r=csv.reader(io.StringIO(raw.decode('utf-8-sig'),newline=''),strict=True)
    header=next(r,None)
    if not header or len(header)>150 or len(header)!=len(set(header)): raise ValueError('ambiguous or invalid header')
    expected={ALIASES.get(k,k) for k in names if k!=DUP}|{ALIASES.get(k,k) for k in identity}|{'Flow ID','Timestamp','Label'}
    if set(header)!=expected: raise ValueError('unexpected modern reference schema; no missing feature substitution')
    rows=list(r)
    if len(rows)!=1 or len(rows[0])!=len(header): raise ValueError('exactly one complete reference row required')
    row=dict(zip(header,rows[0]))
    for k,val in identity.items():
        if row[ALIASES.get(k,k)].strip()!=val: raise ValueError('reference identity mismatch: '+k)
    # Only documented redundant header is repeated for a separate smoke test.
    # No numerical corrections to the 77 independent reference values.
    cells=[row[('Fwd Header Length' if k==DUP else ALIASES.get(k,k))] for k in names]
    buf=io.StringIO(newline=''); w=csv.writer(buf);w.writerow(names);w.writerow(cells)
    vals=v.read_csv(buf.getvalue().encode(),names)[0]
    if vals[4]+vals[5]<=0: raise ValueError('reference has no TCP payload')
    return vals

def evaluate(raw,reference,names,version,pcap_sha):
    if version!=VERSION: raise ValueError('unsupported CICFlowMeter commit')
    if raw!=lab.synthetic_trace() or rf.digest(raw)!=pcap_sha.lower(): raise ValueError('exact synthetic fixture hash required')
    candidate,identity=lab.candidate(raw,'192.0.2.2')
    vals=parse_reference(reference,names,identity)
    differences=[];matches=0
    for i,k in enumerate(names):
        if k==DUP: continue
        a,b=candidate[i],vals[i]
        if a==b if i in v.INTEGER else v.close(a,b): matches+=1
        else: differences.append({'feature':k,'candidate':a,'modern_reference':b})
    return {'status':'MODERN_REFERENCE_AUDITED','matched_features':matches,'different_features':len(differences),'missing_original_features':[DUP],
            'differences':differences,'feature_count':len(vals),'adapted_duplicate':{'target':DUP,'source':'Fwd Header Length','assumption':'legacy duplicate recreated for smoke only'},
            'reference_version':version,'reference_sha256':rf.digest(reference),'pcap_sha256':rf.digest(raw),
            'reference_provenance':'OPERATOR_ATTESTED_SYNTHETIC_TRACE','input_sha256':rf.digest(pipe.canonical(vals).encode())},vals

def smoke(conn,model,names,vals,report):
    import pandas as pd
    key=(rf.MODEL_SHA,report['pcap_sha256'],report['reference_sha256'],report['reference_version'])
    conn.execute('CREATE TABLE IF NOT EXISTS smoke_scores (model TEXT, pcap TEXT, reference TEXT, version TEXT, result TEXT, PRIMARY KEY(model,pcap,reference,version))')
    prior=conn.execute('SELECT result FROM smoke_scores WHERE model=? AND pcap=? AND reference=? AND version=?',key).fetchone()
    if prior: return 0,json.loads(prior[0])
    start=time.perf_counter();frame=pd.DataFrame([vals],columns=names,dtype='float64')
    label=model.predict(frame)[0]; score=float(model.predict_proba(frame)[0,1]); ms=(time.perf_counter()-start)*1000
    if label not in (0,1) or not math.isfinite(score) or not 0<=score<=1: raise ValueError('invalid model output')
    result={'scope':SCOPE,'origin':'SYNTHETIC_FIXTURE_NOT_BANK_TRAFFIC','predicted_label':'DDoS' if label==1 else 'BENIGN','conditional_rf_score':score,'inference_ms':ms,'scored_utc':pipe.utc(time.time()),'model_sha256':key[0],'pcap_sha256':key[1],'reference_sha256':key[2],'reference_version':key[3],'input_sha256':report['input_sha256'],'training_equivalence':'NOT_ESTABLISHED','live_scoring_ready':False}
    with conn: conn.execute('INSERT INTO smoke_scores VALUES (?,?,?,?,?)',(*key,json.dumps(result,allow_nan=False)))
    return 1,result

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--reference',type=Path,required=True);p.add_argument('--reference-version',required=True);p.add_argument('--reference-pcap-sha',required=True);p.add_argument('--allow-synthetic-smoke',action='store_true');a=p.parse_args()
    STATE.mkdir(parents=True,exist_ok=True)
    with single_writer(STATE/'rf_cicids_compat.lock'):
        report={'schema_version':1,'scope':SCOPE,'origin':'SYNTHETIC_FIXTURE_NOT_BANK_TRAFFIC','generated_utc':pipe.utc(time.time()),'status':'BLOCKED','coverage':'UNVERIFIED_PARTIAL','certified_features':0,'training_equivalence':'NOT_ESTABLISHED','model_input_authorized':False,'rf_ready':False,'live_scoring_ready':False,'new_scores':0,'scores':[], 'limitations':['Modern CICFlowMeter values are not historical CICIDS2017 equivalence.','Duplicate header assumption is for synthetic smoke only; no correction of other numerical differences.','No banking classification, no production score, no live capture or retraining.']}
        try:
            names=rf.feature_names();raw=rf.bounded_read(lab.STATE/'synthetic_single_flow.pcap',lab.MAX_PCAP); ref=rf.bounded_read(a.reference,2*1024*1024)
            result,vals=evaluate(raw,ref,names,a.reference_version,a.reference_pcap_sha);report.update(result)
            if rf.digest(rf.bounded_read(rf.ROOT/'models/random_forest.joblib'))!=rf.MODEL_SHA:raise ValueError('frozen model hash mismatch')
            report['model_integrity']='HASH_VERIFIED'
            if a.allow_synthetic_smoke:
                model=rf.load_model(rf.ROOT,names);report['model_integrity']='VERIFIED_LOADED'
                with closing(sqlite3.connect(STATE/'scores.sqlite3',timeout=10)) as conn:
                    count,score=smoke(conn,model,names,vals,report);report.update(new_scores=count,scores=[score],status='SYNTHETIC_RF_SMOKE_TEST')
        except (OSError,ValueError,TypeError,KeyError,RuntimeError,ImportError,Warning,csv.Error,sqlite3.Error) as e:
            report.update(status='BLOCKED',reason=str(e) if type(e) is ValueError else type(e).__name__)
        pipe.atomic_json(STATE/'latest.json',report)
        print(json.dumps({k:v for k,v in report.items() if k!='differences'},ensure_ascii=False,allow_nan=False));return int(report['status']=='BLOCKED')
if __name__=='__main__': raise SystemExit(main())
