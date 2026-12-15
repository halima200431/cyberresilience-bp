"""Local bank candidate CSV audit and explicit matched-reference experiment.
No capture, remote access, alert publication or operational authorization.
"""
import argparse
from collections import Counter
from contextlib import closing
import csv
import io
import json
import math
from pathlib import Path
import re
import sqlite3
import time
from demo_lab.scripts.collection_guard import single_writer
from demo_lab.sensors import rf_live as rf
from demo_lab.sensors import live_pipeline as pipeline

STATE = rf.ROOT / 'demo_lab/sensors/runtime/rf_feature_validation'
EXPORTS = rf.ROOT / 'demo_lab/sensors/runtime/rf_network_features/candidate_exports'
SCOPE = 'LOCAL_BANK_RF_MATCHED_REFERENCE_EXPERIMENT_ONLY'
POLICY = 'candidate_internal_checks_and_explicit_reference_v1'
MAX_FILES = 100
MAX_ROWS = 500
REL_TOL = 1e-6
ABS_TOL = 1e-6
INTEGER = {0,1,2,3,4,5,6,7,10,11,18,19,20,23,24,25,28,29,30,31,32,33,34,35,38,39,43,44,45,46,47,48,49,50,55,66,67,68,69,72,73,76,77}

def close(a,b):
    return math.isclose(a,b,rel_tol=REL_TOL,abs_tol=ABS_TOL)

def read_csv(raw,names):
    reader=csv.reader(io.StringIO(raw.decode('utf-8-sig'),newline=''),strict=True)
    if next(reader,None)!=names: raise ValueError('exact ordered 78 columns required; no label or metadata')
    rows=[]
    for row in reader:
        if len(row)!=78 or len(rows)>=MAX_ROWS: raise ValueError('row width or batch limit')
        try: v=[float(x) for x in row]
        except ValueError: raise ValueError('nonnumeric or empty value') from None
        if any(not math.isfinite(x) or not 0<=x<=rf.MAX_FLOAT for x in v): raise ValueError('nonfinite, negative or out-of-range value')
        rows.append(v)
    if not rows: raise ValueError('empty CSV')
    return rows

def read_candidate(path,names):
    if path.is_symlink() or not path.is_file(): raise ValueError('candidate must be regular local file')
    raw=rf.bounded_read(path,2*1024*1024)
    return rf.digest(raw),read_csv(raw,names)

def row_audit(v,names):
    issues=[]
    def require(condition,label):
        if not condition: issues.append(label)
    def eq(i,b): require(close(v[i],b),names[i])
    require(all(v[i].is_integer() for i in INTEGER),'integer_units')
    require(v[0]==8080,'bank_destination_port')
    nf,nb,fb,bb=v[2:6]; dur=v[1]; n=nf+nb
    require(0<dur<=120_000_000 and nf>=1 and nb>=1,'duration_or_bidirectional_counts')
    if dur<=0 or nf<1 or nb<1 or not nf.is_integer() or not nb.is_integer():
        return {'issues':issues,'data_bearing':fb+bb>0,'internal_consistency':False}
    sec=dur/1e6
    for i,b in ((8,fb/nf),(12,bb/nb),(14,(fb+bb)/sec),(15,n/sec),(16,dur/(n-1)),(36,nf/sec),(37,nb/sec),(38,min(v[7],v[11])),(39,max(v[6],v[10])),(40,(fb+bb)/n),(42,v[41]**2),(51,nb/nf),(52,(fb+bb)/n),(53,fb/nf),(54,bb/nb),(55,v[34])): eq(i,b)
    for mx,mn,mean in ((6,7,8),(10,11,12),(39,38,40),(18,19,16),(23,24,21),(28,29,26),(72,73,70),(76,77,74)):
        require(v[mn]<=v[mean]+ABS_TOL and v[mean]<=v[mx]+ABS_TOL,names[mean]+'_bounds')
    for count,total,mean,mx,mn,std in ((nf,20,21,23,24,22),(nb,25,26,28,29,27)):
        require(v[total]<=dur and v[mx]<=v[total],names[total]+'_bounds')
        eq(mean,v[total]/(count-1) if count>1 else 0)
        if count<=1: require(all(v[i]==0 for i in (total,mx,mn,std)),names[total]+'_single_packet')
    require(v[18]<=dur and v[72]<=dur and v[76]<=dur,'time_bounds')
    require(all(v[i]<=n for i in range(43,51)),'flag_counts')
    require(v[46]==v[30]+v[31] and v[48]==v[32]+v[33],'directional_flag_totals')
    require(v[30]<=nf and v[32]<=nf and v[31]<=nb and v[33]<=nb,'directional_flag_bounds')
    require(20*nf<=v[34]<=60*nf and 20*nb<=v[35]<=60*nb and 20<=v[69]<=60,'tcp_header_bytes')
    require(v[66]<=65535 and v[67]<=65535,'raw_tcp_window_bounds')
    require(v[68]<=nf and (v[68]>0)==(fb>0),'forward_data_packet_count')
    require(0<v[62]<=nf and 0<v[64]<=nb and close(v[62]/nf,v[64]/nb),'subflow_packet_counts')
    eq(63,fb*v[62]/nf);eq(65,bb*v[64]/nb)
    for base,count,bytes_ in ((56,nf,fb),(59,nb,bb)):
        bulk=v[base:base+3]
        require(all(x==0 for x in bulk) or (0<bulk[0]<=bytes_ and 4<=bulk[1]<=count and bulk[2]>0),names[base]+'_bounds')
    return {'issues':issues,'data_bearing':fb+bb>0,'internal_consistency':not issues}

def audit_exports(folder,names):
    files=sorted(folder.glob('*.candidate.csv'))
    if len(files)>MAX_FILES: raise ValueError('candidate file limit; archive manually')
    out=[]; totals=Counter(); seen=set()
    for f in files:
        try:
            sha,rows=read_candidate(f,names)
            if sha in seen:
                out.append({'file':f.name,'sha256':sha,'status':'DUPLICATE_EXPORT'});continue
            seen.add(sha); checks=[row_audit(v,names) for v in rows]
            counts=Counter('INVALID' if not c['internal_consistency'] else ('DATA_BEARING' if c['data_bearing'] else 'NO_TCP_PAYLOAD') for c in checks)
            totals.update(counts)
            out.append({'file':f.name,'sha256':sha,'rows':len(rows),'status':'AUDITED','counts':dict(counts),'row_checks':[dict(row_number=i+1,**c) for i,c in enumerate(checks)]})
        except (OSError,ValueError,csv.Error) as e:
            out.append({'file':f.name,'status':'BLOCKED_EXPORT','reason':str(e) if type(e) is ValueError else type(e).__name__});totals['BLOCKED_EXPORT']+=1
    return out,dict(totals)

def compare(candidate,reference,names):
    if len(candidate)!=len(reference): raise ValueError('reference row count mismatch')
    result=[]
    for i,(a,b) in enumerate(zip(candidate,reference),1):
        diffs=[names[j] for j,(x,y) in enumerate(zip(a,b)) if not (x==y if j in INTEGER else close(x,y))]
        checks=row_audit(a,names)
        result.append({'row_number':i,'mismatching_features':diffs,'matching_features':78-len(diffs),'eligible':not diffs and checks['internal_consistency'] and checks['data_bearing']})
    return result

def reference_batch(manifest_path,folder,names):
    m=json.loads(rf.bounded_read(manifest_path,64*1024))
    if m.get('schema_version')!=1 or m.get('same_flows_same_order_attested') is not True: raise ValueError('explicit same-flow order attestation required')
    for k in ('reference_exporter_version','matching_evidence'):
        if not isinstance(m.get(k),str) or not 1<=len(m[k].strip())<=1000: raise ValueError('reference version and matching evidence required')
    name=m['candidate_file']
    if not re.fullmatch(r'[A-Za-z0-9_-]+\.candidate\.csv',name): raise ValueError('invalid candidate filename')
    f=folder/name; sha,rows=read_candidate(f,names)
    if sha!=m['candidate_sha256']: raise ValueError('candidate SHA mismatch')
    ref=Path(m['reference_csv'])
    if not ref.is_absolute(): ref=manifest_path.parent/ref
    if ref.is_symlink() or ref.resolve()==f.resolve(): raise ValueError('reference must be independent file')
    raw=rf.bounded_read(ref,2*1024*1024); refsha=rf.digest(raw)
    if refsha!=m['reference_sha256']: raise ValueError('reference SHA mismatch')
    # Identical files are not credible independent evidence here. Exact numerical agreement can use different CSV formatting.
    if refsha==sha: raise ValueError('identical file bytes cannot establish independent reference')
    matched=compare(rows,read_csv(raw,names),names)
    return sha,refsha,rows,matched,{'reference_exporter_version':m['reference_exporter_version'],'matching_evidence':m['matching_evidence'],'matching_provenance':'OPERATOR_ATTESTED_NOT_INDEPENDENTLY_VERIFIED'}

def open_store(path):
    conn=sqlite3.connect(path,timeout=10)
    conn.execute('CREATE TABLE IF NOT EXISTS scores (model_sha TEXT, policy TEXT, batch_sha TEXT, reference_sha TEXT, row_number INTEGER, result TEXT NOT NULL, PRIMARY KEY(model_sha,policy,batch_sha,reference_sha,row_number))')
    conn.commit();return conn

def score(conn,model,names,sha,refsha,rows,matched,provenance):
    import pandas as pd
    eligible=[r['row_number'] for r in matched if r['eligible']]
    key=(rf.MODEL_SHA,POLICY,sha,refsha)
    existing={r[0] for r in conn.execute('SELECT row_number FROM scores WHERE model_sha=? AND policy=? AND batch_sha=? AND reference_sha=?',key)}
    if existing and existing!=set(eligible): raise ValueError('stored batch eligibility mismatch')
    if existing or not eligible: return 0,None
    if conn.execute('SELECT count(*) FROM scores').fetchone()[0]+len(eligible)>rf.MAX_HISTORY: raise ValueError('history limit')
    t=time.perf_counter();frame=pd.DataFrame([rows[i-1] for i in eligible],columns=names,dtype='float64')
    labels=model.predict(frame);values=model.predict_proba(frame)[:,1];ms=round((time.perf_counter()-t)*1000,3)
    if len(labels)!=len(eligible) or len(values)!=len(eligible): raise ValueError('model output length mismatch')
    results=[]
    for i,label,value in zip(eligible,labels,values):
        if label not in (0,1) or not math.isfinite(float(value)) or not 0<=value<=1: raise ValueError('invalid model output')
        r={'scope':SCOPE,'policy':POLICY,'model_sha256':rf.MODEL_SHA,'candidate_sha256':sha,'reference_sha256':refsha,'row_number':i,'predicted_label':'DDoS' if label==1 else 'BENIGN','conditional_rf_score':float(value),'scored_utc':pipeline.utc(time.time()),'batch_transform_and_inference_ms':ms,'batch_size':len(eligible),'training_equivalence':'NOT_ESTABLISHED','live_scoring_ready':False,'provenance':provenance}
        results.append((*key,i,json.dumps(r,allow_nan=False)))
    with conn: conn.executemany('INSERT INTO scores VALUES (?,?,?,?,?,?)',results)
    return len(results),ms

def cycle(conn,names,model,model_state,model_reason,folder,manifest,allow):
    exports,counts=audit_exports(folder,names)
    out={'schema_version':1,'scope':SCOPE,'policy':POLICY,'generated_utc':pipeline.utc(time.time()),'status':'AUDIT_ONLY','model_integrity':model_state,'model_reason':model_reason,'coverage':'UNVERIFIED_PARTIAL','training_equivalence':'NOT_ESTABLISHED','certified_features':0,'live_scoring_ready':False,'rf_ready':False,'model_input_authorized':False,'exports':exports,'counts':counts,'reference_status':'NOT_SUPPLIED','comparison':None,'new_scores':0,'batch_inference_ms':None,'reason':None,'limitations':['Internal consistency checks test candidate definitions, not CICIDS2017 equivalence. Data-bearing does not prove banking activity or representativeness.','Reference pairing is operator-attested; independent provenance must be established outside this module. Existing exports do not retain flow identifiers.','No operational classification or publication. No change to RF or capture services.']}
    if manifest:
        try:
            sha,refsha,rows,matched,provenance=reference_batch(manifest,folder,names)
            out['comparison']={'candidate_sha256':sha,'reference_sha256':refsha,'rows':matched,'provenance':provenance,'relative_tolerance':REL_TOL,'absolute_tolerance':ABS_TOL}
            out['reference_status']='MATCHED_REFERENCE_DIAGNOSTIC';out['status']='REFERENCE_COMPARED'
            if allow:
                if model is None: raise ValueError('frozen RF not loaded')
                out['new_scores'],out['batch_inference_ms']=score(conn,model,names,sha,refsha,rows,matched,provenance)
                out['status']='MATCHED_REFERENCE_EXPERIMENT' if any(r['eligible'] for r in matched) else 'NO_ELIGIBLE_DATA_FLOWS'
        except (OSError,ValueError,KeyError,TypeError,csv.Error,sqlite3.Error,RuntimeError) as e:
            out['status']='BLOCKED_REFERENCE_OR_EXPERIMENT';out['reason']=str(e) if type(e) is ValueError else type(e).__name__
    out['history_score_count']=conn.execute('SELECT count(*) FROM scores').fetchone()[0]
    out['scores']=[json.loads(r[0]) for r in conn.execute('SELECT result FROM scores ORDER BY rowid DESC LIMIT 100')][::-1]
    return out

def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--interval',type=int,default=30);ap.add_argument('--once',action='store_true');ap.add_argument('--reference-manifest',type=Path);ap.add_argument('--allow-reference-experiment',action='store_true');a=ap.parse_args()
    if not 10<=a.interval<=120: ap.error('interval 10..120')
    if a.allow_reference_experiment and not a.reference_manifest: ap.error('reference manifest required')
    STATE.mkdir(parents=True,exist_ok=True)
    try:
        with single_writer(STATE/'rf_feature_validation.lock'),closing(open_store(STATE/'scores.sqlite3')) as conn:
            names=rf.feature_names();model=None;model_state='UNVERIFIED';reason=None
            try:
                if rf.digest(rf.bounded_read(rf.ROOT/'models/random_forest.joblib'))!=rf.MODEL_SHA: raise ValueError('model hash mismatch')
                model_state='HASH_VERIFIED';model=rf.load_model(rf.ROOT,names);model_state='VERIFIED_LOADED'
            except (OSError,ValueError,ImportError,RuntimeError,Warning) as e: reason=str(e) if type(e) is ValueError else type(e).__name__
            while True:
                report=cycle(conn,names,model,model_state,reason,EXPORTS,a.reference_manifest,a.allow_reference_experiment)
                pipeline.atomic_json(STATE/'latest.json',report)
                print(json.dumps({k:report[k] for k in ('status','model_integrity','model_reason','counts','reference_status','new_scores','history_score_count','live_scoring_ready','reason')},sort_keys=True),flush=True)
                if a.once:return int(report['status'].startswith('BLOCKED'))
                time.sleep(a.interval)
    except KeyboardInterrupt: print('Stopped. Check report freshness.');return 0
    except (OSError,ValueError,RuntimeError,sqlite3.Error) as e:
        print('BLOCKED:',str(e) if type(e) is ValueError else type(e).__name__,flush=True);return 1

if __name__=='__main__': raise SystemExit(main())
