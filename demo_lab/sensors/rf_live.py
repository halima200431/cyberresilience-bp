"""Local RF E0 preflight and explicit, immutable feature-batch experiment.
No extraction from incomplete telemetry, alert publication or response actions.
"""
import argparse
from contextlib import closing
import csv
from datetime import datetime, timezone
import hashlib
import importlib.metadata as md
import io
import json
import math
from pathlib import Path
import re
import sqlite3
import time
import warnings

from demo_lab.scripts.collection_guard import single_writer
from demo_lab.sensors import live_pipeline as p

ROOT = p.ROOT
STATE = ROOT / 'demo_lab/sensors/runtime/rf_live'
AUDIT = ROOT / 'demo_lab/sensors/runtime/feature_engineering/latest.json'
MODEL_SHA = '000a90eeae683176b4de16798a7af352efc66dc5d9016f19069a5857ca868b87'
FEATURE_SHA = 'de9d4d735b2635678c79c337ba0f7513093051d1a4af1953e915db5988e132fa'
VERSIONS = {'scikit-learn':'1.9.1','joblib':'1.6.0','numpy':'2.5.5','scipy':'1.18.1','pandas':'3.1.2','threadpoolctl':'3.8.0','narwhals':'2.30.0'}
MAX_BYTES = 16 * 1024 * 1024
MAX_ROWS = 5000
MAX_HISTORY = 100000
MAX_FLOAT = 3.4028234663852886e38
SCOPE = 'LOCAL_BANK_RF_EXPLICIT_BATCH_EXPERIMENT_ONLY'


def digest(raw): return hashlib.sha256(raw).hexdigest()


def bounded_read(path, limit=MAX_BYTES):
    with Path(path).open('rb') as f:
        raw = f.read(limit + 1)
    if len(raw) > limit: raise ValueError('file exceeds size limit')
    return raw


def feature_names(root=ROOT):
    raw = bounded_read(root/'api/features.json')
    if digest(raw.replace(b'\r\n',b'\n')) != FEATURE_SHA: raise ValueError('feature contract hash mismatch')
    names = json.loads(raw)
    if len(names)!=78 or len(set(names))!=78: raise ValueError('feature contract invalid')
    return names


def actual_versions():
    out = {}
    for name in VERSIONS:
        try: out[name] = md.version(name)
        except md.PackageNotFoundError: out[name] = None
    return out


def load_model(root, names):
    # Check the immutable trusted bytes before deserialization. Never accept an uploaded model.
    raw = bounded_read(root/'models/random_forest.joblib')
    if digest(raw) != MODEL_SHA: raise ValueError('model hash mismatch')
    if actual_versions() != VERSIONS: raise ValueError('RF dependency versions mismatch')
    import joblib
    from sklearn.ensemble import RandomForestClassifier
    with warnings.catch_warnings():
        warnings.simplefilter('error')
        model = joblib.load(io.BytesIO(raw))
    if not isinstance(model, RandomForestClassifier): raise ValueError('unexpected model class')
    if model.n_features_in_ != 78 or list(model.feature_names_in_) != names or list(model.classes_) != [0,1]:
        raise ValueError('fitted RF contract mismatch')
    return model


def audit(path, names, now):
    try:
        a = json.loads(bounded_read(path))
        age = now - datetime.fromisoformat(a['generated_utc']).timestamp()
        entries = a['rf']['ordered_features']
        if (a['schema_version'] != 1 or a['scope'] != 'LOCAL_BANK_FEATURE_DIAGNOSTIC_ONLY'
            or a['state'] != 'RUNNING' or not -1 <= age <= 180 or a['window_summary_mismatches'] != 0
            or a['rf_ready'] is not False or a['rf']['certified_count'] != 0
            or [x['name'] for x in entries] != names): raise ValueError('upstream not fresh or inconsistent')
        return {'status':'DIAGNOSTIC_ONLY','generated_utc':a['generated_utc'],'candidate_count':sum(x['status']=='CANDIDATE_ONLY' for x in entries),
                'certified_count':0,'ordered_features':entries,'ready_flows':0}
    except (OSError,ValueError,KeyError,TypeError,OverflowError):
        return {'status':'UPSTREAM_UNAVAILABLE_OR_INCONSISTENT','candidate_count':None,'certified_count':0,'ready_flows':0,
                'ordered_features':[{'name':n,'status':'UNVERIFIED'} for n in names]}


def read_batch(path, expected, names):
    if not re.fullmatch(r'[a-fA-F0-9]{64}', expected): raise ValueError('expected CSV SHA256 required')
    raw = bounded_read(path)
    sha = digest(raw)
    if sha != expected.lower(): raise ValueError('CSV hash mismatch')
    r = csv.reader(io.StringIO(raw.decode('utf-8-sig'), newline=''), strict=True)
    header = next(r, None)
    # Original E0 CSV has a final Label. Do not use it in the model.
    if header not in (names, names+['Label']): raise ValueError('exact ordered 78 E0 columns required; optional final Label')
    rows = []
    for row in r:
        if len(row)!=len(header): raise ValueError('CSV row width mismatch')
        if len(rows)>=MAX_ROWS: raise ValueError('CSV row limit exceeded')
        try: values = [float(v) for v in row[:78]]
        except (ValueError,OverflowError): raise ValueError('missing or nonnumeric feature') from None
        if not all(math.isfinite(x) and abs(x)<=MAX_FLOAT for x in values): raise ValueError('nonfinite or out-of-range feature')
        if not values[0].is_integer() or not 0<=values[0]<=65535: raise ValueError('destination port out of range')
        if values[1]<0: raise ValueError('negative flow duration')
        if len(header)==79 and row[78] not in ('0','1'): raise ValueError('expected original numeric E0 label')
        rows.append(values)
    if not rows: raise ValueError('CSV has no data rows')
    return sha, rows


def open_store(path):
    conn = sqlite3.connect(path, timeout=10)
    conn.execute('CREATE TABLE IF NOT EXISTS rf_batch_scores (model_sha TEXT NOT NULL, batch_sha TEXT NOT NULL, row_number INTEGER NOT NULL, result TEXT NOT NULL, PRIMARY KEY(model_sha,batch_sha,row_number))')
    conn.commit()
    return conn


def classify_batch(conn, model, names, sha, rows):
    import pandas as pd
    existing = conn.execute('SELECT count(*) FROM rf_batch_scores WHERE model_sha=? AND batch_sha=?',(MODEL_SHA,sha)).fetchone()[0]
    if existing == len(rows): return 0, None
    if existing != 0: raise ValueError('partial stored batch; manual investigation required')
    total = conn.execute('SELECT count(*) FROM rf_batch_scores').fetchone()[0]
    if total+len(rows)>MAX_HISTORY: raise ValueError('history limit reached')
    t = time.perf_counter()
    frame = pd.DataFrame(rows, columns=names, dtype='float64')
    pred = model.predict(frame); scores = model.predict_proba(frame)[:,1]
    ms = round((time.perf_counter()-t)*1000,3)
    if len(pred)!=len(rows) or len(scores)!=len(rows): raise ValueError('model output length mismatch')
    out = []
    now = p.utc(time.time())
    for i,(label,score) in enumerate(zip(pred,scores),1):
        if label not in (0,1) or not math.isfinite(float(score)) or not 0<=float(score)<=1: raise ValueError('invalid model output')
        result = {'batch_sha256':sha,'row_number':i,'scored_utc':now,'model_sha256':MODEL_SHA,'model_version':'rf-e0-v1',
                  'predicted_label':'ATTACK' if label==1 else 'BENIGN','conditional_rf_score':float(score),
                  'class1_training_label':'DDoS','batch_transform_and_inference_ms':ms,'batch_size':len(rows),'scope':SCOPE,'live_scoring_ready':False,'coverage':'UNVERIFIED_PARTIAL',
                  'training_equivalence':'NOT_ESTABLISHED','input_sha256':digest(p.canonical(rows[i-1]).encode())}
        out.append((MODEL_SHA,sha,i,json.dumps(result,allow_nan=False)))
    with conn:
        conn.executemany('INSERT INTO rf_batch_scores VALUES (?,?,?,?)',out)
    return len(out),ms


def summary(conn, root, names, model, model_state, batch, expected, reason, allow):
    now=time.time(); upstream=audit(AUDIT,names,now)
    out={'schema_version':1,'scope':SCOPE,'generated_utc':p.utc(now),'coverage':'UNVERIFIED_PARTIAL','rf_ready':False,
         'live_scoring_ready':False,'v81_ready':False,'model_sha256':MODEL_SHA,'model_integrity':model_state,
         'expected_versions':VERSIONS,'actual_versions':actual_versions(),'training_classes':['BENIGN','DDoS'],
         'training_equivalence':'NOT_ESTABLISHED','feature_audit':upstream,'live_extractor':'NOT_AVAILABLE',
         'status':'WAITING_COMPATIBLE_FLOW_EXPORT' if model is not None else 'BLOCKED_MODEL',
         'reason':reason,'new_scores':0,'batch_inference_ms':None,'scores':[],
         'limitations':['No 78-feature extractor or equivalence certification in this package. Existing sensor records are not RF inputs.',
         'Explicit local CSV experiment only. Header and numerical checks do not prove feature provenance or training equivalence.',
         'Class ATTACK is the model class trained on DDoS, not a confirmed incident or general attack detector.',
         'No inference for missing features; no score publication; no SOAR decisions.']}
    if batch is not None and model is not None and allow:
        try:
            sha,rows=read_batch(batch,expected,names)
            out['new_scores'],out['batch_inference_ms']=classify_batch(conn,model,names,sha,rows)
            out['status']='EXPLICIT_BATCH_EXPERIMENT'
            out['batch_sha256']=sha;out['batch_rows']=len(rows)
            out['scores']=[json.loads(r[0]) for r in conn.execute('SELECT result FROM rf_batch_scores WHERE model_sha=? AND batch_sha=? ORDER BY row_number DESC LIMIT 100',(MODEL_SHA,sha))][::-1]
        except (OSError,ValueError,RuntimeError,csv.Error,sqlite3.Error) as e:
            out['status']='BLOCKED_BATCH';out['reason']=str(e) if type(e) is ValueError else type(e).__name__
    out['history_score_count']=conn.execute('SELECT count(*) FROM rf_batch_scores WHERE model_sha=?',(MODEL_SHA,)).fetchone()[0]
    return out


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--interval',type=int,default=30);ap.add_argument('--once',action='store_true')
    ap.add_argument('--input-csv',type=Path);ap.add_argument('--input-sha256');ap.add_argument('--allow-batch-experiment',action='store_true')
    a=ap.parse_args()
    if not 10<=a.interval<=120: ap.error('interval 10..120')
    if bool(a.input_csv)!=bool(a.input_sha256) or bool(a.input_csv)!=a.allow_batch_experiment: ap.error('CSV, SHA256 and explicit experiment permission required together')
    STATE.mkdir(parents=True,exist_ok=True)
    try:
        with single_writer(STATE/'rf_live.lock'), closing(open_store(STATE/'scores.sqlite3')) as conn:
            names=feature_names(); model=None; reason=None; state='UNVERIFIED'
            try:
                raw=bounded_read(ROOT/'models/random_forest.joblib')
                if digest(raw)!=MODEL_SHA: raise ValueError('model hash mismatch')
                state='HASH_VERIFIED'
                model=load_model(ROOT,names);state='VERIFIED_LOADED'
            except (OSError,ValueError,ImportError,RuntimeError,Warning) as e:
                reason=str(e) if type(e) is ValueError else type(e).__name__
            while True:
                out=summary(conn,ROOT,names,model,state,a.input_csv,a.input_sha256,reason,a.allow_batch_experiment)
                p.atomic_json(STATE/'latest.json',out)
                print(json.dumps({k:out.get(k) for k in ('status','model_integrity','reason','new_scores','history_score_count','live_scoring_ready','live_extractor','batch_inference_ms')}|{'certified_features':0,'candidate_features':out['feature_audit']['candidate_count'],'upstream':out['feature_audit']['status']},sort_keys=True),flush=True)
                if a.once: return int(out['status'].startswith('BLOCKED'))
                time.sleep(a.interval)
    except KeyboardInterrupt:
        print('Stopped. Check report freshness.');return 0
    except (OSError,ValueError,RuntimeError,sqlite3.Error) as e:
        print('BLOCKED:',type(e).__name__,flush=True);return 1


if __name__=='__main__': raise SystemExit(main())
