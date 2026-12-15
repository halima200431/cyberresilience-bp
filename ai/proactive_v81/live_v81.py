"""Local, conditional V8.1 research scores. No alerts, priorities or transport."""
import argparse
from collections import Counter
from contextlib import closing
from datetime import datetime, timezone
import hashlib
from importlib.metadata import version
import json
import math
from pathlib import Path
import sqlite3
import sys
import time

from inference_v81 import InferenceV81, MODEL_SHA256, validate_window
import proactive as p
import v81
import numpy as np
from threadpoolctl import threadpool_limits

ROOT = Path(__file__).resolve().parents[2]
# Script execution from repository root; keep existing model imports intact.
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from demo_lab.scripts.collection_guard import single_writer
from demo_lab.sensors import feature_engineering as fe
from demo_lab.sensors.live_pipeline import atomic_json

RUNTIME = ROOT / 'demo_lab/sensors/runtime'
INPUT = RUNTIME / 'feature_engineering/latest.json'
STATE = RUNTIME / 'v81_live'
SCOPE = 'LOCAL_BANK_V81_CONDITIONAL_EXPERIMENT_ONLY'
VERSIONS = {'numpy':'2.3.5','scikit-learn':'1.8.0','joblib':'1.5.3','threadpoolctl':'3.6.0','scipy':'1.17.0'}
HISTORY = 300
STEP = 30
MAX_AGE = 180
POLICY = 'complete_observed_300s_v1'


def utc(t):
    return datetime.fromtimestamp(t, timezone.utc).isoformat()


def timestamp(s):
    d = datetime.fromisoformat(s.replace('Z','+00:00'))
    if d.tzinfo is None:
        raise ValueError('timezone missing')
    return d.timestamp()


def load_engine():
    for package, expected in VERSIONS.items():
        if version(package) != expected:
            raise ValueError('V8.1 dependency version mismatch: '+package)
    engine = InferenceV81()  # hash verified on the bytes before joblib.load
    if engine.meta['features'] != fe.transformed_names() or list(engine.model.classes_) != [0,1]:
        raise ValueError('frozen feature order or class order mismatch')
    return engine


def read_report(path):
    with Path(path).open('rb') as f:
        data = f.read(8*1024*1024+1)
    if len(data)>8*1024*1024:
        raise ValueError('feature report too large')
    return json.loads(data)


def validate_report(s, now):
    if (s['schema_version'],s['scope'],s['state'],s['coverage']) != (1,'LOCAL_BANK_FEATURE_DIAGNOSTIC_ONLY','RUNNING','UNVERIFIED_PARTIAL'):
        raise ValueError('feature report stopped or incompatible')
    if any(s[k] is not False for k in ('live_scoring_ready','v81_ready','rf_ready')):
        raise ValueError('unexpected readiness claim')
    generated, upstream, cutoff = (timestamp(s[k]) for k in ('generated_utc','upstream_generated_utc','cutoff_utc'))
    if not (-5 <= now-generated <= MAX_AGE and -5 <= now-upstream <= MAX_AGE and upstream <= generated+5):
        raise ValueError('stale or future feature report')
    if cutoff != int((upstream-60)//30)*30:
        raise ValueError('cutoff mismatch')
    v = s['v81']
    if (v['base_count'],v['transformed_count'],v['window_seconds'],v['history_seconds'],v['hold_seconds']) != (12,56,30,300,120):
        raise ValueError('V8.1 timing/schema mismatch')
    if v['input_contract'] != fe.v81_contract() or v['ordered_transformed_features'] != fe.transformed_names():
        raise ValueError('V8.1 ordered contract mismatch')
    if s['window_summary_mismatches'] != 0:
        raise ValueError('upstream summary mismatch; retry a consistent snapshot')
    windows = s['windows']
    if not isinstance(windows,list) or len(windows)!=s['window_count'] or len(windows)>30:
        raise ValueError('window count mismatch')
    previous = None
    for w in windows:
        a,b=w['start'],w['end']
        if type(a) is not int or type(b) is not int or a%STEP or b-a!=STEP or not cutoff-900<=a<b<=cutoff or (previous is not None and a<=previous):
            raise ValueError('invalid window order/bounds')
        previous=a
    return windows


def observed_row(w):
    """Only genuinely reported numeric counts, never model_value or imputation."""
    if w['status']!='DIAGNOSTIC_ONLY' or w['live_scoring_ready'] is not False or w['v81_model_input'] is not None:
        raise ValueError('unexpected window readiness')
    if w['upstream_summary_match'] is not True or w['feature_issues']:
        return None, 'window_quality_or_mismatch'
    fs=w['v81_features']; contracts=fe.v81_contract()
    if [f['name'] for f in fs]!=list(p.FEATURES):
        raise ValueError('base feature order mismatch')
    values={}
    for f,c in zip(fs,contracts):
        if f['unit']!=c['unit'] or set(f['source_records_used'])!=set(c['sources']) or f['coverage_verified'] is not False or f['model_value'] is not None:
            raise ValueError('invalid feature provenance')
        x=f['observed_value']
        if x is None or f['state']!='PARTIAL_OBSERVATION' or f['sources_without_eligible_records']:
            return None,'missing_observation'
        if type(x) is not int or x<0 or any(type(n) is not int or n<=0 for n in f['source_records_used'].values()):
            return None,'invalid_observation'
        values[f['name']]=x
    if w['v81_observed_count']!=12:
        raise ValueError('observed count mismatch')
    return validate_window(dict(scenario='bank-local-experiment',start=w['start'],end=w['end'],**values)),None


def candidates(windows):
    rows={}; reasons=Counter(); eligible=[]; complete=0
    for w in windows:
        row,reason=observed_row(w)
        if row is None:
            reasons[reason]+=1; continue
        complete+=1; rows[w['start']]=(row,w)
        starts=list(range(w['start']-HISTORY,w['start']+STEP,STEP))
        if any(t not in rows for t in starts):
            reasons['insufficient_contiguous_history']+=1; continue
        eligible.append([rows[t] for t in starts])
    return eligible,complete,dict(reasons)


def fingerprint(history):
    # Hash the ordered exact inputs plus provenance diagnostics; a changed input is a revision.
    material={'model':MODEL_SHA256,'policy':POLICY,'rows':[r for r,_ in history],
              'quality':[{'capture_quality':w['capture_quality_observations'],'technical_relays':w['technical_suricata_relays_observed']} for _,w in history]}
    return hashlib.sha256(json.dumps(material,sort_keys=True,separators=(',',':'),allow_nan=False).encode()).hexdigest()


def predict(engine,history):
    rows=[r for r,_ in history]
    tick=time.perf_counter()
    with threadpool_limits(limits=1):
        matrix,names=v81.matrix(rows,engine.meta['variant'])
        if names!=engine.meta['features'] or matrix.shape!=(11,56) or not np.isfinite(matrix).all():
            raise ValueError('invalid transformed features')
        value=float(engine.model.predict_proba(matrix[-1:])[0,1])
    elapsed=(time.perf_counter()-tick)*1000
    if not math.isfinite(value) or not 0<=value<=1:
        raise ValueError('invalid score')
    return value,elapsed


def open_history(path):
    db=sqlite3.connect(path)
    db.execute('CREATE TABLE IF NOT EXISTS scores (input_sha256 TEXT PRIMARY KEY, window_end INTEGER NOT NULL, payload TEXT NOT NULL)')
    db.commit()
    return db


def evaluate(s,engine,db,now):
    windows=validate_report(s,now)
    eligible,complete,reasons=candidates(windows)
    scores=[]; new=0
    with db:
        for history in eligible:
            ident=fingerprint(history); row,w=history[-1]
            old=db.execute('SELECT payload FROM scores WHERE input_sha256=?',(ident,)).fetchone()
            if old:
                scores.append(json.loads(old[0])); continue
            value,ms=predict(engine,history)
            scored_at=time.time()
            result={'input_sha256':ident,'model_sha256':MODEL_SHA256,'policy':POLICY,'window_start_utc':utc(row['start']),
                    'window_end_utc':utc(row['end']),'scored_utc':utc(scored_at),'conditional_score':value,
                    'transform_and_inference_ms':round(ms,3),'window_end_to_score_seconds':round(scored_at-row['end'],3),
                    'history_windows':11,'history_start_utc':utc(history[0][0]['start']),
                    'technical_relays_in_history':sum(x['technical_suricata_relays_observed'] for _,x in history),
                    'scope':SCOPE,'coverage':'UNVERIFIED_PARTIAL','live_scoring_ready':False}
            db.execute('INSERT INTO scores VALUES (?,?,?)',(ident,row['end'],json.dumps(result,allow_nan=False)))
            scores.append(result); new+=1
    total=db.execute('SELECT count(*) FROM scores').fetchone()[0]
    return {'schema_version':1,'scope':SCOPE,'coverage':'UNVERIFIED_PARTIAL','live_scoring_ready':False,'v81_ready':False,
            'model_sha256':MODEL_SHA256,'model_integrity':'VERIFIED','generated_utc':utc(time.time()),
            'feature_report_utc':s['generated_utc'],'status':'CONDITIONAL_PREVIEW' if scores else 'NO_ELIGIBLE_WINDOWS',
            'window_count':len(windows),'fully_observed_windows':complete,'eligible_windows':len(eligible),
            'new_scores':new,'history_score_count':total,'reasons':reasons,'scores':scores,
            'limitations':['No operational detection or calibrated probability. No publication or mitigation.',
                           'Complete observed counts do not certify coverage or training equivalence. Technical relays retained for original contract.',
                           'Conservative local rule: 10 preceding complete contiguous windows plus current; no missing values filled.',
                           'Scores are conditional on the snapshot, revisable after late observations; historical scores are not current decisions.',
                           'Latency from window end includes waiting and collection; not predictive lead time.']}


def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument('--allow-conditional-preview',required=True,action='store_true')
    a.add_argument('--interval',type=int,default=15); a.add_argument('--once',action='store_true'); args=a.parse_args()
    if not 10<=args.interval<=120: a.error('interval 10..120')
    STATE.mkdir(parents=True,exist_ok=True)
    def blocked(reason,integrity):
        out={'schema_version':1,'scope':SCOPE,'coverage':'UNVERIFIED_PARTIAL','live_scoring_ready':False,'v81_ready':False,
             'generated_utc':utc(time.time()),'status':'BLOCKED','model_integrity':integrity,'reason':reason,'scores':[]}
        atomic_json(STATE/'latest.json',out); print(json.dumps(out),flush=True)
    try:
        with single_writer(STATE/'v81_live.lock'):
            try: engine=load_engine()
            except Exception as e:
                blocked(str(e)[:180] if isinstance(e,ValueError) else type(e).__name__,'NOT_VERIFIED'); return 1
            with closing(open_history(STATE/'scores.sqlite3')) as db:
                while True:
                    try:
                        out=evaluate(read_report(INPUT),engine,db,time.time())
                        atomic_json(STATE/'latest.json',out)
                        print(json.dumps({k:v for k,v in out.items() if k not in ('scores','limitations')},sort_keys=True),flush=True)
                    except (OSError,ValueError,KeyError,TypeError,AttributeError,OverflowError,sqlite3.Error) as e:
                        blocked(str(e)[:180] if isinstance(e,ValueError) else type(e).__name__,'VERIFIED')
                        if args.once:return 1
                    if args.once:return 0
                    time.sleep(args.interval)
    except KeyboardInterrupt:
        print('Stopped. Check report freshness.');return 0
    except (RuntimeError,OSError,sqlite3.Error) as e:
        print('BLOCKED:',type(e).__name__,flush=True);return 1

if __name__=='__main__': raise SystemExit(main())
