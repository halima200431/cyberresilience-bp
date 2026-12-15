"""Real inference on isolated historical records. No packet replay."""
import csv
import hashlib
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOC = ROOT / 'docs/validation2026'


def verified(path, sha):
    if hashlib.sha256(path.read_bytes()).hexdigest() != sha:
        raise ValueError('source integrity')
    return path


def local(key):
    # Evidence keys are stored with Windows separators; '/' is accepted on Windows too.
    return ROOT.parent / Path(*key.replace('\\', '/').split('/'))


def sources(task):
    evidence = json.loads((DOC / (task + '.json')).read_bytes())
    files = {local(k).name: verified(local(k), sha)
             for k, sha in evidence['sources'].items()}
    return evidence, files


def web():
    sys.path.insert(0, str(ROOT / 'ai/proactive_v81'))
    import inference_v81 as inf
    import v8, v8_data
    v8.torch.set_num_threads(1)
    proof, files = sources('reseau')
    path = ROOT.parent / 'artifacts/proactive_v8/20261212-023845-396dd3d0/results/network/models'
    for name, digest in proof['models'].items():
        verified(path / name, digest)
    models = {k: v8.load_model(path, k) for k in ('random_forest', 'lstm')}
    models['random_forest'][0].n_jobs = 1
    report = json.loads(files['test_report.json'].read_bytes())
    episodes = report['methods']['ai']['metrics']['opportunities']
    # Annotations only delimit the excerpt and evaluation. No archived prediction is read as input.
    bounds = {e['scenario']: (int(e['early_start']), int(e['critical_start'])) for e in episodes}
    groups = {k: [] for k in bounds}
    with files['windows_scored.csv'].open(encoding='utf-8-sig') as f:
        for row in csv.DictReader(f):
            name = row['scenario']
            if name not in groups:
                continue
            t0, t3 = bounds[name]
            if t0-1020 <= int(row['start']) < t3+30:
                groups[name].append(dict(scenario=name, **{k:int(row[k]) for k in inf.FIELDS if k!='scenario'}))
    if set(groups) != {'wheeler','wilson'} or not all(groups.values()):
        raise ValueError('episodes')
    engine = inf.InferenceV81()
    total = sum(r['end'] > bounds[k][0]-300 for k,g in groups.items() for r in g)
    yield dict(total=total, model=inf.MODEL_SHA256, sources=proof['sources'], comparators=proof['models'],
               threshold=engine.meta['threshold'], hold_s=120, base=12, transformed=56)
    for name, group in groups.items():
        t0,t3 = bounds[name]
        past = []
        for row in group:
            past.append(row)
            start = time.perf_counter()
            result = engine.score_window(row)
            main_ms = (time.perf_counter()-start)*1000
            end = row['end']
            if end <= t0-300:
                continue
            e = result['event']
            x,seq,features = v8_data.arrays(past, inf.p.FEATURES, 30, 'network')
            scores = {'V8.1':e['score']}
            flags = {'V8.1':bool(e['priority']), 'SIEM':bool(e['rule'])}
            for k,(model,meta) in models.items():
                if features != meta['features']:
                    raise ValueError('comparator feature contract')
                key = 'RF V8' if k=='random_forest' else 'LSTM'
                scores[key] = float(v8.predict(k,model,(x[-1:],seq[-1:],features))[0])
                flags[key] = scores[key] > meta['threshold']
            yield dict(scenario=name, historical=end, logical_s=end-t0, T0=t0 if end>=t0 else None,
                       T3=t3 if end>=t3 else None, observation=row, scores=scores, decisions=flags,
                       inference=result, main_ms=main_ms, processing_ms=(time.perf_counter()-start)*1000)


def ddos():
    sys.path.insert(0,str(ROOT/'demo_lab/sensors/runtime/comparators'))
    import pandas as pd
    import numpy as np
    from demo_lab.sensors import rf_live as rf
    from sklearn.ensemble import HistGradientBoostingClassifier
    from xgboost import XGBClassifier
    from threadpoolctl import threadpool_limits
    evidence,files = sources('ddos')
    names = rf.feature_names()
    train = pd.read_csv(files['train.csv'])
    y = train.pop('Label')
    if len(names)!=78 or list(train)!=names or names!=evidence['columns']:
        raise ValueError('contract')
    raw = pd.read_csv(next(p for p in files.values() if 'DDos' in p.name),encoding='latin1',low_memory=False)
    raw.columns = raw.columns.str.strip()
    # Source wall clock has minute precision and no zone. Never infer an absolute UTC time.
    minutes = pd.to_datetime(raw.Timestamp,format='%m/%d/%Y %H:%M')
    attack = minutes[raw.Label.str.strip()=='DDoS']
    t0, t_end = attack.min(), attack.max()
    delta = (minutes-t0).dt.total_seconds()
    after = (minutes-t_end).dt.total_seconds()
    # Protocol fixed before scoring: phase A (-120..-60 s), start of phase B (0..180 s),
    # phase D return to normal (+60..+180 s after the last annotated DDoS minute).
    # The label only delimits the excerpt; it is never a model input.
    window = delta.between(-120,180) | after.between(60,180)
    segment = raw.loc[window,names].apply(pd.to_numeric,errors='coerce')
    def keys(df):
        return pd.util.hash_pandas_object(df.astype('float64'),index=False)
    valid = segment[np.isfinite(segment).all(axis=1)]
    valid = valid[~keys(valid).isin(keys(train))]
    # Fixed systematic sample per minute, independent of class or score.
    indices = []
    for minute in sorted(minutes.loc[valid.index].unique()):
        ix = valid.index[minutes.loc[valid.index]==minute]
        indices.extend(ix[np.linspace(0,len(ix)-1,min(8,len(ix)),dtype=int)])
    if not indices:
        raise ValueError('no eligible rows')
    cols = ['Flow Packets/s','Flow Bytes/s']
    p99 = train.loc[y==0,cols].quantile(.99)
    forest = rf.load_model(ROOT,names)
    forest.n_jobs=1
    yield dict(total=len(indices),model=rf.MODEL_SHA,sources=evidence['sources'],base=len(names),
               eligible=len(valid),segment=len(segment),p99=p99.to_dict(),precision='minute',zone='unknown',
               protocol='ddos-phases-v2',attack_end=t_end.isoformat(timespec='minutes'),
               phases={'A':'BENIGN avant attaque','B':'Début DDoS annoté (3 min)','D':'Retour à la normale'})
    with threadpool_limits(limits=2):
        models = {'RF E0':forest, 'HistGradientBoosting':HistGradientBoostingClassifier(random_state=42,early_stopping=False),
                  'XGBoost':XGBClassifier(n_estimators=100,max_depth=6,random_state=42,n_jobs=2)}
        for key,model in models.items():
            if key!='RF E0':
                model.fit(train,y)
        for i in indices:
            row = valid.loc[[i],names]
            start = time.perf_counter()
            scores,flags = {},{}
            for key,model in models.items():
                p = model.predict_proba(row)[0]
                scores[key] = float(p[1])
                flags[key] = bool(model.classes_[p.argmax()]==1)
                if key=='RF E0':
                    main_ms = (time.perf_counter()-start)*1000
            flags['P99'] = bool((row[cols]>p99).any(axis=1).iloc[0])
            phase='A' if delta[i]<0 else ('B' if minutes[i]<=t_end else 'D')
            yield dict(scenario='Friday',phase=phase,historical=minutes[i].isoformat(timespec='minutes'),
                       logical_s=int(delta[i]),T0=t0.isoformat(timespec='minutes') if delta[i]>=0 else None,T3=None,
                       observation=row.iloc[0].to_dict(),source_row=int(i),scores=scores,decisions=flags,
                       truth=raw.at[i,'Label'].strip(),main_ms=main_ms,processing_ms=(time.perf_counter()-start)*1000)
