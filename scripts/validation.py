"""Validation hors ligne, sans publication. Deux interpréteurs séparés."""
import csv, json, sys, hashlib, time
from pathlib import Path
import numpy as np
from sklearn.metrics import confusion_matrix, roc_curve, precision_recall_curve, auc
from threadpoolctl import threadpool_limits

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'docs/validation2026'
ART=ROOT.parent/'artifacts'
sys.path.insert(0,str(ROOT))
sys.path.insert(0,str(ROOT/'ai/proactive_v81'))
sys.path.insert(0,str(ROOT/'demo_lab/sensors/runtime/comparators'))

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def metrics(y,flags,score,ms):
    tn,fp,fn,tp=map(int,confusion_matrix(y,flags,labels=[0,1]).ravel())
    def ratio(a,b):
        return a/b if b else None
    r=dict(TN=tn,FP=fp,FN=fn,TP=tp,accuracy=(tn+tp)/len(y),precision=ratio(tp,tp+fp),
           rappel=ratio(tp,tp+fn),F1=ratio(2*tp,2*tp+fp+fn),FPR=ratio(fp,fp+tn),
           inference_ms_lot=round(ms,3))
    if score is not None and len(set(y))==2:
        x,z,_=roc_curve(y,score)
        p,q,_=precision_recall_curve(y,score,drop_intermediate=True)
        for key,a,b in [('ROC',x,z),('PR',q,p)]:
            r[key+'_AUC']=float(auc(a,b))
            ix=np.unique(np.linspace(0,len(a)-1,min(500,len(a)),dtype=int))
            r[key]=np.column_stack([a[ix],b[ix]]).tolist()
    return r

def baseline(data,train,y,test,truth,keep):
    import pandas as pd
    cols=['Flow Packets/s','Flow Bytes/s']
    thresholds=train.loc[y==0,cols].quantile(.99)
    start=time.perf_counter()
    flags=(test[cols]>thresholds).any(axis=1)
    ms=(time.perf_counter()-start)*1000
    archive=pd.read_csv(data/'baseline_predictions.csv')
    if not np.array_equal(archive.Label,truth) or not np.array_equal(archive.Prediction_baseline,flags):
        raise ValueError('règle de référence différente')
    return metrics(truth[keep],flags[keep],None,ms)

def reactive():
    import pandas as pd
    from demo_lab.sensors import rf_live as rf
    from sklearn.ensemble import HistGradientBoostingClassifier
    from xgboost import XGBClassifier
    data=ROOT.parent/'cyberresilience-bp/data/processed'
    names=rf.feature_names()
    model=rf.load_model(ROOT,names)
    train,test=[pd.read_csv(data/(k+'.csv')) for k in ('train','test')]
    y=train.pop('Label')
    truth=test.pop('Label')
    if list(train)!=list(test) or list(train)!=list(names) or len(names)!=78:
        raise ValueError('ordre des 78 variables')
    def keys(df):
        return pd.util.hash_pandas_object(df.astype('float64'),index=False)
    x=keys(train)
    keep=~keys(test).isin(x)
    temporal=next((ROOT.parent/'datasets/CICIDS2017_temporal/TrafficLabelling').glob('Friday*DDos*.csv'))
    t=pd.read_csv(temporal,encoding='latin1',low_memory=False)
    t.columns=t.columns.str.strip()
    overlap=int(keys(t[names].apply(pd.to_numeric,errors='coerce')).isin(x).sum())
    out=dict(train=len(train),test=len(test),kept=int(keep.sum()),temporal=len(t),
             temporal_training_matches=overlap,model=rf.MODEL_SHA,columns=list(names),methods={},
             sources={str(p.relative_to(ROOT.parent)):digest(p) for p in [data/'train.csv',data/'test.csv',temporal]})
    for name,clf in [('RF E0',model),('HistGradientBoosting',HistGradientBoostingClassifier(random_state=42,early_stopping=False)),
                     ('XGBoost',XGBClassifier(n_estimators=100,max_depth=6,random_state=42,n_jobs=2))]:
        if clf is not model:
            clf.fit(train,y)
        exam=test.loc[keep]
        start=time.perf_counter()
        scores=clf.predict_proba(exam)
        ms=(time.perf_counter()-start)*1000
        out['methods'][name]=metrics(truth[keep],clf.classes_[scores.argmax(axis=1)],scores[:,1],ms)
    out['methods']['Règle débit P99']=baseline(data,train,y,test,truth,keep)
    return out

def proactive():
    import qualified_snapshot as snap
    import v8, v81, v8_data, proactive as p
    v8.torch.set_num_threads(1)
    ref=ART/'proactive/20261211-220603-1b0274e9/results/windows_scored.csv'
    net=ART/'proactive_v8/20261212-023845-396dd3d0/results/network'
    final=ART/'proactive_v81/20261212-025922-a2eaa46b/results'
    engine=snap.old.load_engine()
    checks={'boosting.joblib':'0dd6f021bc15c8f47babe3dc22b13113e94549a05fe34eed44c785131938e030',
            'random_forest.joblib':'b4c4e4c62cdfa17ebe998a31a84062f010b468d176e306da2eca2a4d295f9e89',
            'lstm.pt':'b6664aee8d5046235982ec09b8f70e1de3d59a74ecb138fee9b27e152fa84be5',
            'lstm.json':'ab14def220e5b0ac15c3084506c3c67a91fe0b03cd163209779c311b2cba213d'}
    for file,h in checks.items():
        if digest(net/'models'/file)!=h:raise ValueError(file)
    out=dict(reference=snap.training_reference(ref),threshold=engine.meta['threshold'],models=checks,
             sources={str(f.relative_to(ROOT.parent)):digest(f) for f in [ref,net/'test_scored.csv',final/'test_scored.csv',final/'test_report.json']},methods={})
    def read(f):
        with f.open(encoding='utf-8-sig') as fh:
            return [r for r in csv.DictReader(fh) if r['scenario'] in p.TEST]
    obs=read(ref)
    a,b=[read(d/'test_scored.csv') for d in [net,final]]
    def key(r):return r['scenario'],int(r['start']),int(r['end'])
    if list(map(key,obs))!=list(map(key,a)) or len(set(map(key,obs)))!=len(obs) or len(a)!=len(b):
        raise ValueError('grille')
    if any(any(i[k]!=j[k] for k in ('scenario','start','end','target','attack','rule')) for i,j in zip(a,b)):
        raise ValueError('annotations')
    groups,ep,_,_,manifest=v8_data.old_data(ROOT.parent/'datasets/PROACTIVE',ref.parent)
    if manifest!=json.loads((ROOT/'ai/proactive_v81/evidence/source_manifest.json').read_text()):
        raise ValueError('manifest V8.1')
    out['raw_sources']=manifest
    episodes={s:ep[s] for s in p.TEST}
    inputs={s:[dict(scenario=s,**{k:int(r[k]) for k in ('start','end',*p.FEATURES)}) for r in obs if r['scenario']==s] for s in p.TEST}
    labels={s:[{k:r[k] for k in ('end','target','attack')} for r in groups[s]] for s in p.TEST}
    if [(r['end'],r['target'],r['attack']) for g in labels.values() for r in g]!=[(int(r['end']),int(r['target']),int(r['attack'])) for r in a]:
        raise ValueError('annotations AIT')
    del groups
    begin=time.perf_counter()
    arrays={s:v8_data.arrays(rows,p.FEATURES,30,'network') for s,rows in inputs.items()}
    out['transform_ms']=(time.perf_counter()-begin)*1000
    y=np.concatenate([v8.labels(g) for g in labels.values()])
    mask=y>=0
    out.update(total=len(y),evaluated=int(mask.sum()))
    for method in ['rules','ai',*v8.METHODS]:
        if method=='ai':model,meta=engine.model,engine.meta
        elif method!='rules':model,meta=v8.load_model(net/'models',method)
        if method!='rules' and any(ar[2]!=meta['features'] for ar in arrays.values()):raise ValueError('ordre')
        start=time.perf_counter()
        pred={s:np.array([r['scan_alerts']>0 or r['web_alerts']>0 for r in inputs[s]]) if method=='rules' else v8.predict(method,model,ar) for s,ar in arrays.items()}
        ms=(time.perf_counter()-start)*1000
        flags={s:v81.persist(v81.times(inputs[s]),z>meta['threshold'],120 if method=='ai' else 0) if method!='rules' else z for s,z in pred.items()}
        flat=np.concatenate(list(pred.values()))
        decisions=np.concatenate(list(flags.values()))
        archive=b if method=='ai' else a
        if not np.array_equal(decisions,[int(r['rule' if method=='rules' else method+'_priority']) for r in archive]):raise ValueError('décisions '+method)
        if method!='rules' and not np.allclose(flat,[float(r[method+'_score']) for r in archive],atol=1e-7,rtol=1e-6):raise ValueError('scores '+method)
        m=v8.metrics(labels,flags,episodes,30)
        if method=='rules':baseline=m
        timing=v8.timing(m,baseline)
        r=metrics(y[mask],decisions[mask],None if method=='rules' else flat[mask],ms)
        r.update(FP_h=m['workload'],anticipés=m['hits'],manqués=m['eligible']-m['hits'],MTTD_s=timing['paired_ai_mttd'],
                 gain_s=timing['mean_gain_seconds'],réduction=timing['reduction'],paires=timing['both'],episodes=m['opportunities'])
        out['methods'][method]=r
        if method=='ai':
            raw={s:z>meta['threshold'] for s,z in pred.items()}
            f=np.concatenate(list(raw.values()))
            if not np.array_equal(f,[int(row['ai_raw']) for row in b]):raise ValueError('sortie brute')
            m=v8.metrics(labels,raw,episodes,30)
            timing=v8.timing(m,baseline)
            out['methods']['raw']=dict(metrics(y[mask],f[mask],flat[mask],ms),FP_h=m['workload'],
                anticipés=m['hits'],manqués=m['eligible']-m['hits'],MTTD_s=timing['paired_ai_mttd'],
                gain_s=timing['mean_gain_seconds'],réduction=timing['reduction'],paires=timing['both'],episodes=m['opportunities'])
    return out

if __name__=='__main__':
    task=sys.argv[1]
    with threadpool_limits(limits=2):
        result={'reseau':proactive,'ddos':reactive}[task]()
    (OUT/(task+'.json')).write_text(json.dumps(result,ensure_ascii=False,allow_nan=False),encoding='utf8')
    print({k:v for k,v in result.items() if isinstance(v,(int,float))})
