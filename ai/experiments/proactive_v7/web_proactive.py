"""V6 supervised web reconnaissance triage, offline replay, not forecasting."""
import argparse,csv,json,math,collections,platform
from pathlib import Path
import numpy as np
import joblib,sklearn
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from threadpoolctl import threadpool_limits
import proactive as p
DEV=p.TRAIN+p.VALID
ALPHAS=(.001,.0025,.005,.01)
METHODS=('logistic','boosting')
BASE=p.FEATURES
FEATURES=tuple(f'{k}_{s}s' for s in (30,60,300) for k in BASE)
BUDGET=.5

def read_csv(path):
    with path.open(encoding='utf-8-sig',newline='') as f:return list(csv.DictReader(f))
def div(a,b):return a/b if b else None

def episode(phases):
    early=[(a,b,n) for a,b,n in phases if n in p.EARLY]
    if not early:raise ValueError('no reconnaissance phase')
    start=min(a for a,b,n in early)
    web=min((a for a,b,n in phases if n=='webshell' and a>start),default=None)
    if web is None:raise ValueError('no subsequent webshell')
    return start,web,early

def target(a,b,ep):
    start,web,early=ep
    if any(x<b and y>a for x,y,_ in early):return 1 if a>=start and b<web else -1
    return 0

def features(rows):
    t=np.array([r['start'] for r in rows],dtype=np.int64);x=np.array([[r[k] for k in BASE] for r in rows],dtype=float)
    if not len(t) or np.any(np.diff(t)<=0) or not np.isfinite(x).all() or np.any(x<0):raise ValueError('invalid features/time order')
    parts=[x]
    for width in (60,300):
        l=np.searchsorted(t,t+30-width,side='left');cs=np.vstack([np.zeros(x.shape[1]),np.cumsum(x,axis=0)]);v=cs[1:]-cs[l]
        for j in (BASE.index('max_client_targets'),BASE.index('max_client_ports')):v[:,j]=[x[a:i+1,j].max() for i,a in enumerate(l)]
        parts.append(v)
    return np.log1p(np.column_stack(parts))

def load(root,v3):
    manifest=json.loads((v3/'manifest.json').read_text(encoding='utf-8'));manifest={k.replace('\\','/'):v for k,v in manifest.items()}
    expected={'AIT-Alerts/ait_ads.zip','AIT-Alerts/labels.csv'}|{f'AIT-Netflow/{s}_netflows.zip' for s in p.SCENARIOS}
    if set(manifest)!=expected:raise ValueError('manifest mismatch')
    for n,m in manifest.items():
        if (root/n).stat().st_size!=m['bytes'] or p.sha256(root/n)!=m['sha256']:raise ValueError('source differs: '+n)
    report=json.loads((v3/'report.json').read_text(encoding='utf-8'));quality=json.loads((v3/'data_quality.json').read_text(encoding='utf-8'))
    if report['status']!='complete' or report['window_seconds']!=30:raise ValueError('invalid V3')
    phases=p.get_labels(root/'AIT-Alerts'/'labels.csv');eps={s:episode(phases[s]) for s in p.SCENARIOS};groups={s:[] for s in p.SCENARIOS};seen=set()
    for r in read_csv(v3/'windows_scored.csv'):
        s=r['scenario'];a=int(r['start']);b=int(r['end']);key=s,a
        if s not in groups or key in seen or b-a!=30 or a%30 or not quality[s]['common_span'][0]<=a<b<=quality[s]['common_span'][1]:raise ValueError('invalid window '+str(key))
        seen.add(key);names,_=p.phase_flags(a,b,phases[s]);attack=int(bool(names))
        if attack!=int(r['attack']):raise ValueError('label mismatch '+str(key))
        groups[s].append(dict(scenario=s,start=a,end=b,**{k:int(r[k]) for k in BASE},target=target(a,b,eps[s]),attack=attack,phases=';'.join(names),v3=int(r['priority'])))
    for s,rows in groups.items():
        rows.sort(key=lambda r:r['start'])
        if len(rows)!=quality[s]['active_windows'] or sum(r['attack'] for r in rows)!=quality[s]['active_attack_windows']:raise ValueError('count mismatch '+s)
    return groups,phases,quality,manifest

def fold_plan():
    for i,s in enumerate(DEV):
        cal=DEV[(i+1)%len(DEV)];yield tuple(t for t in DEV if t not in (s,cal)),cal,s

def fit(method,groups,xx,train):
    if not set(train)<=set(DEV):raise ValueError('test group in fit')
    x=np.concatenate([xx[s] for s in train]);y=np.array([r['target'] for s in train for r in groups[s]]);keep=y>=0;x=x[keep];y=y[keep]
    if len(set(y))!=2:raise ValueError('missing class')
    if method=='logistic':m=make_pipeline(StandardScaler(),LogisticRegression(C=.3,class_weight='balanced',max_iter=1000,random_state=42))
    elif method=='boosting':m=HistGradientBoostingClassifier(max_iter=60,max_leaf_nodes=15,min_samples_leaf=20,l2_regularization=1.,class_weight='balanced',random_state=42,early_stopping=False)
    else:raise ValueError('unknown method')
    return m.fit(x,y)

def score(m,x):return m.predict_proba(x)[:,1]
def threshold(values,alpha):
    v=np.sort(values)
    if len(v)<100 or not np.isfinite(v).all():raise ValueError('invalid calibration')
    return float(v[math.ceil((1-alpha)*len(v))-1])

def metrics(groups,flags,phases,quality):
    tp=fp=fn=tn=other=benign=benign_n=excluded=excluded_hit=0;ops=[];phase_stats=collections.defaultdict(lambda:[0,0])
    for s,rows in groups.items():
        f=np.asarray(flags[s],dtype=bool)
        if len(f)!=len(rows):raise ValueError('flag size mismatch')
        start,web,early=episode(phases[s]);lo,hi=quality[s]['common_span'];eligible=lo<=start<web<=hi;hits=[];n=0
        for r,h in zip(rows,f):
            y=r['target']
            if y<0:excluded+=1;excluded_hit+=int(h);continue
            if y==1:
                n+=1;tp+=int(h);fn+=int(not h)
                if h:hits.append(r['end'])
                for ph in set(r['phases'].split(';')) & p.EARLY:phase_stats[ph][0]+=1;phase_stats[ph][1]+=int(h)
            else:
                fp+=int(h);tn+=int(not h)
                if r['attack']:other+=int(h)
                else:benign_n+=1;benign+=int(h)
        if eligible and not n:eligible=False
        hit=min(hits,default=None) if eligible else None
        ops.append(dict(scenario=s,eligible=eligible,early_windows=n,hit_windows=len(hits),first_decision=hit,webshell_start=web,lead_seconds=web-hit if hit is not None else None,latency_seconds=hit-start if hit is not None else None))
    eligible=sum(o['eligible'] for o in ops);hits=sum(o['lead_seconds'] is not None for o in ops)
    return dict(tp=tp,fp=fp,fn=fn,tn=tn,precision=div(tp,tp+fp),recall=div(tp,tp+fn),f1=div(2*tp,2*tp+fp+fn),non_target_priorities_per_active_hour=div(fp,(fp+tn)/120),outside_annotated_attack_priorities=benign,other_attack_priorities=other,outside_attack_priorities_per_active_hour=div(benign,benign_n/120),excluded_boundary_windows=excluded,excluded_boundary_priorities=excluded_hit,eligible=eligible,hits=hits,coverage=div(hits,eligible),opportunities=ops,phase_metrics={k:{'windows':v[0],'hits':v[1],'recall':div(v[1],v[0])} for k,v in phase_stats.items()})

def rank(m):
    w=m['non_target_priorities_per_active_hour'];return (m['coverage'] or 0,w is not None and w<=BUDGET,m['f1'] or 0,m['recall'] or 0,-(w if w is not None else 1e9))

def ref_flags(groups,v4,v5):
    keys={(s,r['start']) for s in p.TEST for r in groups[s]};v4map={};v5keys=set()
    for r in read_csv(v4/'selected_test_windows.csv'):
        key=r['scenario'],int(r['start'])
        if key in v4map or key not in keys or int(r['priority']) not in (0,1):raise ValueError('invalid V4 key')
        v4map[key]=int(r['priority'])
    if set(v4map)!=keys:raise ValueError('missing V4 rows')
    for r in read_csv(v5/'host_priorities.csv'):
        key=r['scenario'],int(r['window_start'])
        if key not in keys or int(r['priority'])!=1:raise ValueError('invalid V5 priority')
        v5keys.add(key)
    rep=json.loads((v5/'report.json').read_text(encoding='utf-8'));v=next(r for r in rep['comparison'] if r['candidate']==rep['selection']['method'])
    if len(v5keys)!=v['tp']+v['fp']:raise ValueError('V5 priority count mismatch')
    return {'V3':{s:[r['v3'] for r in groups[s]] for s in p.TEST},'V4':{s:[v4map[s,r['start']] for r in groups[s]] for s in p.TEST},'V5':{s:[(s,r['start']) in v5keys for r in groups[s]] for s in p.TEST}}

def run(root,v3,v4,v5,out):
    out.mkdir(parents=True,exist_ok=False);groups,phases,quality,manifest=load(root,v3);xx={s:features(groups[s]) for s in DEV};dev={s:groups[s] for s in DEV};truth={s:np.array([r['target'] for r in groups[s]]) for s in DEV}
    all_flags={(m,a):{} for m in METHODS for a in ALPHAS};folds=[]
    for train,cal,hold in fold_plan():
        print('CV',train,cal,hold,flush=True)
        for m in METHODS:
            model=fit(m,dev,xx,train);c=score(model,xx[cal]);v=score(model,xx[hold]);
            for alpha in ALPHAS:
                cut=threshold(c[truth[cal]==0],alpha);all_flags[m,alpha][hold]=v>cut;folds.append(dict(method=m,alpha=alpha,train=train,calibration=cal,validation=hold,threshold=cut,metrics=metrics({hold:dev[hold]},{hold:v>cut},phases,quality)))
    results=[dict(method=m,alpha=a,**metrics(dev,f,phases,quality)) for (m,a),f in all_flags.items()];chosen=max(results,key=rank);selection={k:chosen[k] for k in ('method','alpha')};p.dump(out/'selection_frozen.json',dict(selection=selection,cv=chosen,policy='coverage then workload <=0.5 then F1 then recall then workload',test_reused=True));p.dump(out/'cv.json',folds);p.dump(out/'cv_summary.json',results);print('Frozen',selection,flush=True)
    test={s:groups[s] for s in p.TEST};xt={s:features(test[s]) for s in p.TEST};refs=ref_flags(groups,v4,v5);comparison={k:metrics(test,f,phases,quality) for k,f in refs.items()}
    model=fit(selection['method'],dev,xx,p.TRAIN);cal=p.VALID[0];cut=threshold(score(model,xx[cal])[truth[cal]==0],selection['alpha']);ss={s:score(model,xt[s]) for s in p.TEST};flags={s:v>cut for s,v in ss.items()};comparison['V6']=metrics(test,flags,phases,quality)
    joblib.dump(dict(model=model,threshold=cut,features=FEATURES,selection=selection,transform='log1p trailing counts/max',action_mode='human_review'),out/'selected_model.joblib')
    p.dump(out/'report.json',dict(status='complete',scope='reconnaissance before subsequent webshell',selection=selection,threshold=cut,comparison=comparison,source_manifest=manifest,baseline_windows_sha256=p.sha256(v3/'windows_scored.csv'),baseline_v4_sha256=p.sha256(v4/'selected_test_windows.csv'),baseline_v5_sha256=p.sha256(v5/'host_priorities.csv'),versions=dict(python=platform.python_version(),numpy=np.__version__,sklearn=sklearn.__version__),limits=['retrospective test reused','temporal proxy labels','forensic alert timestamps not ingestion latency','no IP attribution from global model','no actual mitigation']))
    flat=[dict(version=k,**{n:v for n,v in r.items() if not isinstance(v,(dict,list))}) for k,r in comparison.items()];p.write_csv(out/'comparison.csv',flat);rows=[]
    with (out/'splunk_events.jsonl').open('w',encoding='utf-8') as f:
        for s in p.TEST:
            for r,v,h in zip(test[s],ss[s],flags[s]):
                rows.append(dict(scenario=s,start=r['start'],end=r['end'],score=float(v),priority=int(h),target=r['target'],phases=r['phases']))
                if h:
                    evidence={k:r[k] for k in ('scan_alerts','web_alerts','max_client_targets','max_client_ports','incomplete_tcp','flows')};e=dict(scenario=s,window_end=r['end'],score=float(v),threshold=cut,decision='INVESTIGATE_WEB_RECON',action_mode='human_review',scope='network_window',observed_indicators=evidence,recommendation='Verifier les journaux HTTP/WAF et IDS, identifier la source et la cible, confirmer un scan non autorise avant toute mesure de restriction.',replay=True);f.write(json.dumps(dict(time=r['end'],sourcetype='resilix:web:priority',event=e))+'\n')
    p.write_csv(out/'test_scored.csv',rows);print(json.dumps(flat,indent=2),flush=True)

if __name__=='__main__':
    ap=argparse.ArgumentParser()
    for k in ('root','v3','v4','v5','out'):ap.add_argument('--'+k,type=Path,required=True)
    a=ap.parse_args()
    with threadpool_limits(limits=1):run(a.root,a.v3,a.v4,a.v5,a.out)
