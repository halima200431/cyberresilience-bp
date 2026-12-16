"""V8.1: causal network-only candidate. All decisions are human-review, not mitigation.
Development choices never read Wheeler/Wilson predictions or labels. Historical test reused.
"""
import argparse, csv, json, math, platform, time
from pathlib import Path
import numpy as np
import sklearn, joblib
from sklearn.ensemble import HistGradientBoostingClassifier
from threadpoolctl import threadpool_limits
import proactive as p
import web_proactive as v6
import v8_data as d

STEP=30
DEV=tuple(v6.DEV)
TEST=tuple(p.TEST)
VARIANTS=('v8_control','hard_positive','temporal_positive')
ALPHAS=(.0001,.00025,.0005,.001,.0025,.005,.01,.02,.04)
HOLDS=(0,60,120,300,600)
MODES=('ai','hybrid')
REF=Path(__file__).parent/'reference'

def matrix(rows,variant):
    flat,_,names=d.arrays(rows,p.FEATURES,STEP,'network')
    if variant not in VARIANTS:raise ValueError('unknown variant')
    if variant!='temporal_positive':return flat,names
    t=np.asarray([r['start'] for r in rows],dtype=np.int64)
    x=np.asarray([[r[k] for k in p.FEATURES] for r in rows],dtype=np.float64)
    parts=[flat]; names=list(names)
    # Causal count of observed slots, rates and variability; no future or identity fields.
    for w in (300,900):
        l=np.searchsorted(t,t+STEP-w);n=np.arange(len(t))-l+1
        cs=np.vstack([np.zeros(x.shape[1]),np.cumsum(x,axis=0)])
        sq=np.vstack([np.zeros(x.shape[1]),np.cumsum(x*x,axis=0)])
        nz=np.vstack([np.zeros(x.shape[1]),np.cumsum(x>0,axis=0)])
        mean=(cs[1:]-cs[l])/n[:,None]; sd=np.sqrt(np.maximum(0,(sq[1:]-sq[l])/n[:,None]-mean**2))
        parts.extend([np.log1p(mean),np.log1p(sd),(nz[1:]-nz[l])/n[:,None],(n/(w//STEP))[:,None]])
        names.extend([k+f'_mean{w}' for k in p.FEATURES]+[k+f'_sd{w}' for k in p.FEATURES]+[k+f'_nonzero{w}' for k in p.FEATURES]+[f'observed_fraction{w}'])
    return np.column_stack(parts).astype(np.float32),names

def fit(variant,train,allowed,groups,mat):
    import v8  # Offline benchmark only; frozen inference does not require PyTorch.
    if not train or len(set(train))!=len(train) or not set(train)<=set(allowed):raise ValueError('held-out scenario in training')
    yy=np.concatenate([v8.labels(groups[s]) for s in train]);keep=yy>=0;y=yy[keep]
    ids=np.concatenate([np.repeat(s,len(groups[s])) for s in train])[keep]
    x=np.concatenate([mat[s][0] for s in train])[keep]
    positive=1. if variant=='v8_control' else 2.
    weights=v8.weights(y,ids,positive)
    def new():return HistGradientBoostingClassifier(max_iter=100,max_leaf_nodes=23,min_samples_leaf=15,l2_regularization=2.,random_state=42,early_stopping=False)
    first=new().fit(x,y,sample_weight=weights);sc=first.predict_proba(x)[:,1]
    # Mining uses training data only. In-sample hard examples are a heuristic.
    for s in train:
        neg=np.flatnonzero((ids==s)&(y==0));hard=neg[sc[neg]>=np.quantile(sc[neg],.98)];weights[hard]*=2.
        if variant!='v8_control':
            pos=np.flatnonzero((ids==s)&(y==1));hard=pos[sc[pos]<=np.quantile(sc[pos],.5)];weights[hard]*=3.
    return new().fit(x,y,sample_weight=weights/weights.mean())

def times(rows):return np.array([r['end'] for r in rows],dtype=np.int64)
def rules(rows):return np.array([r['rule'] for r in rows],dtype=bool)

def persist(t,raw,hold):
    t=np.asarray(t,dtype=np.int64);raw=np.asarray(raw,dtype=bool)
    if len(t)!=len(raw) or np.any(np.diff(t)<=0) or hold<0:raise ValueError('invalid time policy input')
    if not len(t) or hold==0:return raw.copy()
    # Expire using wall-clock time; reset at missing slots. Only a fresh raw hit renews the hold.
    idx=np.arange(len(t));last=np.maximum.accumulate(np.where(raw,idx,-1));segment=np.maximum.accumulate(np.where(np.r_[True,np.diff(t)!=STEP],idx,0))
    return raw|((last>=segment)&(last>=0)&((t-t[np.maximum(last,0)])<=hold))

def decisions(t,score,threshold,hold,rule):
    raw=np.asarray(score)>threshold;ai=persist(t,raw,hold);rule=np.asarray(rule,dtype=bool)
    if len(rule)!=len(ai):raise ValueError('rule length mismatch')
    return {'raw':raw,'ai':ai,'hybrid':ai|rule,'rules':rule}

def assess(g,flags,ep,baseline):
    import v8  # Offline benchmark only; frozen inference does not require PyTorch.
    m=v8.metrics(g,flags,ep,STEP);t=v8.timing(m,baseline);return dict(metrics=m,timing=t,checks=v8.gate(m,t))

def rank(r):
    m,t,g=r['metrics'],r['timing'],r['checks']
    # Preserve coverage; prefer all targets; otherwise protect precision and workload, then maximize recall/F1.
    val=lambda k: m[k] if m[k] is not None else -1.
    return (g['coverage'],all(g.values()),g['precision'] and g['workload'],g['reduction'] and g['paired_all'],val('recall'),val('f1'),val('precision'),-(m['workload'] if m['workload'] is not None else 1e9))

def candidate_key(variant,alpha,hold):return (variant,float(alpha),int(hold))
def compact(r):
    import v8
    return {**v8.flatten(r['metrics']),**v8.timeflat(r['timing']),**{'gate_'+k:v for k,v in r['checks'].items()}}

def cv_search(groups,ep,dev,mat,out):
    import v8  # Offline benchmark only; frozen inference does not require PyTorch.
    # Every fixed candidate uses identical outer folds as V8. Selecting on their pooled scores is exploratory.
    # A second procedure selects on each fold's calibration environment only, then measures untouched holdout.
    g={s:groups[s] for s in dev};baseflags={s:rules(g[s]) for s in dev};baseline=v8.metrics(g,baseflags,ep,STEP)
    flags={(m,candidate_key(v,a,h)):{} for m in MODES for v in VARIANTS for a in ALPHAS for h in HOLDS}
    rawflags={candidate_key(v,a,0):{} for v in VARIANTS for a in ALPHAS}
    honest={m:{} for m in MODES};honest_log=[];folds=[]
    for tr,ca,ho in v8.folds(dev):
        print('CV',tr,'cal',ca,'hold',ho,flush=True)
        cg={ca:g[ca]};hg={ho:g[ho]};cb=v8.metrics(cg,{ca:baseflags[ca]},ep,STEP)
        local={m:[] for m in MODES};hold_dec={}
        for variant in VARIANTS:
            tick=time.monotonic();model=fit(variant,tr,dev,g,mat[variant]);c=model.predict_proba(mat[variant][ca][0])[:,1];h=model.predict_proba(mat[variant][ho][0])[:,1]
            for alpha in ALPHAS:
                threshold=v8.cut(c,v8.labels(g[ca]),alpha)
                rawflags[candidate_key(variant,alpha,0)][ho]=h>threshold
                for duration in HOLDS:
                    key=candidate_key(variant,alpha,duration)
                    cc=decisions(times(g[ca]),c,threshold,duration,baseflags[ca]);hh=decisions(times(g[ho]),h,threshold,duration,baseflags[ho]);hold_dec[key]=hh
                    for mode in MODES:
                        flags[mode,key][ho]=hh[mode];res=assess(cg,{ca:cc[mode]},ep,cb)
                        local[mode].append((key,res,threshold))
            print(' ',variant,round(time.monotonic()-tick,2),'s',flush=True)
        for mode in MODES:
            key,res,th=max(local[mode],key=lambda a:rank(a[1]));honest[mode][ho]=hold_dec[key][mode]
            honest_log.append(dict(mode=mode,train=list(tr),calibration=ca,holdout=ho,candidate=list(key),threshold=th,calibration_metrics=res,holdout_metrics=assess(hg,{ho:honest[mode][ho]},ep,v8.metrics(hg,{ho:baseflags[ho]},ep,STEP))))
        folds.append(dict(train=list(tr),calibration=ca,holdout=ho))
    candidates=[]
    for (mode,key),f in flags.items():
        r=assess(g,f,ep,baseline);raw=assess(g,rawflags[candidate_key(key[0],key[1],0)],ep,baseline)
        candidates.append(dict(mode=mode,variant=key[0],alpha=key[1],hold_seconds=key[2],**r,raw_classifier=raw))
    selected={m:max((r for r in candidates if r['mode']==m),key=rank) for m in MODES}
    # Also select strictly raw classifier (no temporal hold) to expose the actual classifier recall.
    raw_selected=max((r for r in candidates if r['mode']=='ai' and r['hold_seconds']==0),key=rank)
    p.dump(out/'cv_candidates.json',candidates);p.dump(out/'folds.json',folds);p.dump(out/'calibration_only_cv.json',dict(methods={m:assess(g,f,ep,baseline) for m,f in honest.items()},folds=honest_log,interpretation='Candidate selection within each calibration environment, outer holdout untouched. Different policy from pooled fixed-candidate selection.'))
    p.write_csv(out/'cv_candidates.csv',[dict(mode=r['mode'],variant=r['variant'],alpha=r['alpha'],hold_seconds=r['hold_seconds'],**compact(r)) for r in candidates]);p.dump(out/'cv_selected.json',dict(selected=selected,raw_selected=raw_selected,baseline=baseline,optimistic=True))
    return selected,raw_selected,baseline,flags

def compare_ref(groups,ep,base):
    ref=json.loads((REF/'v8_network_reference.json').read_text());rows=list(csv.DictReader((REF/'v8_network_test_flags.csv').open(newline='',encoding='utf-8')));lookup={(r['scenario'],int(r['start'])):r for r in rows}
    keys={(s,r['start']) for s,rs in groups.items() for r in rs}
    if len(lookup)!=len(rows) or set(lookup)!=keys:raise ValueError('V8 reference windows differ')
    for s,rs in groups.items():
        for r in rs:
            old=lookup[s,r['start']]
            if any(int(old[k])!=r[k] for k in ('end','target','attack')):raise ValueError('V8 reference labels differ')
    pred={s:np.asarray([int(lookup[s,r['start']]['boosting_priority']) for r in rs],dtype=bool) for s,rs in groups.items()}
    mm=assess(groups,pred,ep,base)
    if any(mm['metrics'][k]!=ref['test']['metrics'][k] for k in ('tp','fp','fn','tn')):raise ValueError('V8 reference confusion counts differ')
    return ref['cv'],mm

def freeze_and_test(groups,ep,mat,selected,raw_selected,train,cal,test,out,reference=True):
    import v8  # Offline benchmark only; frozen inference does not require PyTorch.
    # Write frozen hyperparameters BEFORE evaluating historical test.
    choices={**selected,'raw_classifier':raw_selected};models=out/'models';models.mkdir()
    frozen={};trained={};g={s:groups[s] for s in (*train,cal)}
    for mode,r in choices.items():
        variant=r['variant'];a=r['alpha'];hold=r['hold_seconds'];key=(variant,a)
        if variant not in trained:trained[variant]=fit(variant,train,(*train,cal),g,mat[variant])
        model=trained[variant];sc=model.predict_proba(mat[variant][cal][0])[:,1];th=v8.cut(sc,v8.labels(g[cal]),a)
        meta=dict(mode='hybrid' if mode=='hybrid' else 'ai',variant=variant,alpha=a,threshold=th,hold_seconds=hold,step=STEP,base=list(p.FEATURES),features=mat[variant][cal][1],train=list(train),calibration=cal,action_mode='human_review',score_is_probability_calibrated=False)
        joblib.dump(dict(model=model,meta=meta),models/(mode+'.joblib'));frozen[mode]=meta
    p.dump(out/'selection_frozen.json',dict(policies=frozen,test=list(test),historical_test_reused=True,selected_on_development_only=True,cv_selection_optimistic=True))
    tg={s:groups[s] for s in test};baseflags={s:rules(tg[s]) for s in test};baseline=v8.metrics(tg,baseflags,ep,STEP);result={};pred={};reload={}
    for mode,meta in frozen.items():
        variant=meta['variant'];model=trained[variant];saved=joblib.load(models/(mode+'.joblib'));reload[mode]=True;pred[mode]={};raw={};score={}
        for s,rs in tg.items():
            x,names=matrix(rs,variant)
            if names!=meta['features']:raise ValueError('feature contract differs')
            sc=model.predict_proba(x)[:,1];re=saved['model'].predict_proba(x)[:,1];dd=decisions(times(rs),sc,meta['threshold'],meta['hold_seconds'],baseflags[s]);dd2=decisions(times(rs),re,meta['threshold'],meta['hold_seconds'],baseflags[s]);k=meta['mode']
            if not np.allclose(sc,re,rtol=1e-7,atol=1e-9) or not np.array_equal(dd[k],dd2[k]):raise ValueError('model reload differs')
            pred[mode][s]=dd[k];raw[s]=dd['raw'];score[s]=sc
        result[mode]=dict(**assess(tg,pred[mode],ep,baseline),raw_classifier=assess(tg,raw,ep,baseline));pred[mode+'_raw']=raw;pred[mode+'_score']=score
    p.dump(out/'reload_verification.json',reload);p.dump(out/'test_report.json',dict(methods=result,rules=baseline,historical_test_reused=True))
    if reference:
        oldcv,oldtest=compare_ref(tg,ep,baseline);comp=[]
        for split,old,new in [('development_cv',oldcv,choices),('historical_test',oldtest,result)]:
            for name,r in new.items():
                for k in v8.TARGETS:
                    a=old['timing']['reduction'] if k=='reduction' else old['metrics'][k];b=r['timing']['reduction'] if k=='reduction' else r['metrics'][k];comp.append(dict(split=split,policy=name,metric=k,v8=a,v81=b,delta=b-a if a is not None and b is not None else None))
        p.write_csv(out/'V8_V81_comparison.csv',comp)
    scored=[]
    with (out/'splunk_events.jsonl').open('w',encoding='utf-8') as f:
        for s,rs in tg.items():
            for i,r in enumerate(rs):
                row={k:r[k] for k in ('scenario','start','end','target','attack','rule')}
                for mode in choices:
                    row.update({mode+'_score':float(pred[mode+'_score'][s][i]),mode+'_raw':int(pred[mode+'_raw'][s][i]),mode+'_priority':int(pred[mode][s][i])})
                scored.append(row)
                if row['ai_priority'] or row['hybrid_priority'] or row['raw_classifier_priority']:
                    event={k:v for k,v in row.items() if k not in ('target','attack')};event.update(action_mode='human_review',replay=True,version='8.1');f.write(json.dumps(dict(time=r['end'],sourcetype='resilix:v81:priority',event=event))+'\n')
    p.write_csv(out/'test_scored.csv',scored);return result,baseline

def run(groups,ep,out,dev=DEV,train=p.TRAIN,cal=p.VALID[0],test=TEST,reference=True):
    if set(train)&{cal} or set(test)&set(dev) or set(dev)!=set(train)|{cal}:raise ValueError('split overlap')
    # Materialize only development feature matrices until candidate policies frozen.
    mat={v:{s:matrix(groups[s],v) for s in dev} for v in VARIANTS}
    selected,raw,baseline,_=cv_search(groups,ep,dev,mat,out)
    results,rule=freeze_and_test(groups,ep,mat,selected,raw,train,cal,test,out,reference)
    choices={**selected,'raw_classifier':raw};passed={m:all(r['checks'].values()) and all(results[m]['checks'].values()) for m,r in choices.items()}
    return dict(cv=choices,historical_test=results,rules_cv=baseline,rules_test=rule,experimental_pass=passed,decision='EXPERIMENTAL_TARGETS_MET_NEEDS_INDEPENDENT_LAB' if any(passed.values()) else 'TARGETS_NOT_ALL_MET',independent_test=False,operational_approval=False)

def main(args):
    import v8  # Offline benchmark only; frozen inference does not require PyTorch.
    out=args.out;out.mkdir(parents=True,exist_ok=False);report=dict(status='RUNNING',targets=v8.TARGETS,versions=dict(python=platform.python_version(),numpy=np.__version__,sklearn=sklearn.__version__),scope='network only, 30s active windows, reconnaissance target',limitations=['Development scenarios already used in V7/V8; pooled CV selection optimistic; calibration-only CV also reported','Wheeler and Wilson reused, not independent','Persistence is a decision policy, not raw classifier recall','Hybrid is AI policy OR offline scan/web rules, not live Splunk','No missing-window predictions; unannotated is not necessarily benign','No attack prevention or RTO proof; lab remains required','No WEB branch fusion; no new dataset'])
    p.dump(out/'report.json',report)
    try:
        groups,ep,quality,phases,manifest=d.old_data(args.root,args.v3);ref=json.loads((REF/'source_reference.json').read_text())
        if manifest!=ref['source_manifest'] or p.sha256(args.v3/'windows_scored.csv')!=ref['baseline_windows_sha256']:raise ValueError('reference data mismatch')
        for s,(a,b) in ep.items():
            lo,hi=quality[s]['common_span']
            if not lo<=a<b<=hi or not any(r['target']==1 for r in groups[s]):raise ValueError('unobservable episode '+s)
        p.dump(out/'source_manifest.json',manifest);report.update(run(groups,ep,out),status='COMPLETE');p.dump(out/'report.json',report);print(report['decision'],flush=True)
    except Exception as e:
        report.update(status='FAILED_OR_BLOCKED',error=str(e));p.dump(out/'report.json',report);raise

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--root',type=Path,required=True);ap.add_argument('--v3',type=Path,required=True);ap.add_argument('--out',type=Path,required=True);args=ap.parse_args()
    with threadpool_limits(limits=1):main(args)
