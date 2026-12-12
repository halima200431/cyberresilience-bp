"""V8 candidate benchmark. No automatic mitigation; no cross-sensor score fusion."""
import argparse, csv, json, math, platform, re, statistics, time, zipfile
from pathlib import Path
import numpy as np, joblib, sklearn, torch
from torch import nn
from sklearn.ensemble import RandomForestClassifier, HistGradientBoostingClassifier
from threadpoolctl import threadpool_limits
import proactive as p
import web_proactive as v6
import v8_data as d
METHODS=('random_forest','lstm','boosting')
ALPHAS=(.0001,.00025,.0005,.001,.0025,.005,.01,.02)
TARGETS=dict(precision=.60,recall=.90,f1=.72,workload=.5,coverage=1.,reduction=.30)
SEED=42

def div(a,b):return float(a/b) if b else None

def mean(a):return statistics.mean(a) if a else None

def labels(rows,key='target'):return np.array([r[key] for r in rows],dtype=np.int8)

def folds(dev):
    for i,h in enumerate(dev):
        cal=dev[(i+1)%len(dev)];yield tuple(s for s in dev if s not in (cal,h)),cal,h

class Net(nn.Module):
    def __init__(self,n):
        super().__init__();self.rnn=nn.LSTM(n,24,batch_first=True);self.out=nn.Linear(24,1)
    def forward(self,x):return self.out(self.rnn(x)[0][:,-1]).squeeze(-1)

def scale(x,mu,sd):
    a=x.copy();a[:,:,:-1]=(a[:,:,:-1]-mu)/sd*a[:,:,-1:];return a

def weights(y,groups,positive_factor=1.):
    # Equal positive/negative contribution per scenario, not raw dataset volume.
    w=np.zeros(len(y),dtype=np.float64)
    for s in np.unique(groups):
        for label in (0,1):
            m=(groups==s)&(y==label)
            if not m.any():raise ValueError('training scenario lacks a class: '+s)
            w[m]=(positive_factor if label else 1.)/m.sum()
    return w/w.mean()

def fit(method,train,allowed,groups,aa):
    if not train or not set(train)<=set(allowed):raise ValueError('held-out scenario in training')
    y0=np.concatenate([labels(groups[s]) for s in train]);keep=y0>=0;y=y0[keep];ids=np.concatenate([np.repeat(s,len(groups[s])) for s in train])[keep]
    if len(set(y))!=2:raise ValueError('both classes required')
    w=weights(y,ids)
    if method!='lstm':
        x=np.concatenate([aa[s][0] for s in train])[keep]
        def new():
            if method=='random_forest':return RandomForestClassifier(n_estimators=120,max_depth=14,min_samples_leaf=3,random_state=SEED,n_jobs=1)
            if method=='boosting':return HistGradientBoostingClassifier(max_iter=100,max_leaf_nodes=23,min_samples_leaf=15,l2_regularization=2.,random_state=SEED,early_stopping=False)
            raise ValueError(method)
        model=new().fit(x,y,sample_weight=w)
        # Training-only hard-negative reweighting. In-sample heuristic, not evidence of generalization.
        sc=model.predict_proba(x)[:,1]
        for s in train:
            neg=np.flatnonzero((ids==s)&(y==0));cut=np.quantile(sc[neg],.98);hard=neg[sc[neg]>=cut];w[hard]*=2.
        return new().fit(x,y,sample_weight=w/w.mean())
    torch.manual_seed(SEED);torch.set_num_threads(2)
    obs=np.concatenate([aa[s][1][:,-1,:-1] for s in train]);mu=obs.mean(0);sd=np.maximum(obs.std(0),1e-5)
    # Scale batches lazily, avoiding a second full sequence tensor copy.
    x=np.concatenate([aa[s][1] for s in train])[keep];net=Net(x.shape[2]);opt=torch.optim.Adam(net.parameters(),lr=.002);gen=torch.Generator().manual_seed(SEED)
    for _ in range(6):
        for idx in torch.randperm(len(y),generator=gen).split(512):
            ix=idx.numpy();tx=torch.from_numpy(scale(x[ix],mu,sd));ty=torch.from_numpy(y[ix].astype(np.float32));tw=torch.from_numpy(w[ix].astype(np.float32));opt.zero_grad();loss=(nn.functional.binary_cross_entropy_with_logits(net(tx),ty,reduction='none')*tw).mean();loss.backward();nn.utils.clip_grad_norm_(net.parameters(),5);opt.step()
    return net.eval(),mu,sd

def predict(method,model,a):
    if method!='lstm':return model.predict_proba(a[0])[:,1]
    net,mu,sd=model
    with torch.inference_mode():return np.concatenate([torch.sigmoid(net(torch.from_numpy(scale(a[1][i:i+512],mu,sd)))).numpy() for i in range(0,len(a[1]),512)])

def cut(scores,y,alpha):
    neg=np.sort(scores[y==0])
    if len(neg)<100 or not np.isfinite(scores).all():raise ValueError('insufficient calibration negatives or invalid score')
    return float(neg[math.ceil((1-alpha)*len(neg))-1])

def metrics(groups,flags,episodes,step,key='target',attack_key='attack'):
    tp=fp=fn=tn=outside=other=excluded=excluded_flags=0;ops=[]
    for s,rows in groups.items():
        y=labels(rows,key);f=np.asarray(flags[s],dtype=bool)
        if len(y)!=len(f):raise ValueError('length mismatch')
        tp+=int(((y==1)&f).sum());fp+=int(((y==0)&f).sum());fn+=int(((y==1)&~f).sum());tn+=int(((y==0)&~f).sum());excluded+=int((y<0).sum());excluded_flags+=int(((y<0)&f).sum())
        a=np.array([r[attack_key] for r in rows],dtype=bool);outside+=int(((y==0)&f&~a).sum());other+=int(((y==0)&f&a).sum())
        start,critical=episodes[s];hits=[r['end'] for r,k,h in zip(rows,y,f) if k==1 and h and start<r['end']<critical];t=min(hits,default=None)
        ops.append(dict(scenario=s,eligible=True,observed_target_windows=int((y==1).sum()),first_decision=t,early_start=start,critical_start=critical,latency_seconds=t-start if t is not None else None,margin_seconds=critical-t if t is not None else None))
    hits=sum(o['first_decision'] is not None for o in ops)
    return dict(tp=tp,fp=fp,fn=fn,tn=tn,precision=div(tp,tp+fp),recall=div(tp,tp+fn),f1=div(2*tp,2*tp+fp+fn),fpr_target=div(fp,fp+tn),workload=div(fp,(fp+tn)*step/3600),outside_annotated_attack_priorities=outside,other_attack_priorities=other,excluded_windows=excluded,excluded_priorities=excluded_flags,coverage=div(hits,len(ops)),hits=hits,eligible=len(ops),mttd_seconds=mean([o['latency_seconds'] for o in ops if o['latency_seconds'] is not None]),opportunities=ops)

def timing(m,b):
    pairs=[];lookup={o['scenario']:o for o in b['opportunities']}
    for a in m['opportunities']:
        z=lookup[a['scenario']];x=a['latency_seconds'];y=z['latency_seconds'];pairs.append(dict(scenario=a['scenario'],ai=x,baseline=y,gain=y-x if x is not None and y is not None else None,status='both' if x is not None and y is not None else 'ai_only' if x is not None else 'rule_only' if y is not None else 'neither'))
    both=[r for r in pairs if r['status']=='both'];a=mean([r['ai'] for r in both]);b=mean([r['baseline'] for r in both]);gain=mean([r['gain'] for r in both]);return dict(pairs=pairs,both=len(both),eligible=len(pairs),paired_ai_mttd=a,paired_rule_mttd=b,mean_gain_seconds=gain,reduction=div(gain,b) if gain is not None else None)

def gate(m,t):
    values={**m,'reduction':t['reduction']};checks={k:(values[k] is not None and (values[k]<=v if k=='workload' else values[k]>=v)) for k,v in TARGETS.items()};checks['paired_all']=t['both']==t['eligible'] and t['eligible']>0
    return checks

def rank(m,t):
    g=gate(m,t);return (g['coverage'],all(g.values()),g['workload'],sum(g.values()),m['f1'] or 0,m['recall'] or 0,-(m['workload'] if m['workload'] is not None else 1e9))

def save_model(path,method,model,meta):
    if method=='lstm':
        net,mu,sd=model;torch.save(dict(state=net.state_dict(),mu=torch.tensor(mu),sd=torch.tensor(sd)),path/'lstm.pt');p.dump(path/'lstm.json',meta)
    else:joblib.dump(dict(model=model,meta=meta),path/(method+'.joblib'))

def load_model(path,method):
    if method=='lstm':
        meta=json.loads((path/'lstm.json').read_text());w=torch.load(path/'lstm.pt',weights_only=True,map_location='cpu');net=Net(meta['sequence_dim']);net.load_state_dict(w['state']);return (net.eval(),w['mu'].numpy(),w['sd'].numpy()),meta
    r=joblib.load(path/(method+'.joblib'));return r['model'],r['meta']

def flatten(m):return {k:v for k,v in m.items() if not isinstance(v,(list,dict))}
def timeflat(t):return {"timing_"+k:v for k,v in flatten(t).items()}

def evaluate(g,flags,ep,step):return metrics(g,flags,ep,step)

def run_branch(branch,groups,episodes,base,step,dev,train,cal,test,out,alt=None,oldref=None):
    out.mkdir(parents=True,exist_ok=False);models=out/'models';models.mkdir();g={s:groups[s] for s in dev};ep={s:episodes[s] for s in dev};aa={s:d.arrays(g[s],base,step,branch) for s in dev};flags={(m,a):{} for m in METHODS for a in ALPHAS};foldlog=[]
    rules={s:np.array([r['rule'] for r in g[s]],dtype=bool) for s in dev};baseline=evaluate(g,rules,ep,step)
    for tr,ca,ho in folds(dev):
        print(branch,'CV',tr,'cal',ca,'hold',ho,flush=True)
        for method in METHODS:
            tick=time.monotonic();model=fit(method,tr,dev,g,aa);c=predict(method,model,aa[ca]);v=predict(method,model,aa[ho]);print(' ',method,round(time.monotonic()-tick,2),'s',flush=True)
            for alpha in ALPHAS:
                threshold=cut(c,labels(g[ca]),alpha);f=v>threshold;flags[method,alpha][ho]=f;foldlog.append(dict(method=method,alpha=alpha,train=tr,calibration=ca,validation=ho,threshold=threshold,metrics=evaluate({ho:g[ho]},{ho:f},ep,step)))
    candidates=[]
    for (m,a),fs in flags.items():
        mm=evaluate(g,fs,ep,step);tt=timing(mm,baseline);candidates.append(dict(method=m,alpha=a,metrics=mm,timing=tt,checks=gate(mm,tt)))
    best={m:max((r for r in candidates if r['method']==m),key=lambda r:rank(r['metrics'],r['timing'])) for m in METHODS};winner=max(best.values(),key=lambda r:rank(r['metrics'],r['timing']));selection=dict(branch=branch,winner=winner['method'],alphas={m:r['alpha'] for m,r in best.items()},train=list(train),calibration=cal,test=list(test),policy='coverage, all gates, workload, count of gates, F1, recall, workload; dev only',cv_selection_optimistic=True)
    if alt is not None:
        for m,r in best.items():r['alternative_annotation']=metrics(g,flags[m,r['alpha']],{s:alt[s] for s in dev},step,'target_alt','attack_alt')
    p.dump(out/'selection_frozen.json',selection);p.dump(out/'cv_candidates.json',candidates);p.dump(out/'cv_folds.json',foldlog);p.dump(out/'cv_selected.json',{'methods':best,'rules':baseline});p.write_csv(out/'cv_comparison.csv',[dict(method=m,alpha=r['alpha'],**flatten(r['metrics']),**timeflat(r['timing'])) for m,r in best.items()]+[dict(method='rules',alpha=None,**flatten(baseline),**{k:None for k in timeflat(winner['timing'])})]);print('FROZEN',selection,flush=True)
    tg={s:groups[s] for s in test};te={s:episodes[s] for s in test};ta={s:d.arrays(tg[s],base,step,branch) for s in test};rule={s:np.array([r['rule'] for r in tg[s]],dtype=bool) for s in test};b=evaluate(tg,rule,te,step);result={};pred={};dec={};thresholds={};watch_cuts={};reloaded={}
    for m in METHODS:
        print(branch,'FINAL',m,flush=True);model=fit(m,train,dev,g,aa);c=predict(m,model,aa[cal]);threshold=cut(c,labels(g[cal]),best[m]['alpha']);thresholds[m]=threshold;watch_cuts[m]=min(threshold,cut(c,labels(g[cal]),.02))
        meta=dict(branch=branch,method=m,base=list(base),step=step,features=aa[cal][2],sequence_dim=int(aa[cal][1].shape[2]),threshold=threshold,watch_threshold=watch_cuts[m],alpha=best[m]['alpha'],action_mode='human_review',score_is_probability_calibrated=False)
        save_model(models,m,model,meta);re,meta=load_model(models,m);pred[m]={s:predict(m,model,ta[s]) for s in test};dec[m]={s:x>threshold for s,x in pred[m].items()};reloaded[m]=all(np.allclose(pred[m][s],predict(m,re,ta[s]),rtol=1e-6,atol=1e-7) and np.array_equal(dec[m][s],predict(m,re,ta[s])>threshold) for s in test)
        if not reloaded[m]:raise ValueError('model reload discrepancy '+m)
        mm=evaluate(tg,dec[m],te,step);tt=timing(mm,b);result[m]=dict(metrics=mm,timing=tt,checks=gate(mm,tt),watch_or_review_metrics=metrics(tg,{s:pred[m][s]>watch_cuts[m] for s in test},te,step))
        if alt is not None:result[m]['alternative_annotation']=metrics(tg,dec[m],alt,step,'target_alt','attack_alt')
    p.dump(out/'reload_verification.json',reloaded);p.dump(out/'test_report.json',dict(selection=selection,methods=result,rules=b,rule_alt=metrics(tg,rule,alt,step,'target_alt','attack_alt') if alt is not None else None));p.write_csv(out/'comparison.csv',[dict(method=m,**flatten(r['metrics']),**timeflat(r['timing'])) for m,r in result.items()]+[dict(method='rules',**flatten(b),**{k:None for k in timeflat(result[winner['method']]['timing'])})]);rows=[];w=winner['method']
    with (out/'splunk_events.jsonl').open('w',encoding='utf-8') as f:
        for s in test:
            for i,r in enumerate(tg[s]):
                row=dict(scenario=s,start=r['start'],end=r['end'],target=r['target'],attack=r['attack'],rule=int(rule[s][i]));row.update({m+'_score':float(pred[m][s][i]) for m in METHODS});row.update({m+'_priority':int(dec[m][s][i]) for m in METHODS});rows.append(row)
                level='REVIEW' if dec[w][s][i] else 'WATCH' if pred[w][s][i]>watch_cuts[w] else 'NO_PRIORITY';row['selected_level']=level
                if level!='NO_PRIORITY':f.write(json.dumps(dict(time=r['end'],sourcetype='resilix:v8:priority',event=dict(branch=branch,scenario=s,window_end=r['end'],method=w,score=float(pred[w][s][i]),threshold=thresholds[w],action_mode='human_review',priority=int(dec[w][s][i]),level=level,replay=True,observed_indicators={k:r[k] for k in base})))+'\n')
    p.write_csv(out/'test_scored.csv',rows)
    # Same exact old test windows/labels, no comparison by unrelated sensor branch.
    if oldref is not None:
        ref={(r['scenario'],int(r['start'])):r for r in v6.read_csv(oldref/'test_scored.csv')};keys={(r['scenario'],r['start']) for r in rows}
        if set(ref)!=keys or any(int(ref[r['scenario'],r['start']]['target'])!=r['target'] or int(ref[r['scenario'],r['start']]['attack'])!=r['attack'] or int(ref[r['scenario'],r['start']]['end'])!=r['end'] for r in rows):raise ValueError('V7 reference key/label mismatch')
        rf={s:np.array([int(ref[s,r['start']]['boosting_priority']) for r in tg[s]],dtype=bool) for s in test};rm=evaluate(tg,rf,te,step);rt=timing(rm,b)
        oldcv=next(r for r in v6.read_csv(oldref/'cv_comparison.csv') if r['method']=='boosting');oldtime=json.loads((oldref/'lead_time_summary.json').read_text())['development_cv']['boosting__rules_scan_web'];cvref={k:float(oldcv[k]) for k in ('precision','recall','f1','coverage')};cvref['workload']=float(oldcv['non_target_priorities_per_active_hour']);cvref['reduction']=oldtime['paired_mttd_reduction_fraction'];cvnew={**{k:winner['metrics'][k] for k in ('precision','recall','f1','coverage','workload')},'reduction':winner['timing']['reduction']}
        p.write_csv(out/'V7_V8_comparison.csv',[dict(split=split,metric=k,v7=a[k],v8=z[k],delta=z[k]-a[k] if z[k] is not None and a[k] is not None else None) for split,a,z in [('development_cv',cvref,cvnew),('historical_test',{**rm,'reduction':rt['reduction']},{**result[w]['metrics'],'reduction':result[w]['timing']['reduction']})] for k in TARGETS]);p.dump(out/'V7_reference_recomputed.json',dict(metrics=rm,timing=rt,identical_test_keys=True))
    return dict(selection=selection,cv=winner,test=result[w],experimental_pass=all(winner['checks'].values()) and all(result[w]['checks'].values()),independent_test=False if branch=='network' else 'reserved_environment_same_attack_template',operational_validated=False)

def main(args):
    out=args.out;out.mkdir(parents=True,exist_ok=False);report=dict(status='RUNNING',targets=TARGETS,versions=dict(python=platform.python_version(),numpy=np.__version__,sklearn=sklearn.__version__,torch=str(torch.__version__)),scope='offline proxy, two separate branches',fusion='NOT_VALIDATED',operational_validation=False,limits=['V7 windows are active 30s, replay time not arrival time','LDS 10s active HTTP/IDS windows; unannotated != verified benign','LDS target nikto annotation, not same as old broad reconnaissance','LDS HTTP EVE time is offline proxy; Apache used only for labels','Onion reserved after aggregate inspection; same attack template','No absolute time, source identity, raw signature, raw URL or label in features','Different sensor contracts; no combined performance claim','No attack prevention or RTO proof'])
    p.dump(out/'report.json',report)
    try:
        if args.branch in ('both','network'):
            groups,ep,quality,phases,manifest=d.old_data(args.root,args.v3);
            ref=json.loads((Path(__file__).parent/'reference'/'source_reference.json').read_text())
            if manifest!=ref['source_manifest'] or p.sha256(args.v3/'windows_scored.csv')!=ref['baseline_windows_sha256']:raise ValueError('V7 source or V3 window hash differs; comparison blocked')
            for s,(a,b) in ep.items():
                lo,hi=quality[s]['common_span']
                if not lo<=a<b<=hi or not any(r['target']==1 for r in groups[s]):raise ValueError('old opportunity not observable: '+s)
            p.dump(out/'network_manifest.json',manifest);p.dump(out/'network_quality.json',quality);report['network']=run_branch('network',groups,ep,p.FEATURES,30,v6.DEV,p.TRAIN,p.VALID[0],p.TEST,out/'network',oldref=Path(__file__).parent/'reference');p.dump(out/'report.json',report)
            del groups
        if args.branch in ('both','web'):
            print('Checking LDS archive MD5/SHA256',flush=True);md5,sha=d.digest(args.lds)
            if (md5,sha)!=(d.MD5,d.SHA):raise ValueError('LDS integrity mismatch')
            groups={};ep={};alt={};quality={}
            with zipfile.ZipFile(args.lds) as z:
                idx=d.inventory(z)
                for s in d.HOSTS:
                    print('WEB preprocessing',s,flush=True);groups[s],e,quality[s]=d.web_group(z,idx,s);ep[s],alt[s]=e
            p.dump(out/'web_quality.json',dict(md5=md5,sha256=sha,quality=quality,primary_episode=ep,alternative_episode=alt));report['web']=run_branch('web',groups,ep,d.WEB_BASE,10,d.HOSTS[:3],d.HOSTS[:2],d.HOSTS[2],d.HOSTS[3:],out/'web',alt=alt)
        report['status']='COMPLETE';report['decision']='CANDIDATES_REQUIRE_LAB_VALIDATION' if all(report[b]['experimental_pass'] for b in ('network','web') if b in report) else 'TARGETS_NOT_ALL_MET';p.dump(out/'report.json',report);print(report['decision'],flush=True)
    except Exception as e:
        report.update(status='FAILED_OR_BLOCKED',error=str(e));p.dump(out/'report.json',report);raise

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--root',type=Path,required=True);ap.add_argument('--v3',type=Path,required=True);ap.add_argument('--lds',type=Path,required=True);ap.add_argument('--out',type=Path,required=True);ap.add_argument('--branch',choices=('network','web','both'),default='both');args=ap.parse_args();torch.set_num_threads(2)
    with threadpool_limits(limits=1):main(args)
