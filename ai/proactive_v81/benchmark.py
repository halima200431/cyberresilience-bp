"""V7: causal early WEB reconnaissance benchmark, offline replay only."""
import argparse, csv, json, platform, math, statistics, time
from pathlib import Path
import numpy as np
import joblib, sklearn, torch
from torch import nn
from sklearn.ensemble import RandomForestClassifier
from threadpoolctl import threadpool_limits
import proactive as p
import web_proactive as v6

METHODS=('random_forest','lstm','boosting')
RULES=('rules_scan_web','rules_scan_only')
ALPHAS=v6.ALPHAS
STEPS=10
EPOCHS=6
BATCH=512
SEED=42


def sequences(rows):
    """Ten real clock slots ending at the current window; missing slots have mask=0.
    No forward fill, no future, no crossing scenarios. Zero padding is NOT missing sensor data."""
    t=np.array([r['start'] for r in rows],dtype=np.int64)
    x=np.array([[r[k] for k in v6.BASE] for r in rows],dtype=np.float32)
    if not len(t) or np.any(t%30) or np.any(np.diff(t)<=0) or not np.isfinite(x).all() or np.any(x<0):
        raise ValueError('invalid ordered aligned observations')
    if len({r['scenario'] for r in rows})!=1 or any(r['end']-r['start']!=30 for r in rows):
        raise ValueError('mixed scenarios or invalid window length')
    q=t[:,None]-30*np.arange(STEPS-1,-1,-1)[None,:]
    i=np.searchsorted(t,q); j=np.minimum(i,len(t)-1); valid=(i<len(t)) & (t[j]==q)
    out=np.zeros((len(t),STEPS,len(v6.BASE)+1),dtype=np.float32)
    out[:,:,:-1]=np.where(valid[:,:,None],np.log1p(x[j]),0)
    out[:,:,-1]=valid
    return out


class LSTM(nn.Module):
    def __init__(self):
        super().__init__(); self.rnn=nn.LSTM(len(v6.BASE)+1,24,batch_first=True);self.head=nn.Linear(24,1)
    def forward(self,x):
        y,_=self.rnn(x);return self.head(y[:,-1]).squeeze(-1)


def standardize(seq,mean,std):
    out=seq.copy();out[:,:,:-1]=((out[:,:,:-1]-mean)/std)*out[:,:,-1:];return out


def fit(method,groups,xx,seq,train):
    if not train or not set(train)<=set(v6.DEV):raise ValueError('test group in fit')
    y=np.array([r['target'] for s in train for r in groups[s]],dtype=np.int64);keep=y>=0;y=y[keep]
    if len(set(y))!=2:raise ValueError('both classes required')
    if method=='boosting':return v6.fit('boosting',groups,xx,train)
    if method=='random_forest':
        return RandomForestClassifier(n_estimators=100,max_depth=12,min_samples_leaf=5,class_weight='balanced',random_state=SEED,n_jobs=2).fit(np.concatenate([xx[s] for s in train])[keep],y)
    if method!='lstm':raise ValueError(method)
    torch.manual_seed(SEED);torch.set_num_threads(2)
    # Fit scaling on current observed windows of training scenarios only (no labels or calibration rows).
    obs=np.concatenate([seq[s][:,-1,:-1] for s in train]);mean=obs.mean(axis=0);std=np.maximum(obs.std(axis=0),1e-5)
    x=standardize(np.concatenate([seq[s] for s in train])[keep],mean,std)
    tx=torch.from_numpy(x);ty=torch.from_numpy(y.astype(np.float32));net=LSTM();opt=torch.optim.Adam(net.parameters(),lr=.002)
    loss_fn=nn.BCEWithLogitsLoss(pos_weight=torch.tensor(float((y==0).sum()/(y==1).sum())))
    gen=torch.Generator().manual_seed(SEED);net.train()
    for _ in range(EPOCHS):
        for idx in torch.randperm(len(y),generator=gen).split(BATCH):
            opt.zero_grad();loss=loss_fn(net(tx[idx]),ty[idx]);loss.backward();torch.nn.utils.clip_grad_norm_(net.parameters(),5);opt.step()
    return (net.eval(),mean,std)


def scores(method,model,x,seq):
    if method!='lstm':return v6.score(model,x)
    net,mean,std=model;net.eval()
    with torch.inference_mode():
        return np.concatenate([torch.sigmoid(net(z)).numpy() for z in torch.from_numpy(standardize(seq,mean,std)).split(BATCH)])


def rule_scores(method,rows):
    # Fixed, not tuned on test. Existing alert-description matches from V3.
    if method not in RULES:raise ValueError(method)
    return np.array([int(r['scan_alerts']>0 or (method=='rules_scan_web' and r['web_alerts']>0)) for r in rows],dtype=float)


def avg(xs):return float(statistics.mean(xs)) if xs else None


def metrics(groups,flags,phases,quality):
    m=v6.metrics(groups,flags,phases,quality)
    m['fpr_target']=v6.div(m['fp'],m['fp']+m['tn'])
    # Clean vs target only: other annotated attack phases are neither clean nor the target.
    # Same trained classifier, no change of labels or decisions for the primary benchmark.
    tp,fn=m['tp'],m['fn'];fp=m['outside_annotated_attack_priorities'];tn=sum(r['target']==0 and not r['attack'] for rows in groups.values() for r in rows)-fp
    m['normal_vs_web']=dict(tp=tp,fp=fp,fn=fn,tn=tn,precision=v6.div(tp,tp+fp),recall=v6.div(tp,tp+fn),f1=v6.div(2*tp,2*tp+fp+fn),fpr=v6.div(fp,fp+tn))
    m['mttd_detected_seconds']=avg([o['latency_seconds'] for o in m['opportunities'] if o['latency_seconds'] is not None]);m['mean_margin_before_webshell_seconds']=avg([o['lead_seconds'] for o in m['opportunities'] if o['lead_seconds'] is not None]);return m


def paired(method,base,ms,bs):
    b={o['scenario']:o for o in bs['opportunities']};rows=[]
    for a in ms['opportunities']:
        z=b[a['scenario']]
        if not a['eligible'] or not z['eligible']:continue
        ta,tb=a['first_decision'],z['first_decision'];status='both' if ta is not None and tb is not None else 'ai_only' if ta is not None else 'rule_only' if tb is not None else 'neither'
        rows.append(dict(method=method,baseline=base,scenario=a['scenario'],status=status,ai_detection=ta,rule_detection=tb,ai_mttd_seconds=a['latency_seconds'],rule_mttd_seconds=z['latency_seconds'],gain_seconds=tb-ta if status=='both' else None,ai_margin_before_webshell_seconds=a['lead_seconds'],rule_margin_before_webshell_seconds=z['lead_seconds']))
    return rows


def paired_summary(rows):
    match=[r for r in rows if r['status']=='both'];ai=avg([r['ai_mttd_seconds'] for r in match]);rule=avg([r['rule_mttd_seconds'] for r in match]);gain=avg([r['gain_seconds'] for r in match]);return dict(eligible=len(rows),both=len(match),ai_only=sum(r['status']=='ai_only' for r in rows),rule_only=sum(r['status']=='rule_only' for r in rows),neither=sum(r['status']=='neither' for r in rows),paired_mttd_ai_seconds=ai,paired_mttd_rule_seconds=rule,mean_gain_seconds=gain,paired_mttd_reduction_fraction=v6.div(gain,rule) if gain is not None else None)


def save_model(out,method,model,cut,alpha):
    meta=dict(method=method,threshold=cut,alpha=alpha,features=list(v6.FEATURES),base_features=list(v6.BASE),window_seconds=30,decision='human_review',scope='web_reconnaissance',steps=STEPS)
    if method=='lstm':
        net,mean,std=model;torch.save(dict(state_dict=net.state_dict(),mean=torch.tensor(mean),std=torch.tensor(std)),out/'lstm.pt');p.dump(out/'lstm.json',meta)
    else:joblib.dump(dict(meta=meta,model=model),out/(method+'.joblib'))


def load_model(out,method):
    if method=='lstm':
        meta=json.loads((out/'lstm.json').read_text(encoding='utf-8'));d=torch.load(out/'lstm.pt',map_location='cpu',weights_only=True);net=LSTM();net.load_state_dict(d['state_dict']);return (net.eval(),d['mean'].numpy(),d['std'].numpy()),meta
    d=joblib.load(out/(method+'.joblib'));return d['model'],d['meta']


def flat(method,m):
    d=dict(method=method,**{k:v for k,v in m.items() if not isinstance(v,(list,dict))});d.update({'normal_web_'+k:v for k,v in m['normal_vs_web'].items()});return d


def run(root,v3,out):
    out.mkdir(parents=True,exist_ok=False);models=out/'models';models.mkdir()
    groups,phases,quality,manifest=v6.load(root,v3);dev={s:groups[s] for s in v6.DEV};xx={s:v6.features(dev[s]) for s in dev};seq={s:sequences(dev[s]) for s in dev};truth={s:np.array([r['target'] for r in dev[s]]) for s in dev}
    # Candidate alphas evaluated exclusively on six development scenarios. Test untouched during selection.
    flags={(m,a):{} for m in METHODS for a in ALPHAS};folds=[]
    for train,cal,hold in v6.fold_plan():
        print('CV',train,'cal=',cal,'hold=',hold,flush=True)
        for method in METHODS:
            tick=time.monotonic();model=fit(method,dev,xx,seq,train);c=scores(method,model,xx[cal],seq[cal]);s=scores(method,model,xx[hold],seq[hold]);print(' ',method,round(time.monotonic()-tick,2),'s',flush=True)
            for alpha in ALPHAS:
                cut=v6.threshold(c[truth[cal]==0],alpha);flags[method,alpha][hold]=s>cut;folds.append(dict(method=method,alpha=alpha,train=train,calibration=cal,validation=hold,threshold=cut,metrics=metrics({hold:dev[hold]},{hold:s>cut},phases,quality)))
    all_cv={m:{a:metrics(dev,flags[m,a],phases,quality) for a in ALPHAS} for m in METHODS}
    best={m:max(ALPHAS,key=lambda a:v6.rank(all_cv[m][a])) for m in METHODS};cv={m:all_cv[m][best[m]] for m in METHODS};cv.update({m:metrics(dev,{s:rule_scores(m,dev[s])>0 for s in dev},phases,quality) for m in RULES})
    # V6 reproduced at its frozen alpha, independent of V7 candidate selection.
    cv['v6_reference']=all_cv['boosting'][.001]
    winner=max(METHODS,key=lambda m:v6.rank(cv[m]));selection=dict(winner=winner,alphas=best,policy='coverage, workload<=0.5/hour, F1, recall, lower workload (development only)',test_reused=True,primary_rule=RULES[0],v6_reference_alpha=.001,training=list(p.TRAIN),calibration=list(p.VALID),test=list(p.TEST))
    p.dump(out/'selection_frozen.json',selection);p.dump(out/'cv_folds.json',folds);p.dump(out/'cv_candidates.json',all_cv);p.dump(out/'cv_report.json',cv);p.write_csv(out/'cv_comparison.csv',[flat(m,v) for m,v in cv.items()]);print('FROZEN',selection,flush=True)
    test={s:groups[s] for s in p.TEST};xt={s:v6.features(test[s]) for s in test};st={s:sequences(test[s]) for s in test};cal=p.VALID[0];pred={};dec={};cuts={};reload_check={}
    for method in METHODS:
        print('FINAL',method,flush=True);model=fit(method,dev,xx,seq,p.TRAIN);c=scores(method,model,xx[cal],seq[cal]);neg=c[truth[cal]==0];cut=v6.threshold(neg,best[method]);cuts[method]=cut;save_model(models,method,model,cut,best[method]);pred[method]={s:scores(method,model,xt[s],st[s]) for s in test};dec[method]={s:pred[method][s]>cut for s in test}
        re,meta=load_model(models,method);diff=max(float(np.max(np.abs(scores(method,re,xt[s],st[s])-pred[method][s]))) for s in test);same=all(np.array_equal(scores(method,re,xt[s],st[s])>meta['threshold'],dec[method][s]) for s in test);reload_check[method]=dict(max_score_difference=diff,decisions_identical=same)
        if not same:raise RuntimeError('reload decisions differ: '+method)
        if method=='boosting':
            cuts['v6_reference']=v6.threshold(neg,.001);pred['v6_reference']=pred[method];dec['v6_reference']={s:pred[method][s]>cuts['v6_reference'] for s in test};save_model(models,'boosting',model,cuts['v6_reference'],.001) if best[method]==.001 else None
    for m in RULES:
        cuts[m]=0;pred[m]={s:rule_scores(m,test[s]) for s in test};dec[m]={s:pred[m][s]>0 for s in test}
    test_metrics={m:metrics(test,f,phases,quality) for m,f in dec.items()};p.write_csv(out/'comparison.csv',[flat(m,v) for m,v in test_metrics.items()]);p.dump(out/'reload_verification.json',reload_check)
    paired_all={};paired_rows=[]
    for name,mm in [('development_cv',cv),('test_reused',test_metrics)]:
        summaries={}
        for m in (*METHODS,'v6_reference'):
            for rule in RULES:
                rows=paired(m,rule,mm[m],mm[rule]);paired_rows.extend([dict(split=name,**r) for r in rows]);summaries[m+'__'+rule]=paired_summary(rows)
        paired_all[name]=summaries
    p.write_csv(out/'lead_time_by_scenario.csv',paired_rows);p.dump(out/'lead_time_summary.json',paired_all)
    scored=[]
    with (out/'splunk_events.jsonl').open('w',encoding='utf-8') as f:
        for s,rs in test.items():
            for i,r in enumerate(rs):
                scored.append(dict(scenario=s,start=r['start'],end=r['end'],target=r['target'],attack=r['attack'],phases=r['phases'],**{m+'_score':float(pred[m][s][i]) for m in pred},**{m+'_priority':int(dec[m][s][i]) for m in pred}))
                for m in pred:
                    if dec[m][s][i]:
                        e=dict(scenario=s,window_start=r['start'],window_end=r['end'],method=m,score=float(pred[m][s][i]),threshold=cuts[m],decision='INVESTIGATE_WEB_RECON',scope='network_window',selected=(m==winner),replay=True,action_mode='human_review',observed_indicators={k:r[k] for k in v6.BASE},recommendation='Verifier la menace et les actifs critiques; evaluer une pre-alerte PCA selon la procedure de crise. Aucune activation automatique.')
                        f.write(json.dumps(dict(time=r['end'],sourcetype='resilix:v7:priority',event=e))+'\n')
    p.write_csv(out/'test_scored.csv',scored);p.dump(out/'report.json',dict(status='complete',scope='targeted WEB reconnaissance before subsequent webshell, not future attack prediction',selection=selection,thresholds=cuts,development_cv=cv,test_reused=test_metrics,paired_timing=paired_all,source_manifest=manifest,baseline_windows_sha256=p.sha256(v3/'windows_scored.csv'),versions=dict(python=platform.python_version(),numpy=np.__version__,sklearn=sklearn.__version__,torch=torch.__version__),limits=['Wheeler/Wilson reused from V6; no independent validation','target negative includes other attacks; normal_vs_web excludes other annotated attacks only at evaluation','rule baseline is offline approximation, not live SIEM','timing uses end of observed windows, not real ingest or processing delay','no gain assigned to missed detections','no RTO measurement or PCA activation demonstrated','temporal proxy labels and active windows only']))
    print(json.dumps([flat(m,v) for m,v in test_metrics.items()],indent=2),flush=True);print('COMPLETE',out,flush=True)

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--root',type=Path,required=True);ap.add_argument('--v3',type=Path,required=True);ap.add_argument('--out',type=Path,required=True);a=ap.parse_args()
    torch.set_num_threads(2)
    with threadpool_limits(limits=1):run(a.root,a.v3,a.out)
