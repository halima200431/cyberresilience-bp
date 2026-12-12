"""Frozen V8.1 sensitivity on reused historical AIT; no fit or calibration."""
import argparse,csv,json,time,zipfile,platform
from pathlib import Path
from unittest.mock import patch
import numpy as np
from threadpoolctl import threadpool_limits
import proactive as p, web_proactive as web, v81, v8
from inference_v81 import InferenceV81,validate_window
ROOT=Path(__file__).resolve().parent
SCENARIOS=('wheeler','wilson')
ALERTS=('alerts','suricata','aminer','high_alerts','scan_alerts','auth_failures','web_alerts')
NETWORK=tuple(k for k in p.FEATURES if k not in ALERTS)
OriginalBucket=p.Bucket
class SourceBucket(OriginalBucket):
    def __init__(self):
        super().__init__();self.per_source={}
    def alert(self,e):
        super().alert(e)
        if e[1] not in self.per_source:self.per_source[e[1]]=OriginalBucket()
        self.per_source[e[1]].alert(e)
    def features(self):
        result=super().features()
        for source in ('suricata','aminer','wazuh'):
            counts=self.per_source[source].counts if source in self.per_source else {}
            for k in ALERTS:result[f'_{source}_{k}']=counts.get(k,0)
        return result

def transform(rows,mode):
    result=[]
    for i,r in enumerate(rows):
        if mode=='missing_every_10th' and (i+1)%10==0:continue
        x=dict(r)
        if mode in ('without_suricata','without_aminer','without_wazuh'):
            source=mode.split('_',1)[1]
            for k in ALERTS:
                x[k]-=r[f'_{source}_{k}']
                if x[k]<0:raise ValueError('inconsistent source counts')
        elif mode=='without_scan_web_signals':x['scan_alerts']=x['web_alerts']=0
        elif mode=='network_only':
            for k in ALERTS:x[k]=0
        elif mode in ('network_counts_plus20','network_counts_minus20'):
            factor=1.2 if mode.endswith('plus20') else .8
            for k in NETWORK:x[k]=round(x[k]*factor)
        result.append(x)
    return result

def predict(engine,groups):
    flags={};rules={};raw={}
    for s,rows in groups.items():
        obs=[validate_window({k:r[k] for k in ('scenario','start','end',*p.FEATURES)}) for r in rows]
        x,names=v81.matrix(obs,engine.meta['variant'])
        if names!=engine.meta['features'] or not np.isfinite(x).all():raise ValueError('feature mismatch')
        sc=engine.model.predict_proba(x)[:,1]
        rule=np.array([r['scan_alerts']>0 or r['web_alerts']>0 for r in obs]);d=v81.decisions(v81.times(obs),sc,engine.meta['threshold'],engine.meta['hold_seconds'],rule)
        flags[s]=d['ai'];rules[s]=rule;raw[s]=d['raw']
    return flags,rules,raw

def outside(groups,flags):
    n=hits=0
    for s,rows in groups.items():
        for r,f in zip(rows,flags[s]):
            if r['target']==0 and not r['attack'] and not r['false_positive_test']:
                n+=1;hits+=int(f)
    return dict(windows=n,priorities=hits,observed_hours=n/120,priorities_per_observed_hour=hits/(n/120) if n else None,scope='outside annotated attack and false-positive-test phases; not verified benign')

def latency(groups):
    durations=[];stream=InferenceV81()
    for i,r in enumerate(groups[SCENARIOS[0]][:220]):
        obs={k:r[k] for k in ('scenario','start','end',*p.FEATURES)}
        t=time.perf_counter_ns();stream.score_window(obs);elapsed=(time.perf_counter_ns()-t)/1e6
        if i>=20:durations.append(elapsed)
    return dict(samples=len(durations),warmup=20,p50_ms=float(np.percentile(durations,50)),p95_ms=float(np.percentile(durations,95)),max_ms=max(durations),platform=platform.platform(),scope='CPU stream service; excludes collection, window wait, HEC, network and response')

def run(root,out):
    source=json.loads((ROOT/'reference/source_reference.json').read_text(encoding='utf-8'))['source_manifest']
    files=['AIT-Alerts/ait_ads.zip','AIT-Alerts/labels.csv']+[f'AIT-Netflow/{s}_netflows.zip' for s in SCENARIOS]
    for n in files:
        f=root/n
        if f.stat().st_size!=source[n]['bytes'] or p.sha256(f)!=source[n]['sha256']:raise ValueError('source mismatch '+n)
    engine=InferenceV81();phases=p.get_labels(root/'AIT-Alerts/labels.csv');groups={};ep={};quality={}
    with zipfile.ZipFile(root/'AIT-Alerts/ait_ads.zip') as z,patch.object(p,'Bucket',SourceBucket):
        members=p.members(z,[f'{s}_{k}.json' for s in SCENARIOS for k in ('wazuh','aminer')])
        for s in SCENARIOS:
            print('Aggregate',s,flush=True)
            rows,q=p.load_scenario(root,s,z,members,30,phases[s],.01);e=web.episode(phases[s]);ep[s]=e[:2]
            if not q['common_span'][0]<=e[0]<e[1]<=q['common_span'][1]:raise ValueError('episode outside coverage')
            for r in rows:r['target']=web.target(r['start'],r['end'],e)
            groups[s]=rows;quality[s]=q
    results={};modes=('reference','without_suricata','without_aminer','without_wazuh','without_scan_web_signals','network_only','missing_every_10th','network_counts_plus20','network_counts_minus20')
    with threadpool_limits(limits=1):
        for mode in modes:
            g={s:transform(rows,mode) for s,rows in groups.items()};f,b,raw=predict(engine,g)
            m=v8.metrics(g,f,ep,30);reference=v8.metrics(g,b,ep,30);t=v8.timing(m,reference)
            if mode=='reference':
                base_flags={s:{r['start']:bool(h) for r,h in zip(g[s],f[s])} for s in g}
                base_targets={s:{r['start'] for r in g[s] if r['target']==1} for s in g}
                base_rules={s:{r['start']:bool(h) for r,h in zip(g[s],b[s])} for s in g}
            changed=sum(bool(h)!=base_flags[s][r['start']] for s in g for r,h in zip(g[s],f[s]))
            missing=sum(len(base_targets[s]-{r['start'] for r in g[s]}) for s in g)
            fixed_rules={s:np.array([base_rules[s][r['start']] for r in g[s]]) for s in g}
            fixed_timing=v8.timing(m,v8.metrics(g,fixed_rules,ep,30))
            results[mode]=dict(timing_vs_unperturbed_rules=fixed_timing,windows=sum(map(len,g.values())),metrics=m,rules=reference,timing=t,gates=v8.gate(m,t),outside_annotations=outside(g,f),raw_priorities=sum(int(x.sum()) for x in raw.values()),decision_changes_on_common_windows=changed,missing_target_windows=missing)
            print(mode,'precision',m['precision'],'recall',m['recall'],'F1',m['f1'],'coverage',m['coverage'],flush=True)
    result=dict(status='COMPLETE',independent_test=False,operational_approval=False,model_sha256=p.sha256(ROOT/'models/ai.joblib'),threshold=engine.meta['threshold'],hold_seconds=engine.meta['hold_seconds'],source_manifest={n:source[n] for n in files},quality=quality,experiments=results,latency=latency(groups),scope='historical sensitivity, not independent validation; source exclusions remove alert events from observed windows; scan/web masking and scaling are synthetic perturbations; zero sensor counts are not a production fallback; missing-window metrics only cover remaining observations')
    out.mkdir(parents=True,exist_ok=False)
    (out/'report.json').write_text(json.dumps(result,indent=2,allow_nan=False),encoding='utf-8')
    cols=['mode','windows','precision','recall','f1','fpr_target','workload','coverage','paired_ai_mttd','paired_rule_mttd','reduction','decision_changes_on_common_windows','missing_target_windows']
    with (out/'comparison.csv').open('w',encoding='utf-8',newline='') as fh:
        w=csv.DictWriter(fh,fieldnames=cols);w.writeheader()
        for mode,r in results.items():
            data={**r,**r['metrics'],**r['timing'],'mode':mode};w.writerow({k:data[k] for k in cols})
    print('VALIDATION COMPLETE (NOT INDEPENDENT)',out,flush=True)
    return result
if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--root',type=Path,required=True);ap.add_argument('--out',type=Path,required=True);a=ap.parse_args();run(a.root,a.out)
