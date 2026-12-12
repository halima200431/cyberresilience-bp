"""Frozen AIT historical event-time replay. No training; labels only for evaluation."""
import argparse, csv, json, zipfile
from pathlib import Path
import numpy as np
from threadpoolctl import threadpool_limits
import proactive as p
import web_proactive as web
import v81, v8
from inference_v81 import InferenceV81

ROOT=Path(__file__).resolve().parent
SCENARIOS=('wheeler','wilson')

def replay(root,out):
    source=json.loads((ROOT/'reference/source_reference.json').read_text(encoding='utf-8'))['source_manifest']
    names=['AIT-Alerts/ait_ads.zip','AIT-Alerts/labels.csv']+[f'AIT-Netflow/{s}_netflows.zip' for s in SCENARIOS]
    for n in names:
        f=root/n
        if f.stat().st_size!=source[n]['bytes'] or p.sha256(f)!=source[n]['sha256']:
            raise ValueError('source hash mismatch: '+n)
    engine=InferenceV81(); meta=engine.meta
    phases=p.get_labels(root/'AIT-Alerts/labels.csv')
    groups={}; eps={}; quality={}; flags={}; rules={}; records=[]
    with zipfile.ZipFile(root/'AIT-Alerts/ait_ads.zip') as z:
        members=p.members(z,[f'{s}_{k}.json' for s in SCENARIOS for k in ('wazuh','aminer')])
        for s in SCENARIOS:
            print('Aggregate original AIT:',s,flush=True)
            rows,q=p.load_scenario(root,s,z,members,30,phases[s],.01)
            ep=web.episode(phases[s]); eps[s]=ep[:2]; quality[s]=q
            if not q['common_span'][0]<=ep[0]<ep[1]<=q['common_span'][1]: raise ValueError('episode outside coverage')
            obs=[{k:r[k] for k in ('scenario','start','end',*p.FEATURES)} for r in rows]
            x,features=v81.matrix(obs,meta['variant'])
            if features!=meta['features'] or not np.isfinite(x).all(): raise ValueError('feature mismatch')
            with threadpool_limits(limits=1): sc=engine.model.predict_proba(x)[:,1]
            rule=np.array([r['scan_alerts']>0 or r['web_alerts']>0 for r in obs]); ds=v81.decisions(v81.times(obs),sc,meta['threshold'],meta['hold_seconds'],rule)
            for i,r in enumerate(rows):
                r['target']=web.target(r['start'],r['end'],ep); t=r['end']
                event=dict(version='8.1',scenario=s,window_end=t,score=float(sc[i]),threshold=meta['threshold'],hold_seconds=meta['hold_seconds'],mode='ai',raw_priority=int(ds['raw'][i]),ai_priority=int(ds['ai'][i]),rule=int(rule[i]),priority=int(ds['ai'][i]),action_mode='human_review',replay=True)
                records.append(dict(time=t,sourcetype='resilix:v81:score',event=event))
            groups[s]=rows; flags[s]=ds['ai']; rules[s]=rule
            print(s,len(rows),'windows',flush=True)
    ai=v8.metrics(groups,flags,eps,30); base=v8.metrics(groups,rules,eps,30); timing=v8.timing(ai,base)
    ref={}
    with (ROOT/'evidence/test_scored.csv').open(encoding='utf-8-sig',newline='') as f:
        for r in csv.DictReader(f):
            key=(r['scenario'],int(r['start']))
            if key in ref: raise ValueError('duplicate reference key')
            ref[key]=r
    if len(ref)!=len(records): raise ValueError('reference window count differs')
    score_delta=0.; idx=0; score_mismatches=0; decision_mismatches=0; examples=[]
    for s in SCENARIOS:
        for r in groups[s]:
            old=ref[(s,r['start'])]; e=records[idx]['event']; idx+=1
            if any(int(old[k])!=val for k,val in [('end',r['end']),('target',r['target']),('attack',r['attack']),('rule',e['rule'])]): raise ValueError('reference keys, labels or rules differ')
            if any(int(old[k])!=e[j] for k,j in (('ai_priority','ai_priority'),('ai_raw','raw_priority'))): decision_mismatches+=1
            d=abs(float(old['ai_score'])-e['score']);score_delta=max(score_delta,d)
            if not np.isclose(float(old['ai_score']),e['score'],rtol=1e-7,atol=1e-9):
                score_mismatches+=1
                if len(examples)<5: examples.append(dict(scenario=s,start=r['start'],reference=float(old['ai_score']),replay=e['score']))
    result=dict(ticket='RESILIXAI-146',status='PASS' if not decision_mismatches else 'DECISION_PARITY_FAILED',historical_test_reused=True,independent_test=False,operational_approval=False,model_sha256=p.sha256(ROOT/'models/ai.joblib'),source_manifest={n:source[n] for n in names},reference_max_abs_score_delta=score_delta,reference_score_mismatches=score_mismatches,reference_decision_mismatches=decision_mismatches,reference_score_examples=examples,score_windows=len(records),ai=ai,rules=base,timing=timing,quality=quality,scope='historical event-time replay; offline scan/web rules; temporal proxy; margin before subsequent webshell, not service interruption or RTO')
    out.mkdir(parents=True,exist_ok=False)
    with (out/'scores.jsonl').open('x',encoding='utf-8') as f:
        for r in records: f.write(json.dumps(r,allow_nan=False)+'\n')
    result['scores_sha256']=p.sha256(out/'scores.jsonl')
    (out/'report.json').write_text(json.dumps(result,indent=2,allow_nan=False),encoding='utf-8')
    print(json.dumps({k:result[k] for k in ('status','score_windows','reference_max_abs_score_delta','reference_score_mismatches','reference_decision_mismatches','timing')},indent=2),flush=True)
    return result

if __name__=='__main__':
    ap=argparse.ArgumentParser(); ap.add_argument('--root',type=Path,required=True); ap.add_argument('--out',type=Path,required=True); a=ap.parse_args(); replay(a.root,a.out)
