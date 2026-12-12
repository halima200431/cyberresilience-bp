"""Batch scoring of unlabeled, chronological 30s network windows; trusted local models only."""
import argparse,csv,json
from collections import defaultdict
from pathlib import Path
import joblib,numpy as np
from threadpoolctl import threadpool_limits
import v81,proactive as p

def score(model_file,source,out):
    obj=joblib.load(model_file);model,meta=obj['model'],obj['meta']
    if tuple(meta['base'])!=p.FEATURES or meta['step']!=30:raise ValueError('incompatible network contract')
    required={'scenario','start','end',*p.FEATURES};groups=defaultdict(list)
    with source.open(encoding='utf-8-sig',newline='') as f:
        reader=csv.DictReader(f)
        if set(reader.fieldnames or [])!=required or len(reader.fieldnames)!=len(required):raise ValueError('exact unlabeled schema required: '+','.join(sorted(required)))
        for r in reader:
            groups[r['scenario']].append(dict(scenario=r['scenario'],start=int(r['start']),end=int(r['end']),**{k:float(r[k]) for k in p.FEATURES}))
    if not groups:raise ValueError('empty data')
    with out.open('x',encoding='utf-8') as f:
        for s,rows in groups.items():
            x,names=v81.matrix(rows,meta['variant'])
            if names!=meta['features']:raise ValueError('feature order mismatch')
            sc=model.predict_proba(x)[:,1];rule=np.array([r['scan_alerts']>0 or r['web_alerts']>0 for r in rows]);ds=v81.decisions(v81.times(rows),sc,meta['threshold'],meta['hold_seconds'],rule)
            for i,r in enumerate(rows):
                f.write(json.dumps(dict(time=r['end'],sourcetype='resilix:v81:score',event=dict(version='8.1',scenario=s,window_end=r['end'],score=float(sc[i]),threshold=meta['threshold'],hold_seconds=meta['hold_seconds'],mode=meta['mode'],raw_priority=int(ds['raw'][i]),ai_priority=int(ds['ai'][i]),rule=int(rule[i]),priority=int(ds[meta['mode']][i]),action_mode='human_review',replay=True)))+'\n')
if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--model',type=Path,required=True);ap.add_argument('--input',type=Path,required=True);ap.add_argument('--out',type=Path,required=True);a=ap.parse_args()
    with threadpool_limits(limits=1):score(a.model,a.input,a.out)
