"""Offline scoring of unlabeled preaggregated windows; trusted model files only."""
import argparse,csv,json
from pathlib import Path
from collections import defaultdict
import v8,v8_data as d,proactive as p
from threadpoolctl import threadpool_limits

def score_file(model_dir,method,source,out):
    model,meta=v8.load_model(model_dir,method);branch=meta['branch'];base=tuple(meta['base']);step=int(meta['step'])
    if base!=(p.FEATURES if branch=='network' else d.WEB_BASE) or step!=(30 if branch=='network' else 10):raise ValueError('sensor contract mismatch')
    groups=defaultdict(list);required={'scenario','start','end',*base}
    with source.open(encoding='utf-8-sig',newline='') as f:
        reader=csv.DictReader(f)
        if set(reader.fieldnames or [])!=required or len(reader.fieldnames)!=len(required):raise ValueError('exact unlabeled schema required: '+','.join(sorted(required)))
        for r in reader:groups[r['scenario']].append(dict(scenario=r['scenario'],start=int(r['start']),end=int(r['end']),**{k:float(r[k]) for k in base}))
    if not groups:raise ValueError('empty input')
    with out.open('x',encoding='utf-8') as f:
        for s,rows in groups.items():
            a=d.arrays(rows,base,step,branch)
            if a[2]!=meta['features']:raise ValueError('feature order mismatch')
            for r,score in zip(rows,v8.predict(method,model,a)):
                f.write(json.dumps(dict(time=r['end'],sourcetype='resilix:v8:score',event=dict(branch=branch,scenario=s,window_end=r['end'],score=float(score),threshold=meta['threshold'],priority=int(score>meta['threshold']),level='REVIEW' if score>meta['threshold'] else 'WATCH' if score>meta['watch_threshold'] else 'NO_PRIORITY',action_mode='human_review',method=method)))+'\n')
if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--models',type=Path,required=True);ap.add_argument('--method',choices=v8.METHODS,required=True);ap.add_argument('--input',type=Path,required=True);ap.add_argument('--out',type=Path,required=True);a=ap.parse_args()
    with threadpool_limits(limits=1):score_file(a.models,a.method,a.input,a.out)
