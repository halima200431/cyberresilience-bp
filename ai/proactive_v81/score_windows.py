"""Score observations (no truth columns used). Replay/batch only; no collector."""
import argparse,json,csv
from pathlib import Path
from collections import defaultdict
import numpy as np
import torch
from threadpoolctl import threadpool_limits
import proactive as p
import web_proactive as v6
import benchmark as b


def read(path):
    groups=defaultdict(list);seen=set()
    for r in v6.read_csv(path):
        s=r['scenario'];a=int(r['start']);z=int(r['end']);key=(s,a)
        if not s or key in seen or a%30 or z-a!=30:raise ValueError('bad observation key '+str(key))
        seen.add(key);obs=dict(scenario=s,start=a,end=z,**{k:int(r[k]) for k in v6.BASE})
        if min(obs[k] for k in v6.BASE)<0:raise ValueError('negative count')
        groups[s].append(obs)
    if not groups:raise ValueError('empty input')
    return {s:sorted(rs,key=lambda r:r['start']) for s,rs in groups.items()}


def run(results,inp,out,method=None):
    selection=json.loads((results/'selection_frozen.json').read_text(encoding='utf-8'));method=method or selection['winner'];groups=read(inp)
    model,meta=b.load_model(results/'models',method)
    if meta['base_features']!=list(v6.BASE) or meta['features']!=list(v6.FEATURES) or meta['steps']!=b.STEPS:raise ValueError('incompatible model schema')
    rows=[]
    for s,rs in groups.items():
        sc=b.scores(method,model,v6.features(rs),b.sequences(rs));cut=meta['threshold']
        for r,v in zip(rs,sc):rows.append(dict(scenario=s,start=r['start'],end=r['end'],method=method,score=float(v),threshold=cut,priority=int(v>cut),action_mode='human_review'))
    p.write_csv(out,rows)

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--results',type=Path,required=True);ap.add_argument('--input',type=Path,required=True);ap.add_argument('--out',type=Path,required=True);ap.add_argument('--method',choices=b.METHODS);a=ap.parse_args();torch.set_num_threads(2)
    with threadpool_limits(limits=1):run(a.results,a.input,a.out,a.method)
