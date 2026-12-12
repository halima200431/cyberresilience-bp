"""Run inference evidence without training the final model or contacting services."""
import argparse
import csv
import importlib.metadata as md
import json
import subprocess
import sys
from pathlib import Path

import inference_v81 as i


def main(out):
    out.mkdir(parents=True, exist_ok=False)
    versions={k:md.version(k) for k in ('numpy','scikit-learn','scipy','joblib','threadpoolctl','torch')}
    expected={'numpy':'2.3.5','scikit-learn':'1.8.0','scipy':'1.17.0','joblib':'1.5.3','threadpoolctl':'3.6.0','torch':'2.10.0'}
    for k,v in expected.items():
        if versions[k].split('+')[0]!=v:raise ValueError('incompatible dependency '+k)
    # Existing tests include tiny synthetic fits; the frozen model is never modified.
    proc=subprocess.run([sys.executable,'-m','unittest','discover','-s','tests','-v'],cwd=i.ROOT,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,encoding='utf-8',errors='replace')
    (out/'tests.txt').write_text(proc.stdout,encoding='utf-8')
    print(proc.stdout)
    if proc.returncode:raise SystemExit(proc.returncode)
    engine=i.InferenceV81()
    source=out/'synthetic_windows.csv'
    with source.open('w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=i.FIELDS);w.writeheader()
        for n in range(20):
            r=dict(scenario='synthetic_smoke',start=n*30,end=(n+1)*30,**{k:0.0 for k in i.p.FEATURES})
            r.update(flows=100.0,incomplete_tcp=5.0,max_client_ports=3.0,max_client_targets=2.0)
            w.writerow(r)
    dest=out/'synthetic_scores.jsonl'
    count=i.run_replay(source,dest,engine)
    scores=[json.loads(l)['event'] for l in dest.read_text().splitlines()]
    assert count==20 and all(e['priority']==0 for e in scores)
    report=dict(status='PASS',ticket='RESILIXAI-144',model_sha256=i.MODEL_SHA256,versions=versions,algorithm=type(engine.model).__name__,features=56,base_features=12,window_seconds=30,threshold=engine.meta['threshold'],hold_seconds=engine.meta['hold_seconds'],synthetic_windows=count,synthetic_priorities=sum(e['priority'] for e in scores),validation_scope='synthetic replay and unit tests; not independent performance, live collection, or backend integration')
    (out/'verification.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    print(json.dumps(report,indent=2));print('RESILIXAI-144: PASS')

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--out',type=Path,required=True);main(ap.parse_args().out)
