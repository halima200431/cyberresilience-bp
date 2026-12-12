import tempfile,json,csv
from pathlib import Path
import v8,v8_data as d,proactive as p
import sys
sys.path.insert(0,'tests')
from test_v8 import rows
from score_v8 import score_file
from threadpoolctl import threadpool_limits
import numpy as np

def smoke():
    with tempfile.TemporaryDirectory() as tmp,threadpool_limits(limits=1):
        root=Path(tmp)
        for branch,base,step in [('network',p.FEATURES,30),('web',d.WEB_BASE,10)]:
            names=('a','b','c','d');groups={s:rows(s,base,step) for s in names};ep={s:(5*step,10*step) for s in names};alt=None
            if branch=='web':
                alt=ep.copy()
                for rr in groups.values():
                    for r in rr:r.update(target_alt=r['target'],attack_alt=r['attack'])
            out=root/branch;ref=None
            if branch=='network':
                ref=root/'reference';ref.mkdir()
                p.write_csv(ref/'test_scored.csv',[dict(scenario='d',start=r['start'],end=r['end'],target=r['target'],attack=r['attack'],boosting_priority=int(r['target']==1)) for r in groups['d']]);p.write_csv(ref/'cv_comparison.csv',[dict(method='boosting',precision=.5,recall=.5,f1=.5,coverage=1.,non_target_priorities_per_active_hour=.5)]);p.dump(ref/'lead_time_summary.json',{'development_cv':{'boosting__rules_scan_web':{'paired_mttd_reduction_fraction':.5}}})
            result=v8.run_branch(branch,groups,ep,base,step,names[:3],names[:2],names[2],names[3:],out,alt=alt,oldref=ref)
            assert (out/'test_report.json').exists() and (out/'comparison.csv').exists() and all(json.loads((out/'reload_verification.json').read_text()).values())
            src=root/(branch+'.csv');p.write_csv(src,[{k:r[k] for k in ('scenario','start','end',*base)} for r in groups['d']]);dest=root/(branch+'.jsonl');m=result['selection']['winner'];score_file(out/'models',m,src,dest)
            original=list(csv.DictReader((out/'test_scored.csv').open()));scored=[json.loads(l)['event'] for l in dest.read_text().splitlines()];assert len(original)==len(scored);assert all(int(r[m+'_priority'])==s['priority'] for r,s in zip(original,scored));print('SMOKE OK',branch,flush=True)
if __name__=='__main__':smoke()
