"""Cross-check exercise evidence against frozen reports, never used by inference."""
import csv
import math
import sys
from collections import Counter
from statistics import median
from simulation.models import local
from simulation.exercise import ROOT,directory,events,metrics,read,save,now

def audit(uid):
    folder=directory(uid)
    state=read(folder/'state.json')
    rows=events(folder)
    if state['status']!='Terminé' or len(rows)!=state['contract']['total']:
        raise ValueError('incomplete')
    if any(r['seq']!=i or r['run_id']!=uid or r['execution_allowed'] is not False for i,r in enumerate(rows,1)):
        raise ValueError('correlation')
    m=metrics(rows)
    report=dict(run_id=uid,kind=state['kind'],checked=now(),count=len(rows),metrics=m,bank=state['bank'],
                delivery=read(folder/'delivery.json'),indexation=read(folder/'indexed.json'),
                main_median_ms=median(r['main_ms'] for r in rows),processing_median_ms=median(r['processing_ms'] for r in rows))
    if state['kind']=='WEB':
        paths=[local(k) for k in state['contract']['sources'] if k.endswith('test_scored.csv')]
        checks=0
        for path in paths:
            with path.open(encoding='utf-8-sig') as f:
                expected={(r['scenario'],int(r['end'])):r for r in csv.DictReader(f)}
            for row in rows:
                ref=expected[row['scenario'],row['historical']]
                if row['decisions']['SIEM']!=bool(int(ref['rule'])):
                    raise ValueError('rule')
                for name,col in [('V8.1','ai'),('RF V8','random_forest'),('LSTM','lstm')]:
                    if col+'_score' in ref:
                        if not math.isclose(row['scores'][name],float(ref[col+'_score']),rel_tol=1e-6,abs_tol=1e-7):
                            raise ValueError(name+' score')
                        if row['decisions'][name]!=bool(int(ref[col+'_priority'])):
                            raise ValueError(name+' decision')
                        checks+=1
        if checks!=3*len(rows):
            raise ValueError('missing comparisons')
        report['matched_scores_and_decisions']=checks
    else:
        report['matrix']={k:dict(Counter(TN=0,TP=0,FN=0,FP=0)+Counter(('T' if r['decisions'][k]==(r['truth']=='DDoS') else 'F')+
                                        ('P' if r['decisions'][k] else 'N') for r in rows)) for k in rows[0]['decisions']}
    save(folder/'audit.json',report)
    return report

if __name__=='__main__':
    from simulation.exercise import history
    for uid in sys.argv[1:] or [p.parent.name for p in history() if read(p)['status']=='Terminé'][:2]:
        print(audit(uid))
