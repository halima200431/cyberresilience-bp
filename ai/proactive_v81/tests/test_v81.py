import unittest,tempfile,csv,json
from pathlib import Path
import numpy as np
from threadpoolctl import threadpool_limits
import v81 as a,proactive as p
import score_v81

def data(s='x',n=140):
    out=[]
    for i in range(n):
        pos=20<=i<26;row=dict(scenario=s,start=30*i,end=30*(i+1),target=int(pos),attack=int(pos),rule=int(i==24));row.update({k:float(10 if pos else i%3) for k in p.FEATURES});out.append(row)
    return out
class Tests(unittest.TestCase):
    def test_persistence(self):
        self.assertEqual(a.persist([30,60,90,120,150],[1,0,0,0,0],60).tolist(),[1,1,1,0,0])
    def test_no_recursive_extension(self):
        self.assertEqual(a.persist([30,60,90,120,150,180],[1,0,1,0,0,0],60).tolist(),[1,1,1,1,1,0])
    def test_gap(self):self.assertEqual(a.persist([30,60,120,150],[1,0,0,0],600).tolist(),[1,1,0,0])
    def test_future_independent(self):
        t=np.arange(30,301,30);raw=np.array([0,1,0,0,1,0,0,0,0,0]);np.testing.assert_array_equal(a.persist(t,raw,120)[:5],a.persist(t[:5],raw[:5],120))
    def test_hybrid(self):
        d=a.decisions([30,60,90],[.1,.9,.1],.5,0,[1,0,0]);self.assertEqual(d['raw'].tolist(),[0,1,0]);self.assertEqual(d['hybrid'].tolist(),[1,1,0])
    def test_strict_ties(self):self.assertEqual(a.decisions([30],[.5],.5,0,[0])['raw'].tolist(),[0])
    def test_features_causal(self):
        r=data();x,n=a.matrix(r,'temporal_positive');y,_=a.matrix(r[:50],'temporal_positive');np.testing.assert_allclose(x[:50],y);self.assertEqual(len(n),x.shape[1]);self.assertEqual(len(n),len(set(n)))
    def test_label_independence(self):
        r=data();x,_=a.matrix(r,'temporal_positive');y,_=a.matrix([dict(v,target=1-v['target'],attack=1-v['attack'],rule=1-v['rule']) for v in r],'temporal_positive');np.testing.assert_array_equal(x,y)
    def test_fit_guard(self):
        with self.assertRaises(ValueError):a.fit('hard_positive',('test',),('dev',),{}, {})
    def test_bad_split(self):
        with self.assertRaises(ValueError):a.run({}, {},None,dev=('a','b','c'),train=('a','b'),cal='c',test=('a',),reference=False)
    def test_end_to_end(self):
        from unittest.mock import patch
        g={s:data(s) for s in ('a','b','c','d')};ep={s:(600,900) for s in g}
        with tempfile.TemporaryDirectory() as tmp, threadpool_limits(limits=1),patch.object(a,'ALPHAS',(.001,.02)),patch.object(a,'HOLDS',(0,60)),patch.object(a,'VARIANTS',('hard_positive','temporal_positive')):
            path=Path(tmp);report=a.run(g,ep,path,dev=('a','b','c'),train=('a','b'),cal='c',test=('d',),reference=False);self.assertFalse(report['independent_test']);self.assertFalse(report['operational_approval']);self.assertEqual(set(report['historical_test']),{'ai','hybrid','raw_classifier'})
            self.assertTrue(all(json.loads((path/'reload_verification.json').read_text()).values()))
            with (path/'input.csv').open('w',newline='') as f:
                w=csv.DictWriter(f,fieldnames=['scenario','start','end',*p.FEATURES]);w.writeheader();w.writerows({k:r[k] for k in w.fieldnames} for r in g['d'])
            score_v81.score(path/'models'/'hybrid.joblib',path/'input.csv',path/'score.jsonl');self.assertEqual(len((path/'score.jsonl').read_text().splitlines()),140)
if __name__=='__main__':unittest.main()
