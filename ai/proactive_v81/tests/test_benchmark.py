import unittest,tempfile
from pathlib import Path
import numpy as np
import torch
import benchmark as b
import proactive as p
import web_proactive as v6
import score_windows as sw
from threadpoolctl import threadpool_limits

class TestV7(unittest.TestCase):
    @staticmethod
    def row(t,n=1,s='fox',target=0,attack=0,scan=0,web=0):
        return dict(scenario=s,start=t,end=t+30,**{k:(scan if k=='scan_alerts' else web if k=='web_alerts' else n) for k in p.FEATURES},target=target,attack=attack,phases='dirb' if target==1 else '')
    def test_causal(self):
        rows=[self.row(0),self.row(30,2),self.row(90,999)];np.testing.assert_array_equal(b.sequences(rows)[:2],b.sequences(rows[:2]))
    def test_missing_slots(self):
        seq=b.sequences([self.row(0),self.row(60,2)]);self.assertEqual(seq[1,-2,-1],0);self.assertEqual(seq[1,-3,-1],1);self.assertEqual(seq[1,-1,-1],1)
    def test_gap(self):
        seq=b.sequences([self.row(0),self.row(300,2)]);self.assertEqual(seq[1,:,-1].sum(),1)
    def test_no_labels(self):
        r=self.row(0);a=b.sequences([r]);r.update(target=1,attack=1,phases='dirb');np.testing.assert_array_equal(a,b.sequences([r]))
    def test_cross_scenario(self):
        with self.assertRaises(ValueError):b.sequences([self.row(0),self.row(30,s='wilson')])
    def test_duplicates(self):
        with self.assertRaises(ValueError):b.sequences([self.row(0),self.row(0)])
    def test_unaligned(self):
        with self.assertRaises(ValueError):b.sequences([self.row(1)])
    def test_standardization_mask(self):
        x=b.sequences([self.row(0)]);v=b.standardize(x,np.ones(len(p.FEATURES)),np.ones(len(p.FEATURES)));self.assertTrue(np.all(v[0,:-1]==0));self.assertEqual(v[0,-1,-1],1)
    def test_rules(self):
        rs=[self.row(0),self.row(30,web=1),self.row(60,scan=1)];np.testing.assert_array_equal(b.rule_scores('rules_scan_web',rs),[0,1,1]);np.testing.assert_array_equal(b.rule_scores('rules_scan_only',rs),[0,0,1])
    def test_fit_guard(self):
        for method in b.METHODS:
            with self.assertRaises(ValueError):b.fit(method,{}, {}, {},p.TEST)
    def test_metrics(self):
        rs=[self.row(0),self.row(30,target=1,attack=1),self.row(60,target=1,attack=1),self.row(90,target=0,attack=1),self.row(120)];m=b.metrics({'fox':rs},{'fox':[0,1,0,1,1]},{'fox':[(30,90,'dirb'),(90,120,'webshell')]},{'fox':{'common_span':[0,150]}});self.assertEqual(m['fp'],2);self.assertEqual(m['fpr_target'],2/3);self.assertEqual(m['normal_vs_web']['fp'],1);self.assertEqual(m['normal_vs_web']['tn'],1);self.assertEqual(m['mttd_detected_seconds'],30)
    def test_pair_gain_and_misses(self):
        def opp(s,t):return dict(scenario=s,eligible=True,first_decision=t,latency_seconds=t-100 if t is not None else None,lead_seconds=300-t if t is not None else None)
        m={'opportunities':[opp('fox',130),opp('shaw',None),opp('santos',150),opp('harrison',None),opp('wardbeck',200)]};r={'opportunities':[opp('fox',160),opp('shaw',170),opp('santos',None),opp('harrison',None),opp('wardbeck',170)]};rows=b.paired('lstm','rules_scan_web',m,r);self.assertEqual([x['gain_seconds'] for x in rows],[30,None,None,None,-30]);s=b.paired_summary(rows);self.assertEqual(s['both'],2);self.assertEqual(s['ai_only'],1);self.assertEqual(s['rule_only'],1);self.assertEqual(s['neither'],1);self.assertEqual(s['mean_gain_seconds'],0)
    def test_empty_pairs(self):self.assertIsNone(b.paired_summary([])['mean_gain_seconds'])
    def test_fit_save_reload_all(self):
        rs=[self.row(i*30,n=i%5+1,target=int(i%7==0),attack=int(i%7==0)) for i in range(120)];g={'fox':rs};xx={'fox':v6.features(rs)};seq={'fox':b.sequences(rs)}
        with tempfile.TemporaryDirectory() as d,threadpool_limits(limits=1):
            for method in b.METHODS:
                m=b.fit(method,g,xx,seq,('fox',));a=b.scores(method,m,xx['fox'],seq['fox']);self.assertTrue(np.isfinite(a).all());b.save_model(Path(d),method,m,.5,.001);m2,meta=b.load_model(Path(d),method);np.testing.assert_allclose(a,b.scores(method,m2,xx['fox'],seq['fox']),rtol=1e-6,atol=1e-7);self.assertEqual(meta['threshold'],.5)
    def test_inference_requires_features(self):
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/'input.csv';f.write_text('scenario,start,end\nfox,0,30\n');
            with self.assertRaises(KeyError):sw.read(f)
if __name__=='__main__':unittest.main()
