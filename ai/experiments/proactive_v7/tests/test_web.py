import unittest, numpy as np
import proactive as p
import web_proactive as w

class WebTests(unittest.TestCase):
    def setUp(self):
        self.phases=[(0,1,'dnsteal'),(40,100,'network_scans'),(100,180,'dirb'),(180,190,'webshell'),(190,220,'cracking')]
        self.ep=w.episode(self.phases)
    def row(self,t,n=1):return dict(start=t,end=t+30,**{k:n for k in p.FEATURES})
    def test_earlier_critical(self):self.assertEqual(self.ep[:2],(40,180))
    def test_boundary(self):
        self.assertEqual(w.target(30,60,self.ep),-1);self.assertEqual(w.target(150,180,self.ep),-1);self.assertEqual(w.target(60,90,self.ep),1)
    def test_non_target(self):self.assertEqual(w.target(180,210,self.ep),0)
    def test_half_open(self):self.assertEqual(w.target(10,40,self.ep),0)
    def test_gap(self):
        ep=(0,180,[(0,30,'dirb'),(100,180,'wpscan')]);self.assertEqual(w.target(30,60,ep),0)
    def test_future_independence(self):
        rows=[self.row(0),self.row(30,2),self.row(60,999)];np.testing.assert_array_equal(w.features(rows)[:2],w.features(rows[:2]))
    def test_gap_reset(self):
        x=np.expm1(w.features([self.row(0,999),self.row(330,1)]));np.testing.assert_allclose(x[1],1)
    def test_count_and_max(self):
        x=np.expm1(w.features([self.row(0,2),self.row(30,3)]));self.assertAlmostEqual(x[1,len(p.FEATURES)],5);self.assertAlmostEqual(x[1,len(p.FEATURES)+p.FEATURES.index('max_client_targets')],3)
    def test_no_label_feature(self):
        rows=[self.row(0),self.row(30)];a=w.features(rows);rows[1].update(target=1,phases='dirb',priority=1,scenario='fox');np.testing.assert_array_equal(a,w.features(rows))
    def test_duplicate(self):
        with self.assertRaises(ValueError):w.features([self.row(0),self.row(0)])
    def test_folds(self):
        for train,cal,hold in w.fold_plan():self.assertEqual(len(set(train)|{cal,hold}),6);self.assertFalse(set(train)&set(p.TEST));self.assertNotIn(cal,train);self.assertNotIn(hold,train);self.assertNotEqual(cal,hold)
    def test_reject_test_fit(self):
        with self.assertRaises(ValueError):w.fit('logistic',{}, {},p.TEST)
    def test_strict_threshold(self):self.assertEqual(w.threshold(np.ones(100),.01),1);self.assertFalse(1>w.threshold(np.ones(100),.01))
    def test_metrics(self):
        rows=[dict(start=a,end=b,target=w.target(a,b,self.ep),attack=att,phases=ph) for a,b,att,ph in [(0,30,0,''),(30,60,1,'network_scans'),(60,90,1,'network_scans'),(90,120,1,'network_scans;dirb'),(150,180,1,'dirb'),(180,210,1,'webshell'),(240,270,0,'')]]
        m=w.metrics({'s':rows},{'s':[1,1,1,0,1,1,0]},{'s':self.phases},{'s':{'common_span':[0,300]}})
        self.assertEqual((m['tp'],m['fp'],m['fn'],m['tn']),(1,2,1,1));self.assertEqual(m['other_attack_priorities'],1);self.assertEqual(m['excluded_boundary_priorities'],2);self.assertEqual(m['opportunities'][0]['lead_seconds'],90)
    def test_rank(self):
        a=dict(coverage=1,non_target_priorities_per_active_hour=.3,f1=.4,recall=.7);b=dict(a,non_target_priorities_per_active_hour=.7,f1=.9);self.assertGreater(w.rank(a),w.rank(b))
if __name__=='__main__':unittest.main()
