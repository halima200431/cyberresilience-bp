import unittest
from threadpoolctl import threadpool_limits
import validate_robustness_v81 as a
from inference_v81 import InferenceV81
class TestSensitivity(unittest.TestCase):
    def setUp(self):
        b=a.SourceBucket();b.alert((0,'suricata',12,True,False,True));b.alert((0,'aminer',0,False,True,False));b.alert((0,'wazuh',11,False,False,False));self.r=b.features()
    def test_sensor_removal(self):
        x=a.transform([self.r],'without_suricata')[0];self.assertEqual((x['alerts'],x['suricata'],x['scan_alerts'],x['web_alerts'],x['high_alerts']),(2,0,0,0,1));self.assertEqual(self.r['alerts'],3)
    def test_network_only(self):
        self.assertTrue(all(a.transform([self.r],'network_only')[0][k]==0 for k in a.ALERTS))
    def test_gaps(self):
        self.assertEqual(len(a.transform([self.r]*20,'missing_every_10th')),18)
    def test_frozen_scoring(self):
        engine=InferenceV81();rows=[dict(scenario='test',start=i*30,end=(i+1)*30,**{k:float(self.r[k]) for k in a.p.FEATURES}) for i in range(20)]
        with threadpool_limits(limits=1):f,b,raw=a.predict(engine,{'test':rows})
        self.assertEqual(len(f['test']),20)
