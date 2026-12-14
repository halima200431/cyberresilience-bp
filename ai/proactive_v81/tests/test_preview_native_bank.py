import csv
import json
import tempfile
import unittest
from pathlib import Path
from preview_native_bank import calculate, save_snapshot, COVERAGE, SCOPE
from inference_v81 import InferenceV81
import proactive as p

class TestPreview(unittest.TestCase):
    def fixture(self, path, rows):
        (path/'report.json').write_text(json.dumps(dict(status='NOT_READY_FOR_LIVE_SCORING',coverage=COVERAGE,counts={},issues={'suricata_capture_truncation':3})))
        with (path/'partial_windows.csv').open('w',newline='') as f:
            w=csv.DictWriter(f,fieldnames=['start','end','coverage',*p.FEATURES]);w.writeheader()
            for t in rows:
                w.writerow(dict(start=t,end=t+30,coverage=COVERAGE,**{k:int(k=='flows') for k in p.FEATURES}))
    def test_real_frozen_model_partial(self):
        with tempfile.TemporaryDirectory() as d:
            pth=Path(d); self.fixture(pth,[1797266400,1797266460,1797266520]); out=calculate(pth,InferenceV81(),1797266555)
            self.assertEqual(out['scope'],SCOPE);self.assertFalse(out['live_scoring_ready'])
            self.assertEqual(out['window_count'],2)
            self.assertTrue(all(0<=r['conditional_score']<=1 and not {'priority','rule','event','score_id'} & r.keys() for r in out['windows']))
            self.assertEqual(out['issues_audit_total']['suricata_capture_truncation'],3)
            save_snapshot(pth/'latest.json',out); self.assertEqual(json.loads((pth/'latest.json').read_text()),out)
    def test_no_recent_rows(self):
        with tempfile.TemporaryDirectory() as d:
            pth=Path(d);self.fixture(pth,[1797266400]);out=calculate(pth,InferenceV81(),1797270000)
            self.assertEqual(out['status'],'NO_RECENT_OBSERVATIONS');self.assertEqual(out['windows'],[])
    def test_duplicate_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            pth=Path(d);self.fixture(pth,[1797266400,1797266400])
            with self.assertRaises(ValueError):calculate(pth,InferenceV81(),1797266555)
    def test_nonpartial_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            pth=Path(d);self.fixture(pth,[1797266400]);(pth/'report.json').write_text('{"coverage":"VERIFIED"}')
            with self.assertRaises(ValueError):calculate(pth,InferenceV81(),1797266555)

if __name__=='__main__':unittest.main()
