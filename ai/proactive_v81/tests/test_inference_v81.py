import csv
import json
import tempfile
import unittest
from pathlib import Path

import numpy as np
import inference_v81 as i
import score_v81
from threadpoolctl import threadpool_limits


def row(n, scenario='synthetic', **kwargs):
    r = dict(scenario=scenario, start=n*30, end=(n+1)*30,
             **{k: float((n*7+j*3)%40) for j,k in enumerate(i.p.FEATURES)})
    r.update(kwargs)
    return r


class TestInferenceV81(unittest.TestCase):
    def setUp(self):
        self.engine = i.InferenceV81()

    def test_frozen_model(self):
        self.assertEqual(self.engine.model.n_features_in_,56)
        self.assertEqual(self.engine.meta['threshold'],0.8223336775570512)

    def test_output_contract(self):
        e=self.engine.score_window(row(0))
        self.assertEqual(e['time'],30)
        self.assertEqual(e['event']['action_mode'],'human_review')
        self.assertTrue(e['event']['replay'])
        self.assertEqual(e['event']['priority'],e['event']['ai_priority'])
        self.assertGreaterEqual(e['event']['score'],0)
        self.assertLessEqual(e['event']['score'],1)
        self.assertNotIn('target',e['event'])

    def test_reject_extra_labels_missing_columns(self):
        for r in (row(0,target=1), {k:v for k,v in row(0).items() if k!='flows'}):
            with self.assertRaises(ValueError): self.engine.score_window(r)

    def test_invalid_numeric(self):
        for value in (-1, float('nan'),float('inf'), True, '42'):
            with self.assertRaises(ValueError): self.engine.score_window(row(0,flows=value))

    def test_invalid_timestamp(self):
        for r in (row(0,start=1), row(0,end=60),row(0,start=0.0),row(0,start=-30,end=0)):
            with self.assertRaises(ValueError): self.engine.score_window(r)

    def test_duplicate_out_of_order(self):
        self.engine.score_window(row(2))
        for n in (2,1):
            with self.assertRaises(ValueError): self.engine.score_window(row(n))
        self.engine.score_window(row(3))

    def test_scenario_isolation(self):
        self.engine.score_window(row(0,'a'))
        b=self.engine.score_window(row(1,'b'))
        self.assertEqual(b,i.InferenceV81().score_window(row(1,'b')))

    def test_policy_gap_and_expiration(self):
        # Deterministic scores exercise the actual priority policy, not ML accuracy.
        from unittest.mock import patch
        scores=[.95,.1,.1,.1,.1,.1,.95,.1]
        with patch.object(self.engine.model,'predict_proba',side_effect=[np.array([[1-s,s]]) for s in scores]):
            got=[self.engine.score_window(row(n))['event'] for n in (0,1,2,3,4,5,6,8)]
        self.assertEqual([e['raw_priority'] for e in got],[1,0,0,0,0,0,1,0])
        self.assertEqual([e['priority'] for e in got],[1,1,1,1,1,0,1,0])

    def test_bounded_history(self):
        for n in range(25):self.engine.score_window(row(n))
        self.assertEqual(len(self.engine._state['synthetic']),11)

    def test_corrupt_model_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'bad.joblib';p.write_bytes(b'not a pickle')
            with self.assertRaisesRegex(ValueError,'SHA256'):i.InferenceV81(p)

    def test_batch_parity(self):
        # Mixed scenarios with gaps and more than 300 seconds of observations.
        rows=[row(n,s,flows=float(n*71%4200),alerts=float(n%8),scan_alerts=float(n%3),web_alerts=float(n%4))
              for n in range(42) if n not in (5,16,17) for s in ('a','b')]
        with tempfile.TemporaryDirectory() as tmp, threadpool_limits(limits=1):
            root=Path(tmp);src=root/'input.csv';out=root/'reference.jsonl'
            with src.open('w',newline='') as f:
                w=csv.DictWriter(f,fieldnames=i.FIELDS);w.writeheader();w.writerows(rows)
            score_v81.score(i.ROOT/'models/ai.joblib',src,out)
            actual_path=root/'new.jsonl';self.assertEqual(i.run_replay(src,actual_path),len(rows))
            def read(p):
                return {(x['event']['scenario'],x['time']):x['event'] for x in map(json.loads,p.read_text().splitlines())}
            ref,actual=read(out),read(actual_path);self.assertEqual(set(ref),set(actual))
            for k,e in ref.items():
                self.assertAlmostEqual(e['score'],actual[k]['score'],places=9)
                for field in ('raw_priority','ai_priority','rule','priority'):self.assertEqual(e[field],actual[k][field])
            with self.assertRaises(FileExistsError):i.run_replay(src,actual_path)

    def test_invalid_csv_removes_partial_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            src=Path(tmp)/'input.csv';out=Path(tmp)/'out.jsonl'
            with src.open('w',newline='') as f:
                w=csv.DictWriter(f,fieldnames=i.FIELDS);w.writeheader();w.writerows([row(0),row(0)])
            with self.assertRaises(ValueError):i.run_replay(src,out)
            self.assertFalse(out.exists())

if __name__=='__main__':unittest.main()
