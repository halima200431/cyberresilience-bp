import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

spec = importlib.util.spec_from_file_location('publish_v81', Path(__file__).resolve().parents[1] / 'splunk/publish_v81.py')
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)


def record(score=.2):
    flag = int(score > p.THRESHOLD)
    return dict(time=180, sourcetype='resilix:v81:score', event=dict(version='8.1', scenario='synthetic', window_end=180, score=score, threshold=p.THRESHOLD, hold_seconds=120, mode='ai', raw_priority=flag, ai_priority=flag, rule=0, priority=flag, action_mode='human_review', replay=True))


class TestPublisher(unittest.TestCase):
    def setUp(self):
        self.cert = b'fake-cert'
        self.env = patch.dict(os.environ, dict(SPLUNK_HEC_URL='https://localhost:8088/services/collector/event', SPLUNK_HEC_TOKEN='fake-test-token', SPLUNK_HEC_CERT_SHA256=hashlib.sha256(self.cert).hexdigest(), SPLUNK_INDEX='resilix_alerts', SPLUNK_TIMEOUT_SECONDS='5', SPLUNK_CA_BUNDLE=''), clear=False)
        self.env.start(); self.addCleanup(self.env.stop)
        self.c = MagicMock()
        self.c.sock.getpeercert.return_value = self.cert
        self.c.getresponse.return_value.status = 200
        self.c.getresponse.return_value.read.return_value = b'{"code":0}'
        self.conn = patch.object(p.http.client, 'HTTPSConnection', return_value=self.c)
        self.conn.start(); self.addCleanup(self.conn.stop)

    def test_envelope(self):
        x = p.make_envelope(record(), 'r1', test_only=True)
        self.assertEqual(x['time'], 180)
        self.assertEqual(x['source'], 'resilix:proactive_v81')
        self.assertEqual(x['sourcetype'], 'resilix:v81:score')
        self.assertTrue(x['event']['simulation']); self.assertTrue(x['event']['test_only'])
        self.assertNotIn('alert_id', x['event'])
        self.assertEqual(x, p.make_envelope(record(), 'r1', test_only=True))
        self.assertNotEqual(x['event']['score_id'], p.make_envelope(record(), 'r2', test_only=True)['event']['score_id'])

    def test_strict_threshold(self):
        self.assertEqual(p.make_envelope(record(p.THRESHOLD), 'r1', test_only=True)['event']['raw_priority'], 0)
        self.assertEqual(p.make_envelope(record(.99), 'r1', test_only=True)['event']['raw_priority'], 1)

    def test_reject_bad_score(self):
        for val in (float('nan'), -1, 2, True):
            r=record();r['event']['score']=val
            with self.assertRaises(p.SplunkError):p.send_score(r,'r1',test_only=True)
        self.c.request.assert_not_called()

    def test_accept(self):
        out=p.send_score(record(),'r1',test_only=True)
        self.assertEqual(out['hec_code'],0)
        sent=json.loads(self.c.request.call_args.kwargs['body'])
        self.assertEqual(sent['time'],180)
        self.assertEqual(sent['event']['score_id'],out['score_id'])
        self.assertEqual(self.c.auto_open,0)
        self.c.close.assert_called_once()

    def test_pin_mismatch(self):
        self.c.sock.getpeercert.return_value=b'other'
        with self.assertRaisesRegex(p.SplunkError,'fingerprint mismatch'):p.send_score(record(),'r1',test_only=True)
        self.c.request.assert_not_called()

    def test_http_failure(self):
        self.c.getresponse.return_value.status=401
        with self.assertRaisesRegex(p.SplunkError,'authentication rejected'):p.send_score(record(),'r1',test_only=True)

    def test_hec_failure(self):
        self.c.getresponse.return_value.read.return_value=b'{"code":4}'
        with self.assertRaises(p.SplunkError):p.send_score(record(),'r1',test_only=True)

    def test_timeout_no_retry(self):
        self.c.getresponse.side_effect=TimeoutError()
        with self.assertRaisesRegex(p.SplunkError,'timeout'):p.send_score(record(),'r1',test_only=True)
        self.c.request.assert_called_once()

    def test_duplicate_batch(self):
        with tempfile.TemporaryDirectory() as d:
            src=Path(d)/'scores'; out=Path(d)/'receipt'
            src.write_text((json.dumps(record())+'\n')*2)
            with self.assertRaisesRegex(p.SplunkError,'Duplicate'):p.publish_file(src,out,'r1',test_only=True)
            self.assertFalse(out.exists());self.c.request.assert_not_called()

    def test_receipt_guard(self):
        with tempfile.TemporaryDirectory() as d:
            src=Path(d)/'scores';out=Path(d)/'receipt';src.write_text(json.dumps(record())+'\n')
            self.assertEqual(p.publish_file(src,out,'r1',test_only=True),1)
            self.assertEqual([json.loads(x)['status'] for x in out.read_text().splitlines()],['pending','accepted'])
            with self.assertRaises(FileExistsError):p.publish_file(src,out,'r1',test_only=True)
            self.c.request.assert_called_once()

    def test_uncertain_receipt(self):
        with tempfile.TemporaryDirectory() as d:
            src=Path(d)/'scores';out=Path(d)/'receipt';src.write_text(json.dumps(record())+'\n')
            self.c.getresponse.side_effect=TimeoutError()
            with self.assertRaises(p.SplunkError):p.publish_file(src,out,'r1',test_only=True)
            self.assertEqual([json.loads(x)['status'] for x in out.read_text().splitlines()],['pending','unconfirmed'])

if __name__=='__main__':unittest.main()
