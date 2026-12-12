import sys,unittest,json,tempfile,hashlib
from pathlib import Path
from unittest.mock import patch,MagicMock
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'splunk'))
import publish_v81 as p
import publish_replay_146 as r
from test_publish_v81 import record

class TestReplay(unittest.TestCase):
    def test_batch(self):
        c=MagicMock(); c.getresponse.return_value.status=200;c.getresponse.return_value.read.return_value=b'{"code":0}'
        cert=b'test-cert';c.sock.getpeercert.return_value=cert
        with patch.dict('os.environ',dict(SPLUNK_HEC_URL='https://localhost:8088/services/collector/event',SPLUNK_HEC_TOKEN='fake',SPLUNK_HEC_CERT_SHA256=hashlib.sha256(cert).hexdigest())),patch.object(p.http.client,'HTTPSConnection',return_value=c):
            payload=[p.make_envelope(record(),'r1',test_only=True) for _ in range(2)]
            self.assertEqual(p.send_envelopes(payload)['hec_code'],0)
            self.assertEqual(len(c.request.call_args.kwargs['body'].splitlines()),2)
            c.request.assert_called_once()
    def test_prepare(self):
        with tempfile.TemporaryDirectory() as temp:
            d=Path(temp); rows=[];ops=[]
            for s in r.SCENARIOS:
                row=record();row['event']['scenario']=s;rows.append(row)
                ops.append(dict(scenario=s,latency_seconds=30,early_start=150,critical_start=240,first_decision=180,margin_seconds=60))
            f=d/'scores.jsonl';f.write_text('\n'.join(map(json.dumps,rows))+'\n')
            j=dict(status='PASS',independent_test=False,scores_sha256=r.digest(f),score_windows=2,ai=dict(opportunities=ops),rules=dict(opportunities=ops)); (d/'report.json').write_text(json.dumps(j))
            a,b=r.prepare(d,'r1');self.assertEqual((len(a),len(b)),(2,2)); self.assertTrue(all(x['event']['gain_seconds']==0 for x in b));self.assertTrue(all(x['event']['test_only'] for x in a+b));
            f.write_text('bad');self.assertRaises(ValueError,r.prepare,d,'r1')
    def test_batch_bound(self):
        for n in (0,201):self.assertRaises(p.SplunkError,p.send_envelopes,[{}]*n)
