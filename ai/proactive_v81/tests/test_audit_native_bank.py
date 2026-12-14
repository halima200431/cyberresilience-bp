import json,tempfile,unittest
from pathlib import Path
from audit_native_bank import audit
class TestNativeAudit(unittest.TestCase):
    def test_observations(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp); runtime=root/'runtime'; t=runtime/'tstat';t.mkdir(parents=True); exp=root/'export';exp.mkdir()
            h='#00#c_ip:1 s_ip:2 s_port:3 first:4 last:5\n'; r='172.23.0.1 172.23.0.2 8080 1797265600066 1797265600071\n'
            (t/'log_tcp_complete').write_text(h+r+r)
            (t/'log_tcp_nocomplete').touch();(t/'log_udp_complete').touch()
            alert={'rule':{'description':'Suricata: Alert - SURICATA IPv4 truncated','level':3},'data':{'timestamp':'2026-12-14T16:13:59.282390+0000'}}
            (exp/'wazuh_native.jsonl').write_text(json.dumps(alert)+'\n'+json.dumps({'rule':{'description':'Wazuh server started'}})+'\n')
            a={'AnalysisComponent':{'AnalysisComponentName':'NewMatchPathValueDetector2','TrainingMode':True},'LogData':{'DetectionTimestamp':1797264881.83}}
            b={'AnalysisComponent':{'AnalysisComponentName':'NewMatchPathValueDetector2','TrainingMode':False},'LogData':{'DetectionTimestamp':1797264882.83}}
            (exp/'aminer_native.log').write_text('AMiner LearnMode=true\n'+json.dumps(a,indent=2)+'\n'+json.dumps(b,indent=2)+'\n')
            result=audit(runtime,exp,root/'out')
            self.assertEqual(result['counts'],{'tcp_complete.csv':1,'wazuh':1,'aminer':1})
            self.assertEqual(result['issues']['duplicate_tcp_complete.csv'],1)
            self.assertEqual(result['issues']['suricata_capture_truncation'],1)
            self.assertEqual(result['issues']['wazuh_missing_original_time'],1)
            self.assertEqual(result['issues']['aminer_training_or_unknown'],1)
            self.assertEqual(result['status'],'NOT_READY_FOR_LIVE_SCORING')
    def test_missing_sources(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp); result=audit(root,root,root/'out')
            self.assertEqual(result['counts'],{})
            self.assertEqual(result['partial_windows'],0)
            self.assertEqual(result['issues']['missing_aminer'],1)
    def test_partial_row(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp); t=root/'tstat';t.mkdir();(t/'log_tcp_complete').write_text('#00#c_ip:1 s_ip:2 s_port:3 first:4 last:5\n172.23.0.1')
            result=audit(root,root,root/'out')
            self.assertEqual(result['issues']['partial_tcp_complete.csv'],1)
            self.assertEqual(result['counts'],{})
