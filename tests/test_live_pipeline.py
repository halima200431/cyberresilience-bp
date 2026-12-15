import json
import tempfile
import unittest
from pathlib import Path
from demo_lab.sensors import live_pipeline as p

T=1797276000

def row(source='nginx',n=1,t=T,ing=T+10,**extra):
    kinds={'nginx':'http_access','application':'application','suricata':'ids_observation','tstat':'flow_observation','wazuh':'manager_observation','aminer':'analysis_observation'}
    suffix={'nginx':'http_access','application':'application'}.get(source,'sensor:'+source)
    d={'kind':kinds[source],'simulation':True,'timestamp':p.utc(t),'timestamp_unix_s':t,'observation_id':('bank-' if source in ('nginx','application') else 'native-')+format(n,'064x')}
    if source in ('nginx','application'): d['component']='nginx' if source=='nginx' else 'resilix_bank'
    else: d['source_sensor']=source
    d.update(extra)
    return {'sourcetype':p.PREFIX+suffix,'event_epoch':str(t),'index_epoch':str(ing),'_raw':json.dumps(d)}

class Tests(unittest.TestCase):
    def test_recovery_limits(self):
        for reason in ('TLS pin mismatch; no credentials sent','Splunk REST HTTP 401','Splunk REST HTTP 403','response size limit'):
            self.assertFalse(p.retryable_search_error(p.PipelineError(reason)))
        self.assertTrue(p.retryable_search_error(p.PipelineError('Splunk REST HTTP 503')))
        self.assertTrue(p.retryable_search_error(TimeoutError()))
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.db=p.open_store(Path(self.tmp.name)/'test.db')
    def tearDown(self): self.db.close(); self.tmp.cleanup()
    def test_sources(self):
        for i,s in enumerate(p.FIELDS): self.assertEqual(p.normalize(row(s,n=i))['source'],s)
    def test_no_payload(self):
        d=p.normalize(row(path='/login?token=secret',password='secret',actor_ref='secret'))
        self.assertNotIn('secret',p.canonical(d))
    def test_reject_nonlab(self):
        with self.assertRaises(ValueError): p.normalize(row(simulation=False))
    def test_bad_timestamp(self):
        with self.assertRaises(ValueError): p.normalize(row(timestamp=p.utc(T+100)))
    def test_duplicate_and_conflict(self):
        self.assertEqual(p.ingest(self.db,[row(),row(ing=T+20),row(status=404)],T+40),{'inserted':1,'duplicates':1,'id_conflicts':1})
        self.assertEqual(p.cursor(self.db,0),T+40)
    def test_restart(self):
        p.ingest(self.db,[row()],T+40); self.db.close(); self.db=p.open_store(Path(self.tmp.name)/'test.db')
        self.assertEqual(p.ingest(self.db,[row()],T+50),{'duplicates':1})
        self.assertEqual(p.cursor(self.db,0),T+50)
    def test_cap(self):
        p.ingest(self.db,[],T)
        with self.assertRaises(p.PipelineError): p.ingest(self.db,[{}]*(p.LIMIT+1),T+100)
        self.assertEqual(p.cursor(self.db,0),T)
    def test_missing_not_zero(self):
        d=p.summarize([p.normalize(row())]); self.assertTrue(all(v is None for v in d['candidate_observed_features'].values())); self.assertFalse(d['live_scoring_ready'])
    def test_flow(self):
        d=p.summarize([p.normalize(row('tstat',flow_kind='tcp_complete.csv',src_ip='172.20.0.1',dest_ip='172.20.0.2',dest_port=8080,time_basis='flow_end'))]); self.assertEqual(d['candidate_observed_features']['flows'],1); self.assertFalse(d['live_scoring_ready'])
    def test_training_excluded(self):
        d=p.summarize([p.normalize(row('aminer',training_mode=True,analysis_component='test',time_basis='aminer_detection_timestamp'))]); self.assertIsNone(d['candidate_observed_features']['aminer']); self.assertEqual(d['feature_issues']['aminer_training_or_unknown'],1)
    def test_relay_not_twice(self):
        d=p.summarize([p.normalize(row('suricata',n=1)),p.normalize(row('wazuh',n=2,rule_description='Suricata: Alert - checksum',rule_level=5,time_basis='original_log_time'))]); self.assertEqual(d['candidate_observed_features']['suricata'],1)
    def test_holdback_and_late_revision(self):
        p.ingest(self.db,[row(t=T),row(n=2,t=T+90)],T+100)
        a=p.snapshot(self.db,T+110,{}); self.assertEqual(a['window_count'],1)
        p.ingest(self.db,[row(n=3,t=T+1,ing=T+110)],T+120)
        b=p.snapshot(self.db,T+120,{}); self.assertEqual(b['windows'][0]['observed_source_counts']['nginx'],2)
        self.assertFalse(b['rf_ready']); self.assertFalse(b['v81_ready'])
    def test_fixed_query(self):
        q=p.query(T,T+1); self.assertIn('index=resilix_web',q); self.assertIn('_index_earliest=',q)
        self.assertEqual(q.count('sourcetype='),6); self.assertNotIn('delete',q)

if __name__=='__main__': unittest.main()
