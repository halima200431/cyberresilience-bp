import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
from demo_lab.sensors import feature_engineering as f, live_pipeline as p

T=1797286200

def obs(n,source,kind,offset=0,**fields):
    return {'observation_id':f'test-{n}','source':source,'kind':kind,'event_time':T+offset,'index_time':T+offset+4,'fields':fields}

def flow(n=1,offset=0):
    return obs(n,'tstat','flow_observation',offset,flow_kind='tcp_complete.csv',src_ip='a',dest_ip='b',dest_port=443,time_basis='flow_end',quality='NATIVE_FLOW_PARTIAL')

def wazuh(n=2,**extra):
    fields=dict(rule_description='Suricata: checksum',rule_level=5,time_basis='original_log_time',quality='CAPTURE_QUALITY'); fields.update(extra)
    return obs(n,'wazuh','manager_observation',**fields)

def aminer(n=3,training=False):
    return obs(n,'aminer','analysis_observation',training_mode=training,time_basis='aminer_detection_timestamp',analysis_component='NewMatch',quality='TRAINING' if training else 'UNQUALIFIED_SIGNAL')

class TestFeatureEngineering(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.root=Path(self.tmp.name); self.dbpath=self.root/'obs.db'; self.db=p.open_store(self.dbpath); self.snap=self.root/'latest.json'
    def tearDown(self): self.db.close(); self.tmp.cleanup()
    def insert(self,*rows):
        with self.db:
            for r in rows: self.db.execute('INSERT INTO observations VALUES (?,?,?,?,?)',(r['observation_id'],r['event_time'],r['index_time'],json.dumps(r),'test'))
    def snapshot(self,now=T+100):
        data=p.snapshot(self.db,now,{}); self.snap.write_text(json.dumps(data),encoding='utf-8'); return data
    def audit(self,now=T+100): return f.audit(self.snap,self.dbpath,now)
    def test_exact_contracts(self):
        self.assertEqual([x['name'] for x in f.v81_contract()],list(p.FEATURES)); self.assertEqual(len(f.rf_contract()),78)
    def test_transformed_contract_and_metadata(self):
        names=f.transformed_names(); self.assertEqual(len(names),56); self.assertEqual(len(set(names)),56); self.assertEqual(names[-1],'active_fraction300')
        self.assertEqual(f.metadata_status(self.root)['v81_frozen_metadata'],'UNAVAILABLE')
        folder=self.root/'ai/proactive_v81/evidence'; folder.mkdir(parents=True)
        path=folder/'selection_frozen.json'; m=dict(base=list(p.FEATURES),features=names,mode='ai',variant='hard_positive',step=30,hold_seconds=120)
        path.write_text(json.dumps({'policies':{'ai':m}})); self.assertEqual(f.metadata_status(self.root)['v81_frozen_metadata'],'SCHEMA_MATCH')
        m['features']=names[::-1]; path.write_text(json.dumps({'policies':{'ai':m}})); self.assertEqual(f.metadata_status(self.root)['v81_frozen_metadata'],'SCHEMA_MISMATCH')
    def test_empty_no_synthetic_windows(self):
        self.snapshot(); a=self.audit(); self.assertEqual(a['windows'],[]); self.assertFalse(a['v81_ready'])
    def test_health_not_flow(self):
        self.insert(obs(1,'nginx','http_access',path='/health')); self.snapshot(); w=self.audit()['windows'][0]
        self.assertEqual(w['web_diagnostics']['health_requests'],1); self.assertEqual(w['v81_observed_count'],0); self.assertTrue(all(x['observed_value'] is None for x in w['v81_features']))
    def test_partial_zero_not_certified(self):
        self.insert(flow(),wazuh()); self.snapshot(); w=self.audit()['windows'][0]; x={r['name']:r for r in w['v81_features']}
        self.assertEqual(x['udp']['observed_value'],0); self.assertIsNone(x['udp']['model_value']); self.assertEqual(x['scan_alerts']['sources_without_eligible_records'],['aminer']); self.assertIsNone(x['alerts']['observed_value']); self.assertEqual(w['v81_observed_count'],10)
    def test_complete_observed_still_blocked(self):
        self.insert(flow(),wazuh(),aminer()); self.snapshot(); a=self.audit(); self.assertEqual(a['v81']['fully_observed_windows'],1); self.assertEqual(a['v81']['model_ready_windows'],0); self.assertFalse(a['live_scoring_ready']); self.assertIsNone(a['windows'][0]['v81_model_input'])
    def test_aminer_training_excluded(self):
        self.insert(aminer(training=True)); self.snapshot(); w=self.audit()['windows'][0]; self.assertEqual(w['feature_issues']['aminer_training_or_unknown'],1); self.assertEqual(w['v81_observed_count'],0)
    def test_wazuh_manager_time_excluded(self):
        self.insert(wazuh(time_basis='manager_time_only')); self.snapshot(); w=self.audit()['windows'][0]; self.assertEqual(w['feature_issues']['wazuh_manager_time_only'],1); self.assertEqual(w['v81_observed_count'],0)
    def test_relay_preserved_not_doubled(self):
        self.insert(wazuh(),obs(1,'suricata','ids_observation',quality='CAPTURE_QUALITY')); self.snapshot(); w=self.audit()['windows'][0]; x={r['name']:r for r in w['v81_features']}; self.assertEqual(x['suricata']['observed_value'],1); self.assertEqual(w['technical_suricata_relays_observed'],1); self.assertEqual(sum(w['capture_quality_observations'].values()),2)
    def test_monotonic_deltas(self):
        rows=[obs(i,'suricata','stats',i*10,quality='CUMULATIVE_COUNTERS',decoder_pkts=v) for i,v in enumerate([810,810,815])]; d=f.stat_deltas(rows)['decoder_pkts']; self.assertEqual(d['observed_delta'],5); self.assertEqual(d['accepted_pairs'],2)
    def test_reset_and_gap_not_imputed(self):
        rows=[obs(i,'suricata','stats',t,quality='CUMULATIVE_COUNTERS',decoder_pkts=v) for i,(t,v) in enumerate([(0,810),(10,2),(35,3)])]; d=f.stat_deltas(rows)['decoder_pkts']; self.assertIsNone(d['observed_delta']); self.assertEqual(d['rejected_pairs'],2)
    def test_late_revision(self):
        self.insert(flow())
        original=self.snapshot()
        self.insert(flow(2,1))
        pinned=self.audit()
        self.assertEqual(pinned['window_summary_mismatches'],0)
        self.assertEqual(pinned['observations_in_windows'],1)
        self.assertEqual(pinned['observation_generation'],original['observation_generation'])
        updated=self.snapshot(T+101)
        revised=self.audit(T+101)
        self.assertEqual(revised['observations_in_windows'],2)
        self.assertEqual(revised['observation_generation'],updated['observation_generation'])
        self.assertNotEqual(updated['windows'][0]['observation_digest'],original['windows'][0]['observation_digest'])
    def test_fresh_snapshot_required(self):
        self.snapshot(); self.assertRaises(ValueError,self.audit,T+281)
    def test_blocked_snapshot(self):
        d=self.snapshot(); d['state']='BLOCKED'; self.snap.write_text(json.dumps(d)); self.assertRaises(ValueError,self.audit)
    def test_invalid_window(self):
        self.insert(flow()); d=self.snapshot(); d['windows'][0]['start']+=1; self.snap.write_text(json.dumps(d)); self.assertRaises(ValueError,self.audit)
    def test_readonly_and_no_creation(self):
        self.insert(flow()); self.snapshot(); before=self.db.execute('select count(*) from observations').fetchone(); self.audit(); self.assertEqual(before,self.db.execute('select count(*) from observations').fetchone()); missing=self.root/'missing.db'; self.assertRaises(sqlite3.Error,f.read_rows,missing,T,T+30); self.assertFalse(missing.exists())
    def test_rf_never_ready(self):
        self.insert(flow()); self.snapshot(); a=self.audit(); self.assertEqual(a['rf']['certified_count'],0); self.assertEqual(sum(x['status']=='CANDIDATE_ONLY' for x in a['rf']['ordered_features']),1); self.assertEqual(a['windows'][0]['rf_destination_port_candidate_records'],1); self.assertIsNone(a['windows'][0]['rf_model_input'])
    def test_limit(self):
        self.insert(flow(),flow(2)); self.snapshot();
        with patch.object(f,'MAX_ROWS',1): self.assertRaises(ValueError,self.audit)
    def test_late_index_count(self):
        r=flow(); r['index_time']=T+32; self.insert(r); self.snapshot(); self.assertEqual(self.audit()['windows'][0]['indexed_after_window_end'],1)

if __name__=='__main__': unittest.main()
