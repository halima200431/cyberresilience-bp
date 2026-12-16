import json
import time
from collections import Counter
from pathlib import Path
from unittest.mock import patch
import pytest
from demo_lab.sensors import forward_native_splunk as m
from demo_lab.scripts.collection_guard import Receipts
from splunk.publish_v81 import SplunkError

T=1797273768

def test_suricata_stats():
    obj={'timestamp':T,'event_type':'stats','stats':{'capture':{'kernel_packets':449,'kernel_drops':0},'decoder':{'pkts':449}}}
    e=m.suricata(obj)
    assert e['time']==T and e['event']['kernel_packets']==449
    assert e['event']['quality']=='CUMULATIVE_COUNTERS'
    assert e['event']['live_scoring_ready'] is False

def test_suricata_metadata_only():
    obj={'timestamp':T,'event_type':'alert','alert':{'signature':'SURICATA TCPv4 invalid checksum','signature_id':1},'payload':'SECRET','http':{'url':'SECRET'}}
    e=m.suricata(obj)
    assert e['event']['quality']=='CAPTURE_QUALITY'
    assert 'SECRET' not in json.dumps(e)
    assert e==m.suricata(dict(reversed(list(obj.items()))))

def test_wazuh_time_and_relay():
    obj={'timestamp':T+1,'data':{'timestamp':T},'rule':{'description':'Suricata: Alert - checksum','level':3},'full_log':'SECRET'}
    e=m.wazuh(obj)
    assert e['time']==T and e['event']['relayed_suricata'] is True
    assert 'SECRET' not in json.dumps(e)
    del obj['data']; assert m.wazuh(obj)['event']['time_basis']=='manager_time_only'

@pytest.mark.parametrize('training,expected',[(True,'TRAINING'),(False,'UNQUALIFIED_SIGNAL'),(None,'UNKNOWN_MODE')])
def test_aminer_mode(training,expected):
    obj={'AnalysisComponent':{'AnalysisComponentName':'Detector3','TrainingMode':training},'LogData':{'DetectionTimestamp':T,'RawLogData':['SECRET']}}
    e=m.aminer(obj)
    assert e['event']['quality']==expected and 'SECRET' not in json.dumps(e)

def test_aminer_multiline():
    obj={'AnalysisComponent':{'AnalysisComponentName':'Detector3','TrainingMode':True},'LogData':{'DetectionTimestamp':T}}
    issues=Counter()
    rows=list(m.aminer_records('startup\n'+json.dumps(obj,indent=2)+'\n{broken\n'+json.dumps(obj)+'\n',issues))
    assert len(rows)==2 and issues['unparsed_json']==1

def test_tstat_native_end_and_partial():
    h='#00#c_ip:1 s_ip:2 s_port:3 first:4 last:5\n'
    r='172.23.0.1 172.23.0.2 8080 1797273767000 1797273768000\n'
    issues=Counter(); rows=list(m.tstat_lines(h+r+'partial','tcp_complete.csv',issues))
    assert len(rows)==1 and rows[0]['time']==T and issues['partial_line']==1

def test_missing_header():
    issues=Counter(); assert list(m.tstat_lines('a b c\n','tcp_complete.csv',issues))==[]
    assert issues['no_header']==1

def test_receipts_persist_and_duplicate(tmp_path):
    now=time.time(); item=m.pack('suricata','stats',now,{},['test']); sent=[]
    def snap(runtime,source,issues,aminer_since=None):
        if source=='suricata': yield item; yield item
    with patch.object(m,'snapshot',snap):
        with Receipts(tmp_path/'r.db') as rec:
            result=m.run_cycle(tmp_path,now-1,rec,lambda b: sent.extend(b))
            assert result['suricata']['counts']['hec_accepted']==1
            assert result['suricata']['counts']['duplicate_skipped']==1
        with Receipts(tmp_path/'r.db') as rec:
            result=m.run_cycle(tmp_path,now-1,rec,lambda b: sent.extend(b))
            assert result['suricata']['counts']['duplicate_skipped']==2
    assert len(sent)==1

def test_uncertain_delivery_stops(tmp_path):
    now=time.time(); item=m.pack('suricata','stats',now,{},['test']); attempts=[]
    def snap(runtime,source,issues,aminer_since=None):
        if source=='suricata': yield item
    def send(batch): attempts.append(1); raise SplunkError('uncertain')
    with patch.object(m,'snapshot',snap), Receipts(tmp_path/'r.db') as rec:
        with pytest.raises(SplunkError): m.run_cycle(tmp_path,now-1,rec,send)
        assert rec.unresolved()==1 and attempts==[1]

def test_dry_run_does_not_publish(tmp_path):
    now=time.time(); item=m.pack('suricata','stats',now,{},['test'])
    with patch.object(m,'snapshot',lambda r,s,i,aminer_since=None:iter([item]) if s=='suricata' else iter([])):
        result=m.run_cycle(tmp_path,now-1)
    assert result['suricata']['counts']['in_period']==1
    assert not list(tmp_path.iterdir())

def test_source_missing_reported(tmp_path):
    with patch.object(m,'docker_text',side_effect=RuntimeError('missing')), patch.object(m,'wazuh_snapshot',side_effect=RuntimeError('missing')):
        r=m.run_cycle(tmp_path,0)
    assert r['suricata']['issues']['source_read_error_FileNotFoundError']==1
    assert r['wazuh']['issues']['source_read_error_RuntimeError']==1

def test_local_tls_only(monkeypatch):
    monkeypatch.setenv('SPLUNK_HEC_URL','https://example.org:8088/services/collector/event')
    monkeypatch.setenv('SPLUNK_HEC_CERT_SHA256','a'*64)
    with pytest.raises(ValueError): m.check_local_hec()
    monkeypatch.setenv('SPLUNK_HEC_URL','https://127.0.0.1:8088/services/collector/event')
    m.check_local_hec()
