"""Unit tests: synthetic metadata in memory, no live capture or transmitted packets."""
import json
import math
import struct
import time
import numpy as np
import pytest
from demo_lab.sensors import rf_bank_live_experiment as x
from demo_lab.sensors import rf_bank_capture_v2 as m
from api import live_soc as api
from test_rf_network_features import normal, frame, NAMES


def wire(**kw):
    f,n=frame(src=x.LOOP,dst=x.LOOP,**kw)
    return b'\x02\0\0\0'+f[14:], n-10

@pytest.mark.parametrize('rev',[False,True])
def test_loopback_direction_and_observed_length(rev):
    f,n=wire(sport=8080 if rev else 43000,dport=43000 if rev else 8080,payload=100)
    p=x.decode_loop(f,n,0,1000)
    assert p.forward is not rev and p.payload==100 and p.client==(x.LOOP,43000)

def test_non_bank_ignored():
    f,n=wire(dport=443); assert x.decode_loop(f,n,0,1000) is None

def test_non_loopback_ignored():
    f,n=frame();assert x.decode_loop(b'\x02\0\0\0'+f[14:],n-10,0,1000) is None

def test_oversize_quarantine():
    f,n=wire(payload=2000)
    with pytest.raises(m.OversizeTarget):x.decode_loop(f,n,0,1000)

@pytest.mark.parametrize('link,length',[(1,144),(0,20)])
def test_malformed_rejected(link,length):
    f,n=wire()
    with pytest.raises(ValueError):x.decode_loop(f,length,link,1000)

class Model:
    def predict(self,frame):
        assert list(frame.columns)==NAMES
        return np.zeros(len(frame),dtype=int)
    def predict_proba(self,frame):return np.tile([.97,.03],(len(frame),1))

def capture(rows):
    t=time.time();return {'started_epoch':t-30,'ended_epoch':t,'frames':8,'drops':0,'counts':{'completed_FIN':len(rows),'quarantined_tuples':0},'issues':{},'rows':rows}

def test_score_observed_metadata_fixture():
    r=x.score_batch(capture([m.candidate_features(normal())]),Model(),NAMES)
    assert r['status']=='BANK_EXPERIMENT_SCORED' and r['scores']==[{'label':'BENIGN','score':.03}]
    assert not r['live_scoring_ready'] and not r['rf_ready'] and not r['model_input_authorized'] and r['certified_features']==0
    assert r['origin']==x.ORIGIN

def test_integer_ratio_without_mutating_capture():
    row=m.candidate_features(normal())
    before=list(row)
    class Check(Model):
        def predict(self,frame):
            assert frame['Down/Up Ratio'].iloc[0]==before[3]//before[2]
            return super().predict(frame)
    r=x.score_batch(capture([row]),Check(),NAMES)
    assert row==before and r['experimental_contract']=='E0_BANK_INTEGER_RATIO_V2'

def test_no_payload_never_scores():
    row=m.candidate_features(normal());row[4]=row[5]=0
    r=x.score_batch(capture([row]),None,NAMES);assert r['status']=='NO_DATA_BEARING_FLOWS' and not r['scores']

@pytest.mark.parametrize('extra',[{'drops':1},{'drops':None},{'issues':{'bad':1}}])
def test_bad_capture_never_scores(extra):
    o=capture([m.candidate_features(normal())]);o.update(extra)
    r=x.score_batch(o,None,NAMES);assert r['status']=='CAPTURE_QUALITY_BLOCKED' and not r['scores']

def test_nonfinite_rejected():
    row=m.candidate_features(normal());row[4]=float('nan')
    with pytest.raises(ValueError):x.score_batch(capture([row]),None,NAMES)

def test_count_mismatch_rejected():
    o=capture([m.candidate_features(normal())]);o['counts']['completed_FIN']=0
    with pytest.raises(ValueError):x.score_batch(o,None,NAMES)

def report_path(root,r):
    f=root/'rf_bank_live_experiment/latest.json';f.parent.mkdir(parents=True,exist_ok=True);f.write_text(json.dumps(r))

def test_api_fresh_bank_distinct_from_offline(tmp_path):
    r=x.score_batch(capture([m.candidate_features(normal())]),Model(),NAMES);report_path(tmp_path,r)
    d=api.snapshot(tmp_path,time.time());assert d['rf']['bank_experiment']['scores']==r['scores'] and d['rf']['smoke_scores']==[]
    assert not d['rf_ready'] and not d['live_scoring_ready']

@pytest.mark.parametrize('change',[{'origin':'SYNTHETIC_FIXTURE_NOT_BANK_TRAFFIC'},{'scope':'other'},{'live_scoring_ready':True},{'model_sha256':'x'},{'certified_features':78},{'drops':1},{'scored_flows':2}])
def test_api_rejects_invalid_report(tmp_path,change):
    r=x.score_batch(capture([m.candidate_features(normal())]),Model(),NAMES);r.update(change);report_path(tmp_path,r)
    assert api.snapshot(tmp_path,time.time())['rf']['bank_experiment']['scores']==[]

def test_archive_is_separate_and_validated(tmp_path,monkeypatch):
    r=x.score_batch(capture([m.candidate_features(normal())]),Model(),NAMES)
    folder=tmp_path/'rf_bank_live_experiment'
    folder.mkdir()
    monkeypatch.setattr(x,'STATE',folder)
    x.store(r)
    x.store(dict(r,batch_id='invalid',scope='synthetic'))
    d=api.snapshot(tmp_path,time.time()+200)
    assert not d['rf']['bank_experiment']['scores']
    assert len(d['rf_experimental_archive'])==1
    assert d['rf_experimental_archive'][0]['scores']==r['scores']
    assert d['rf_experimental_archive'][0]['capture_start_utc']==r['capture_start_utc']

def test_api_stale_scores_hidden(tmp_path):
    r=x.score_batch(capture([m.candidate_features(normal())]),Model(),NAMES);report_path(tmp_path,r)
    d=api.snapshot(tmp_path,time.time()+91);assert d['health']['rf_bank']['availability']=='STALE' and not d['rf']['bank_experiment']['scores']
