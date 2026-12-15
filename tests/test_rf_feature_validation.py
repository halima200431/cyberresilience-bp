import csv
import io
import json
from pathlib import Path
import pytest
from demo_lab.sensors import rf_feature_validation as v
from demo_lab.sensors import rf_bank_capture as c
from test_rf_network_features import normal
from dataclasses import replace
import numpy as np

NAMES=v.rf.feature_names()

def row(data=True):
    return list(map(float,c.candidate_features(normal() if data else [replace(p,payload=0) for p in normal()])))

def raw(rows,ending='\n'):
    s=io.StringIO(newline='');w=csv.writer(s,lineterminator=ending);w.writerow(NAMES);w.writerows(rows);return s.getvalue().encode()

def test_valid_data():
    assert v.row_audit(row(),NAMES)=={'issues':[],'data_bearing':True,'internal_consistency':True}

def test_empty_payload():
    assert v.row_audit(row(False),NAMES)=={'issues':[],'data_bearing':False,'internal_consistency':True}

@pytest.mark.parametrize('index,value',[(14,1),(15,1),(55,0),(2,0.5),(20,10000000),(44,9999),(68,0),(63,0),(69,0)])
def test_inconsistent(index,value):
    r=row();r[index]=float(value);assert not v.row_audit(r,NAMES)['internal_consistency']

@pytest.mark.parametrize('value',['nan','inf','-1',''])
def test_invalid_csv_value(value):
    r=row();r[1]=value
    with pytest.raises(ValueError):v.read_csv(raw([r]),NAMES)

def test_bad_header():
    with pytest.raises(ValueError):v.read_csv(raw([row()]).replace(b'Destination Port',b'Port',1),NAMES)

def test_compare_mixed():
    rs=[row(),row(False),row()];other=[r.copy() for r in rs];other[2][2]+=1
    a=v.compare(rs,other,NAMES)
    assert [x['eligible'] for x in a]==[True,False,False] and a[2]['mismatching_features']==[NAMES[2]]

def test_reference_length():
    with pytest.raises(ValueError):v.compare([row()],[],NAMES)

def test_audit_duplicate(tmp_path):
    for name in ('a','b'):(tmp_path/(name+'.candidate.csv')).write_bytes(raw([row(),row(False)]))
    a,counts=v.audit_exports(tmp_path,NAMES);assert counts=={'DATA_BEARING':1,'NO_TCP_PAYLOAD':1};assert a[1]['status']=='DUPLICATE_EXPORT'

def manifest(tmp_path, same=False):
    cpath=tmp_path/'a.candidate.csv';rpath=tmp_path/'reference.csv';rs=[row(),row(False)]
    cpath.write_bytes(raw(rs));rpath.write_bytes(raw(rs,'\n' if same else '\r\n'))
    m={'schema_version':1,'same_flows_same_order_attested':True,'reference_exporter_version':'TEST_ONLY','matching_evidence':'Synthetic unit-test fixture only','candidate_file':cpath.name,'candidate_sha256':v.rf.digest(cpath.read_bytes()),'reference_csv':rpath.name,'reference_sha256':v.rf.digest(rpath.read_bytes())}
    p=tmp_path/'manifest.json';p.write_text(json.dumps(m));return p,m

def test_reference_manifest(tmp_path):
    p,m=manifest(tmp_path);_,_,_,a,prov=v.reference_batch(p,tmp_path,NAMES);assert a[0]['eligible'] and not a[1]['eligible'];assert prov['matching_provenance']=='OPERATOR_ATTESTED_NOT_INDEPENDENTLY_VERIFIED'

def test_reference_same_bytes(tmp_path):
    p,m=manifest(tmp_path,True)
    with pytest.raises(ValueError,match='identical file'):v.reference_batch(p,tmp_path,NAMES)

@pytest.mark.parametrize('key,value',[('same_flows_same_order_attested',False),('reference_sha256','0'*64),('candidate_sha256','0'*64),('candidate_file','../a.candidate.csv')])
def test_bad_manifest(tmp_path,key,value):
    p,m=manifest(tmp_path);m[key]=value;p.write_text(json.dumps(m))
    with pytest.raises(ValueError):v.reference_batch(p,tmp_path,NAMES)

class Model:
    def predict(self,df):return np.zeros(len(df),dtype=int)
    def predict_proba(self,df):return np.array([[.9,.1]]*len(df))

def test_score_and_dedup(tmp_path):
    p,m=manifest(tmp_path);conn=v.open_store(tmp_path/'scores.sqlite3')
    a=v.cycle(conn,NAMES,Model(),'TEST_ONLY',None,tmp_path,p,True)
    assert a['new_scores']==1 and a['scores'][0]['predicted_label']=='BENIGN' and not a['live_scoring_ready']
    b=v.cycle(conn,NAMES,Model(),'TEST_ONLY',None,tmp_path,p,True);assert b['new_scores']==0 and b['history_score_count']==1
    conn.close()

def test_default_never_scores(tmp_path):
    p,m=manifest(tmp_path);conn=v.open_store(tmp_path/'scores.sqlite3')
    a=v.cycle(conn,NAMES,Model(),'TEST_ONLY',None,tmp_path,None,False);assert a['status']=='AUDIT_ONLY' and a['history_score_count']==0
    a=v.cycle(conn,NAMES,Model(),'TEST_ONLY',None,tmp_path,p,False);assert a['status']=='REFERENCE_COMPARED' and a['history_score_count']==0
    conn.close()

def test_missing_model_blocks(tmp_path):
    p,m=manifest(tmp_path);conn=v.open_store(tmp_path/'scores.sqlite3');a=v.cycle(conn,NAMES,None,'HASH_VERIFIED','dependency mismatch',tmp_path,p,True);assert a['status']=='BLOCKED_REFERENCE_OR_EXPERIMENT' and a['history_score_count']==0;conn.close()
