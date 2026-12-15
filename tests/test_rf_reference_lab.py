import csv
import io
import sqlite3
import struct
import pytest
from demo_lab.sensors import rf_reference_lab as lab, rf_live as rf

N=rf.feature_names()
RAW=lab.synthetic_trace()

def ref_bytes(row,identity,extra=True):
    fields=list(identity) if extra else []
    fields=[x for x in fields if x not in N]
    b=io.StringIO(newline='');w=csv.writer(b);w.writerow(fields+N);w.writerow([identity[x] for x in fields]+row);return b.getvalue().encode()

def test_fixture_deterministic():
    assert RAW==lab.synthetic_trace()
    assert len(list(lab.frames(RAW)))==10

def test_candidate_payload():
    row,id_=lab.candidate(RAW,'192.0.2.2')
    assert len(row)==78 and row[4:6]==[11,12] and row[0]==8080
    assert row[2]+row[3]==10 and row[1]==90000
    assert id_['Source Port']=='40001'

def test_no_reference():
    r,_=lab.compare_run(RAW,'192.0.2.2',N)
    assert r['status']=='WAITING_INDEPENDENT_REFERENCE' and r['data_bearing']

@pytest.mark.parametrize('raw',[b'',RAW[:-1],b'xxxx'+RAW[4:],RAW[:24]])
def test_invalid_pcap(raw):
    with pytest.raises(ValueError):list(lab.frames(raw))

def test_reject_wrong_bank():
    with pytest.raises(ValueError):lab.candidate(RAW,'192.0.2.3')

def test_reject_second_flow_or_extra_packets():
    with pytest.raises(ValueError):lab.candidate(RAW+RAW[24:],'192.0.2.2')

def test_reference_structure_fixture_only():
    row,ident=lab.candidate(RAW,'192.0.2.2')
    # Test double for parser only; NOT an independently exported reference.
    ref=ref_bytes(row,ident)
    r,_=lab.compare_run(RAW,'192.0.2.2',N,ref)
    assert r['comparison']['matching_features']==78 and r['comparison']['eligible']

def test_reference_difference():
    row,ident=lab.candidate(RAW,'192.0.2.2');row[1]+=1
    r,_=lab.compare_run(RAW,'192.0.2.2',N,ref_bytes(row,ident))
    assert r['status']=='REFERENCE_DIFFERENCES' and not r['comparison']['eligible']

def test_reference_wrong_tuple():
    row,ident=lab.candidate(RAW,'192.0.2.2');ident['Source Port']='40002'
    with pytest.raises(ValueError,match='tuple'):lab.reference(ref_bytes(row,ident),N,lab.candidate(RAW,'192.0.2.2')[1])

def test_reference_missing_feature():
    row,ident=lab.candidate(RAW,'192.0.2.2');ref=ref_bytes(row,ident).replace(b'Fwd Header Length.1',b'Other')
    with pytest.raises(ValueError,match='missing'):lab.reference(ref,N,ident)

def test_reference_missing_identity():
    row,ident=lab.candidate(RAW,'192.0.2.2')
    with pytest.raises(ValueError,match='tuple'):lab.reference(ref_bytes(row,ident,False),N,ident)

def test_reference_duplicate_header():
    row,ident=lab.candidate(RAW,'192.0.2.2');ref=ref_bytes(row,ident).replace(b'Fwd Header Length.1',b'Fwd Header Length')
    assert lab.reference(ref,N,ident)==row

def test_reference_multirow():
    row,ident=lab.candidate(RAW,'192.0.2.2');ref=ref_bytes(row,ident)
    with pytest.raises(ValueError,match='exactly one'):lab.reference(ref+ref.splitlines(keepends=True)[1],N,ident)

def test_capture_diagnostics(tmp_path):
    p=tmp_path/'none.json';assert not lab.capture_summary(p)['qualified_live_capture_point']

def test_score_gate():
    with sqlite3.connect(':memory:') as db:
        assert lab.score(db,None,N,[],{'status':'REFERENCE_DIFFERENCES'})==0

def test_score_and_deduplicate():
    import numpy as np
    class TestModel:
        def predict(self,x):return np.array([0])
        def predict_proba(self,x):return np.array([[.9,.1]])
    row,ident=lab.candidate(RAW,'192.0.2.2');r,_=lab.compare_run(RAW,'192.0.2.2',N,ref_bytes(row,ident));r.update(origin='SYNTHETIC_TEST',reference_version='TEST_DOUBLE')
    with sqlite3.connect(':memory:') as db:
        assert lab.score(db,TestModel(),N,row,r)==1
        assert r['score']['predicted_label']=='BENIGN' and not r['score']['live_scoring_ready']
        assert lab.score(db,TestModel(),N,row,r)==0
        assert db.execute('select count(*) from scores').fetchone()[0]==1
