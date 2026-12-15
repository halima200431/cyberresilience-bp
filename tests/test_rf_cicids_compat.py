import csv
import io
import sqlite3
import pytest
from demo_lab.sensors import rf_cicids_compat as c

@pytest.fixture
def sample():
    raw=c.lab.synthetic_trace(); names=c.rf.feature_names(); vals,identity=c.lab.candidate(raw,'192.0.2.2')
    row={c.ALIASES.get(k,k):str(v) for k,v in zip(names,vals) if k!=c.DUP}
    row.update({c.ALIASES.get(k,k):v for k,v in identity.items()}); row['Dst Port']='8080'
    row.update({'Flow ID':'synthetic','Timestamp':'fixture','Label':'NeedManualLabel'})
    return raw,names,row

def encode(row):
    f=io.StringIO();w=csv.DictWriter(f,fieldnames=list(row));w.writeheader();w.writerow(row);return f.getvalue().encode()

def evaluate(s):
    raw,names,row=s;return c.evaluate(raw,encode(row),names,c.VERSION,c.rf.digest(raw))

def test_mapping(sample):
    report,vals=evaluate(sample);names=sample[1]
    assert len(vals)==78 and vals[names.index(c.DUP)]==vals[names.index('Fwd Header Length')]
    assert report['matched_features']==77 and report['missing_original_features']==[c.DUP]

def test_numeric_difference_preserved(sample):
    sample[2]['Flow Duration']='80000';report,vals=evaluate(sample)
    assert report['different_features']==1 and vals[1]==80000

@pytest.mark.parametrize('column,value',[('Src IP','192.0.2.3'),('Dst Port','80'),('Protocol','17'),('Flow Duration','nan'),('Flow Duration','-1'),('Flow Duration','')])
def test_invalid(sample,column,value):
    sample[2][column]=value
    with pytest.raises(ValueError):evaluate(sample)

def test_missing(sample):
    del sample[2]['Active Mean']
    with pytest.raises(ValueError):evaluate(sample)

def test_unknown(sample):
    sample[2]['Extra']='1'
    with pytest.raises(ValueError):evaluate(sample)

def test_version(sample):
    raw,names,row=sample
    with pytest.raises(ValueError):c.evaluate(raw,encode(row),names,'unknown',c.rf.digest(raw))

def test_pcap_sha(sample):
    raw,names,row=sample
    with pytest.raises(ValueError):c.evaluate(raw,encode(row),names,c.VERSION,'0'*64)

def test_no_payload(sample):
    sample[2]['Total Length of Fwd Packet']='0';sample[2]['Total Length of Bwd Packet']='0'
    with pytest.raises(ValueError):evaluate(sample)

def test_smoke_idempotent(sample):
    import numpy as np
    class Model:
        def predict(self,x): assert list(x.columns)==sample[1];return np.array([0])
        def predict_proba(self,x): return np.array([[.9,.1]])
    report,vals=evaluate(sample)
    with sqlite3.connect(':memory:') as conn:
        n,r=c.smoke(conn,Model(),sample[1],vals,report); assert n==1 and r['predicted_label']=='BENIGN' and r['live_scoring_ready'] is False
        assert c.smoke(conn,Model(),sample[1],vals,report)==(0,r)
