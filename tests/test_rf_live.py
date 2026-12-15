import csv
import io
import json
import time
from pathlib import Path
from contextlib import closing
import joblib
import pandas as pd
import pytest
from sklearn.ensemble import RandomForestClassifier
from demo_lab.sensors import rf_live as r

NAMES=r.feature_names()


def batch(tmp_path, rows=None, header=None):
    path=tmp_path/'batch.csv'
    with path.open('w', newline='', encoding='utf-8') as f:
        w=csv.writer(f); w.writerow(NAMES if header is None else header)
        w.writerows([[80,1]+[0]*76] if rows is None else rows)
    return path,r.digest(path.read_bytes())


@pytest.fixture
def model():
    return RandomForestClassifier(n_estimators=4, random_state=42).fit(pd.DataFrame([[80,1]+[0]*76,[80,2]+[1]*76],columns=NAMES),[0,1])


def test_contract():
    assert len(NAMES)==78 and 'Fwd Header Length.1' in NAMES


def test_csv_and_label(tmp_path):
    path,sha=batch(tmp_path,[[80,1]+[0]*76+[1]],NAMES+['Label'])
    assert r.read_batch(path,sha,NAMES)==(sha,[[80.,1.]+[0.]*76])


@pytest.mark.parametrize('case',['missing','reordered','extra','nan','inf','empty','overflow','port','duration','label','width','hash','empty_batch'])
def test_rejected(tmp_path,case):
    header=NAMES.copy();row=[80,1]+[0]*76
    if case=='missing':header.pop();row.pop()
    if case=='reordered':header[:2]=header[:2][::-1]
    if case=='extra':header+=['unexpected'];row+=[0]
    if case=='nan':row[2]='NaN'
    if case=='inf':row[2]='inf'
    if case=='empty':row[2]=''
    if case=='overflow':row[2]=1e40
    if case=='port':row[0]=65536
    if case=='duration':row[1]=-1
    if case=='label':header+=['Label'];row+=['ATTACK']
    if case=='width':row.pop()
    path,sha=batch(tmp_path,[] if case=='empty_batch' else [row],header)
    with pytest.raises(ValueError):r.read_batch(path,'0'*64 if case=='hash' else sha,NAMES)


def test_model_hash_before_load(tmp_path,monkeypatch):
    (tmp_path/'models').mkdir();(tmp_path/'models/random_forest.joblib').write_bytes(b'invalid')
    monkeypatch.setattr(joblib,'load',lambda *a:pytest.fail('must not load'))
    with pytest.raises(ValueError,match='hash'):r.load_model(tmp_path,NAMES)


def test_model_version_before_load(tmp_path,monkeypatch):
    (tmp_path/'models').mkdir();(tmp_path/'models/random_forest.joblib').write_bytes(b'invalid')
    monkeypatch.setattr(r,'MODEL_SHA',r.digest(b'invalid'));monkeypatch.setattr(r,'actual_versions',lambda:{})
    monkeypatch.setattr(joblib,'load',lambda *a:pytest.fail('must not load'))
    with pytest.raises(ValueError,match='versions'):r.load_model(tmp_path,NAMES)


def test_fixture_model_load_and_reject_order(tmp_path,monkeypatch,model):
    (tmp_path/'models').mkdir();path=tmp_path/'models/random_forest.joblib';joblib.dump(model,path)
    monkeypatch.setattr(r,'MODEL_SHA',r.digest(path.read_bytes()));monkeypatch.setattr(r,'actual_versions',lambda:r.VERSIONS)
    assert r.load_model(tmp_path,NAMES).n_features_in_==78
    with pytest.raises(ValueError,match='contract'):r.load_model(tmp_path,NAMES[::-1])


def test_persistent_batch_and_equal_rows(tmp_path,model):
    rows=[[80,1]+[0]*76]*2
    with closing(r.open_store(tmp_path/'db')) as c:
        n,ms=r.classify_batch(c,model,NAMES,'a'*64,rows);assert n==2 and ms>=0
        assert r.classify_batch(c,model,NAMES,'a'*64,rows)==(0,None)
        results=[json.loads(x[0]) for x in c.execute('SELECT result FROM rf_batch_scores ORDER BY row_number')]
        assert [x['row_number'] for x in results]==[1,2]
        assert all(not x['live_scoring_ready'] for x in results)
        assert results[0]['conditional_rf_score']==pytest.approx(model.predict_proba(pd.DataFrame(rows,columns=NAMES))[0,1])
    with closing(r.open_store(tmp_path/'db')) as c:assert r.classify_batch(c,model,NAMES,'a'*64,rows)==(0,None)


def test_no_batch_no_inference(tmp_path,monkeypatch):
    monkeypatch.setattr(r,'AUDIT',tmp_path/'missing.json')
    with closing(r.open_store(tmp_path/'db')) as c:
        out=r.summary(c,tmp_path,NAMES,object(),'VERIFIED_LOADED',None,None,None,False)
        assert out['new_scores']==0 and out['status']=='WAITING_COMPATIBLE_FLOW_EXPORT' and not out['rf_ready']


def test_audit_freshness(tmp_path):
    path=tmp_path/'audit.json';now=time.time()
    data={'schema_version':1,'scope':'LOCAL_BANK_FEATURE_DIAGNOSTIC_ONLY','state':'RUNNING','generated_utc':r.p.utc(now),
          'window_summary_mismatches':0,'rf_ready':False,'rf':{'certified_count':0,'ordered_features':[{'name':n,'status':'CANDIDATE_ONLY' if i==0 else 'UNAVAILABLE_FROM_NORMALIZED_SCHEMA'} for i,n in enumerate(NAMES)]}}
    path.write_text(json.dumps(data))
    assert r.audit(path,NAMES,now)['candidate_count']==1
    assert r.audit(path,NAMES,now+181)['candidate_count'] is None
