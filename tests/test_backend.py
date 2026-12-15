import copy
import json
import sqlite3
from pathlib import Path
import joblib
import pandas as pd
import pytest
from fastapi.testclient import TestClient
from sklearn.ensemble import RandomForestClassifier
from api.main import create_app
from api.schemas import FEATURES, validator, ROOT

TOKEN='test-only-token'
AUTH={'Authorization':f'Bearer {TOKEN}'}

@pytest.fixture(scope='module')
def trained(tmp_path_factory):
    p=tmp_path_factory.mktemp('rf')/'model.joblib'
    x=pd.DataFrame([[0]*78,[1]*78,[99]*78,[100]*78],columns=FEATURES)
    m=RandomForestClassifier(n_estimators=20,random_state=42).fit(x,[0,0,1,1]);joblib.dump(m,p)
    return p

@pytest.fixture
def backend(tmp_path,trained,monkeypatch):
    monkeypatch.setenv('SIMULATION_MODE','true')
    catalog=tmp_path/'services.csv';catalog.write_text('service_id\nSVC-PORTAL-DEMO\n')
    db=tmp_path/'test.sqlite3';app=create_app(model_path=trained,db_path=db,catalog_path=catalog,token=TOKEN)
    with TestClient(app) as client: yield client,db


def payload(value=100):
    return {'schema_version':'1.0','event_id':'EVT-TEST','service_id':'SVC-PORTAL-DEMO','severity':'critical','attack_type':'DDoS','attack_type_source':'simulation_context','timestamp':'2026-12-03T10:30:00Z','simulation':True,'features':{name:value for name in reversed(FEATURES)}}


def test_health_docs(backend):
    c,_=backend
    assert c.get('/health').json()=={'status':'ok'}
    assert c.get('/docs').status_code==200
    assert '/api/v1/detections' in c.get('/openapi.json').json()['paths']

@pytest.mark.parametrize('value,label',[(0,'BENIGN'),(100,'ATTACK')])
def test_prediction_and_storage(backend,value,label):
    c,db=backend;p=payload(value);r=c.post('/api/v1/detections',json=p,headers=AUTH)
    assert r.status_code==201,r.text
    out=r.json();validator('detection').validate(out);assert out['predicted_label']==label
    assert out['attack_score']==pytest.approx(c.app.state.predictor.model.predict_proba(pd.DataFrame([[value]*78],columns=FEATURES))[0,1])
    alerts=c.get('/api/v1/alerts',headers=AUTH).json()
    if label=='ATTACK':
        validator('alert').validate(out['alert']);assert alerts==[out['alert']]
        assert c.get('/api/v1/alerts/'+out['alert']['alert_id'],headers=AUTH).json()==out['alert']
    else: assert out['alert'] is None and alerts==[]
    with sqlite3.connect(db) as conn:
        assert json.loads(conn.execute('SELECT result_json FROM detections').fetchone()[0])==out
        assert conn.execute('SELECT count(*) FROM alerts').fetchone()[0]==len(alerts)
    replay=c.post('/api/v1/detections',json=p,headers=AUTH);assert replay.status_code==200 and replay.json()==out
    p['severity']='low';r=c.post('/api/v1/detections',json=p,headers=AUTH);assert r.status_code==409;validator('error').validate(r.json())

@pytest.mark.parametrize('case',['missing','extra','string','bool','null','overflow','bad_time','simulation','unknown_type','extra_field','missing_service'])
def test_invalid(backend,case):
    c,db=backend;p=payload(); key=FEATURES[0]
    if case=='missing': del p['features'][key]
    elif case=='extra':p['features']['unexpected']=1
    elif case=='string':p['features'][key]='1'
    elif case=='bool':p['features'][key]=True
    elif case=='null':p['features'][key]=None
    elif case=='overflow':p['features'][key]=1e100
    elif case=='bad_time':p['timestamp']='2026-02-30T00:00:00Z'
    elif case=='simulation':p['simulation']=False
    elif case=='unknown_type':p['attack_type_source']='unknown'
    elif case=='extra_field':p['Label']=1
    elif case=='missing_service':p['service_id']='SVC-TRANSFER-DEMO'
    r=c.post('/api/v1/detections',json=p,headers=AUTH);assert r.status_code==(404 if case=='missing_service' else 422),r.text;validator('error').validate(r.json())
    with sqlite3.connect(db) as conn:assert conn.execute('SELECT count(*) FROM detections').fetchone()[0]==0

@pytest.mark.parametrize('headers',[{}, {'Authorization':'Bearer wrong'}])
def test_auth(backend,headers):
    c,_=backend;r=c.post('/api/v1/detections',json=payload(),headers=headers);assert r.status_code==401;validator('error').validate(r.json());assert c.get('/api/v1/alerts',headers=headers).status_code==401

def test_bad_json(backend):
    c,_=backend;r=c.post('/api/v1/detections',content='{',headers={**AUTH,'Content-Type':'application/json'});assert r.status_code==400;validator('error').validate(r.json())

def test_external_alert(backend):
    c,_=backend;a=json.loads((ROOT/'docs/contracts/examples/golden-path.json').read_text(encoding='utf-8-sig'))['alert'];a['detector']='lstm';r=c.post('/api/v1/alerts',json=a,headers=AUTH);assert r.status_code==201,r.text;assert r.json()==a
    assert c.post('/api/v1/alerts',json=a,headers=AUTH).status_code==200
    assert c.post('/api/v1/alerts',json={**a,'event_id':'other'},headers=AUTH).status_code==409
    assert c.post('/api/v1/alerts',json={**a,'severity':'low'},headers=AUTH).status_code==409
    assert c.get('/api/v1/alerts/missing',headers=AUTH).status_code==404

def test_persistence_across_restart(tmp_path,trained):
    catalog=tmp_path/'services.csv';catalog.write_text('service_id\nSVC-PORTAL-DEMO\n');opts=dict(model_path=trained,db_path=tmp_path/'data.sqlite3',catalog_path=catalog,token=TOKEN)
    with TestClient(create_app(**opts)) as c: out=c.post('/api/v1/detections',json=payload(),headers=AUTH).json()
    with TestClient(create_app(**opts)) as c: assert c.get('/api/v1/alerts',headers=AUTH).json()==[out['alert']]

def test_local_e0_if_available(tmp_path,monkeypatch):
    path=ROOT/'models/random_forest.joblib';test=ROOT/'data/processed/test.csv'
    if not test.exists():
        test=ROOT.parent/'cyberresilience-bp/data/processed/test.csv'
    if not path.exists() or not test.exists():pytest.skip('Local E0 model/test.csv not versioned')
    monkeypatch.setenv('SIMULATION_MODE','true')
    m=joblib.load(path);x=pd.read_csv(test).loc[:,list(FEATURES)];pred=m.predict(x)
    with TestClient(create_app(model_path=path,db_path=tmp_path/'actual.sqlite3',token=TOKEN)) as c:
        for label in (0,1):
            idx=next(i for i,v in enumerate(pred) if v==label);row=x.iloc[[idx]];p=payload();p['event_id']=f'E0-{label}';p['features']={k:float(v) for k,v in row.iloc[0].items()};r=c.post('/api/v1/detections',json=p,headers=AUTH);assert r.status_code==201,r.text;out=r.json();assert out['predicted_label']==('ATTACK' if label else 'BENIGN');assert out['attack_score']==pytest.approx(m.predict_proba(row)[0,1]);validator('detection').validate(out)
        assert len(c.get('/api/v1/alerts',headers=AUTH).json())==1


def test_reject_wrong_feature_order(tmp_path,trained):
    from api.prediction import Predictor
    model=joblib.load(trained); model.feature_names_in_=model.feature_names_in_[::-1]
    path=tmp_path/'wrong.joblib';joblib.dump(model,path)
    with pytest.raises(ValueError,match='feature names/order'):Predictor(path)

def test_reject_nonfinite(backend):
    c,_=backend;p=payload();p['features'][FEATURES[0]]=float('nan')
    r=c.post('/api/v1/detections',content=json.dumps(p),headers={**AUTH,'Content-Type':'application/json'});assert r.status_code in (400,422);validator('error').validate(r.json())
