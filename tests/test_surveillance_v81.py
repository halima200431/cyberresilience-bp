import copy
import json
import sqlite3
from pathlib import Path
from unittest.mock import patch
import joblib
import pandas as pd
import pytest
from fastapi.testclient import TestClient
from sklearn.ensemble import RandomForestClassifier
from jsonschema import ValidationError, Draft202012Validator
from api.main import create_app
from api.schemas import FEATURES, ROOT
from api.proactive_contract import THRESHOLD, VALIDATOR, validate_surveillance
from ai.proactive_v81.adapt_v81 import adapt, convert

AUTH={'Authorization':'Bearer test-only-token'}
URL='/api/v1/surveillance'


def record(score=.9,t=1643155260,priority=1):
    return {'time':t,'sourcetype':'resilix:v81:score','event':dict(version='8.1',scenario='wheeler',window_end=t,score=score,threshold=THRESHOLD,hold_seconds=120,mode='ai',raw_priority=int(score>THRESHOLD),ai_priority=priority,rule=0,priority=priority,action_mode='human_review',replay=True)}


def payload(**kwargs):
    return adapt(record(**kwargs),'replay-test','SVC-PORTAL-DEMO')


@pytest.fixture(scope='module')
def model(tmp_path_factory):
    p=tmp_path_factory.mktemp('rf145')/'rf.joblib'
    joblib.dump(RandomForestClassifier(n_estimators=5,random_state=1).fit(pd.DataFrame([[0]*78,[1]*78],columns=FEATURES),[0,1]),p)
    return p


@pytest.fixture
def client(tmp_path,model,monkeypatch):
    monkeypatch.setenv('SIMULATION_MODE','true');monkeypatch.setenv('SPLUNK_ENABLED','false')
    db=tmp_path/'database.sqlite';catalog=tmp_path/'services.csv';catalog.write_text('service_id\nSVC-PORTAL-DEMO\n')
    with TestClient(create_app(model_path=model,db_path=db,catalog_path=catalog,token='test-only-token')) as c: yield c,db


def test_schema_and_id():
    Draft202012Validator.check_schema(VALIDATOR.schema)
    p=payload();assert p==payload();assert p['score_id']==p['event_id']==p['correlation_id'];assert p['qualification_status']=='pending_review';assert 'attack_score' not in p and 'severity' not in p
    assert adapt(record(),'other','SVC-PORTAL-DEMO')['score_id']!=p['score_id']
    assert payload(t=1643155290)['score_id']!=p['score_id']


def test_hold_and_no_priority():
    assert payload(score=.1)['qualification_status']=='pending_review'
    assert payload(score=THRESHOLD,priority=0)['raw_priority'] is False
    assert payload(score=.1,priority=0)['qualification_status']=='not_required'


@pytest.mark.parametrize('field,value',[('score',1.1),('score',float('nan')),('threshold',.5),('raw_priority',False),('priority',False),('simulation',False),('window_start','2022-01-01T00:00:00Z'),('decision_timestamp','2022-01-01T00:00:00Z'),('event_id','v81-'+'0'*64),('qualification_status','confirmed'),('severity','critical')])
def test_invalid(field,value):
    p={**payload(),field:value}
    with pytest.raises((ValueError,ValidationError)):validate_surveillance(p)


def test_bad_input_and_duplicate(tmp_path):
    r=record();r['event']['label']=1
    with pytest.raises(ValueError):adapt(r,'replay-test','SVC-PORTAL-DEMO')
    src=tmp_path/'in.jsonl';dst=tmp_path/'out.jsonl';src.write_text((json.dumps(record())+'\n')*2)
    with pytest.raises(ValueError):convert(src,dst,'run','SVC-PORTAL-DEMO')
    assert not dst.exists()


def test_api_storage_replay_no_side_effect(client):
    c,db=client;p=payload()
    with patch('api.main.publish_alert_to_splunk') as hec:
        a=c.post(URL,json=p,headers=AUTH);assert a.status_code==201,a.text
        b=c.post(URL,json=p,headers=AUTH);assert b.status_code==200 and a.json()==b.json()
        q={**p,'score':.95};assert c.post(URL,json=q,headers=AUTH).status_code==409
        assert c.get(URL,headers=AUTH,params={'run_id':'replay-test','priority':'true'}).json()==[a.json()]
        assert c.get(URL,headers=AUTH,params={'priority':'false'}).json()==[]
        assert c.get('/api/v1/alerts',headers=AUTH).json()==[]
        hec.assert_not_called()
    with sqlite3.connect(db) as conn:
        assert conn.execute('select count(*) from surveillance_v81').fetchone()[0]==1
        assert conn.execute('select count(*) from detections').fetchone()[0]==0


def test_api_errors(client):
    c,_=client;p=payload();assert c.post(URL,json=p).status_code==401;assert c.get(URL).status_code==401
    assert c.post(URL,json={**p,'priority':False},headers=AUTH).status_code==422
    assert c.post(URL,json={**p,'service_id':'SVC-TRANSFER-DEMO'},headers=AUTH).status_code==404
    assert c.get(URL,headers=AUTH,params={'limit':1001}).status_code==422


def test_api_pagination(client):
    c,_=client
    for t in (1643155260,1643155290):assert c.post(URL,json=payload(t=t),headers=AUTH).status_code==201
    assert len(c.get(URL,headers=AUTH,params={'limit':1,'offset':1}).json())==1
    assert c.get(URL,headers=AUTH,params={'limit':1,'offset':2}).json()==[]
