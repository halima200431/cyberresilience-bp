"""RESILIXAI-126: qualified SOC intake, GRC, OPA and US-09 projection."""
import json
import os
from pathlib import Path

import httpx
import joblib
import pandas as pd
import pytest
from fastapi.testclient import TestClient
from sklearn.ensemble import RandomForestClassifier

from api.main import create_app
from api.opa_client import OPAClient
from api.proactive_contract import THRESHOLD, score_id, utc
from api.schemas import FEATURES, ROOT, validator
from grc.risk_engine import evaluate_risk

AUTH = {'Authorization': 'Bearer test-only-token'}
URL = '/api/v1/grc/incidents/evaluate'
GOLDEN = json.loads((ROOT/'docs/contracts/examples/golden-path.json').read_text(encoding='utf-8-sig'))

@pytest.fixture(scope='module')
def model(tmp_path_factory):
    p = tmp_path_factory.mktemp('socgrc')/'rf.joblib'
    x = pd.DataFrame([[0]*78,[1]*78], columns=FEATURES)
    joblib.dump(RandomForestClassifier(n_estimators=3, random_state=42).fit(x,[0,1]), p)
    return p

@pytest.fixture
def client(tmp_path, model, monkeypatch):
    monkeypatch.setenv('SIMULATION_MODE','true')
    monkeypatch.setenv('SPLUNK_ENABLED','false')
    with TestClient(create_app(model_path=model,db_path=tmp_path/'db.sqlite',token='test-only-token')) as c:
        yield c


def mock_opa(client, mode='ok'):
    calls = []
    def handle(request):
        data = json.loads(request.content)['input']; calls.append(data)
        if mode == 'down':
            raise httpx.ConnectError('offline', request=request)
        result = dict(GOLDEN['expected_opa_decision'])
        result.update({k:data[k] for k in ('incident_id','risk_id','service_id','attack_type','simulation')})
        classification, action = {'low':('normal','continue_monitoring'), 'medium':('high','request_analyst_review'), 'high':('high','request_analyst_review'), 'critical':('critical','request_crisis_review')}[data['severity']]
        result.update(source_severity=data['severity'], classification=classification, recommended_action=action, escalation_required=classification=='critical')
        if mode == 'unsafe': result['execution_allowed']=True
        if mode == 'mismatch': result['risk_id']='RISK-999'
        return httpx.Response(200,json={'result':result})
    client.app.state.opa_client=OPAClient(transport=httpx.MockTransport(handle))
    return calls


def v81(priority=True):
    t=1643155260; identifier=score_id('test-run','demo-web',t)
    return dict(schema_version='1.0',event_kind='surveillance_score',event_id=identifier,score_id=identifier,correlation_id=identifier,run_id='test-run',scenario='demo-web',detector='gradient_boosting',model_version='8.1',service_id='SVC-PORTAL-DEMO',window_start=utc(t-30),window_end=utc(t),decision_timestamp=utc(t),score=.9 if priority else .1,threshold=THRESHOLD,hold_seconds=120,raw_priority=priority,priority=priority,rule=False,qualification_status='pending_review' if priority else 'not_required',action_mode='human_review',simulation=True,replay=True,test_only=True)


def web_alert(score, severity='high'):
    return dict(schema_version='1.0',event_id=score['event_id'],alert_id='ALT-WEB-TEST',detector='gradient_boosting',model_version='8.1',predicted_label='ATTACK',attack_score=score['score'],severity=severity,service_id=score['service_id'],attack_type='WEB Reconnaissance',attack_type_source='soc_qualification',timestamp=score['decision_timestamp'],simulation=True)


def store(client, alert):
    r=client.post('/api/v1/alerts',json=alert,headers=AUTH); assert r.status_code==201,r.text


def evaluate(client, alert_id='ALT-WEB-TEST'):
    return client.post(URL,json={'alert_id':alert_id,'incident_id':'INC-126-TEST'},headers=AUTH)


def test_web_mapping():
    result=evaluate_risk('SVC-PORTAL-DEMO','WEB Reconnaissance')
    assert result['context']['risk_id']=='RISK-011'
    assert result['context']['rto_minutes']==240 and result['context']['rpo_minutes']==60
    assert result['assessment']['risk_score']==12


def test_ddos_golden_path(client):
    calls=mock_opa(client); alert=GOLDEN['alert']; store(client,alert)
    r=evaluate(client,alert['alert_id']); assert r.status_code==200,r.text
    data=r.json(); assert data['assessment']['risk_score']==16
    assert data['source_alert']==alert
    validator('incident').validate(data['soar_payload'])
    assert data['soar_payload']=={**GOLDEN['incident'],'incident_id':'INC-126-TEST'}
    assert calls[0]['risk_id']=='RISK-001'


@pytest.mark.parametrize('severity,classification', [('low','normal'),('medium','high'),('high','high'),('critical','critical')])
def test_qualified_web(client,severity,classification):
    calls=mock_opa(client); score=v81()
    assert client.post('/api/v1/surveillance',json=score,headers=AUTH).status_code==201
    assert client.get('/api/v1/alerts',headers=AUTH).json()==[] and not calls
    alert=web_alert(score,severity);store(client,alert)
    r=evaluate(client); assert r.status_code==200,r.text; data=r.json()
    assert data['source_alert']==alert and data['opa_decision']['classification']==classification
    assert data['assessment']['risk_score']==12 and calls[0]['risk_id']=='RISK-011'
    assert data['opa_decision']['execution_allowed'] is False
    if severity=='critical':
        validator('incident').validate(data['soar_payload'])
        assert data['soar_payload']['event_id']==score['event_id']
        assert data['soar_payload']['timestamp']==score['decision_timestamp']
        assert len(data['soar_payload'])==12
    else: assert data['soar_payload'] is None


def test_no_promotion(client):
    calls=mock_opa(client); score=v81()
    assert client.post('/api/v1/surveillance',json=score,headers=AUTH).status_code==201
    assert evaluate(client,score['score_id']).status_code==404
    assert not calls


@pytest.mark.parametrize('change', [{'attack_type_source':'simulation_context'}, {'attack_type':'DDoS'}, {'model_version':'8.0'}, {'attack_score':.95}, {'timestamp':'2026-12-12T00:00:00Z'}, {'service_id':'SVC-TRANSFER-DEMO'}, {'detector':'baseline'}])
def test_inconsistent_qualification(client,change):
    score=v81(); assert client.post('/api/v1/surveillance',json=score,headers=AUTH).status_code==201
    assert client.post('/api/v1/alerts',json={**web_alert(score),**change},headers=AUTH).status_code==422


def test_missing_or_nonpriority_score(client):
    assert client.post('/api/v1/alerts',json=web_alert(v81()),headers=AUTH).status_code==422
    score=v81(False);assert client.post('/api/v1/surveillance',json=score,headers=AUTH).status_code==201
    assert client.post('/api/v1/alerts',json=web_alert(score),headers=AUTH).status_code==422


@pytest.mark.parametrize('mode,status',[('down',503),('unsafe',502),('mismatch',502)])
def test_opa_fails_closed(client,mode,status):
    mock_opa(client,mode);store(client,GOLDEN['alert'])
    response=evaluate(client,GOLDEN['alert']['alert_id']);assert response.status_code==status
    assert 'soar_payload' not in response.json()


def test_auth_and_unknown_type(client):
    calls=mock_opa(client)
    assert client.post(URL,json={'alert_id':'a','incident_id':'i'}).status_code==401
    alert={**GOLDEN['alert'],'attack_type':'UNKNOWN','attack_type_source':'unknown'};store(client,alert)
    assert evaluate(client,alert['alert_id']).status_code==422 and not calls


@pytest.mark.skipif(os.getenv('RESILIX_LIVE_OPA')!='true',reason='Requires local OPA server')
def test_live_opa(client):
    score=v81();assert client.post('/api/v1/surveillance',json=score,headers=AUTH).status_code==201
    store(client,web_alert(score,'critical'));r=evaluate(client);assert r.status_code==200,r.text
    assert r.json()['soar_payload']['risk_id']=='RISK-011'


def test_compliance_evidence_references():
    import csv
    with (ROOT/'grc/compliance_matrix.csv').open(encoding='utf-8',newline='') as f:
        rows=list(csv.DictReader(f))
    assert len(rows)>=10 and len({r['control_id'] for r in rows})==len(rows)
    for r in rows:
        assert r['simulation']=='true' and r['gap'] and r['owner']
        assert r['status'] in {'partial','tested_local','tested_historical'}
        for field in ('implementation_refs','evidence_refs'):
            for ref in r[field].split(';'):
                assert (ROOT/ref).is_file(), ref
