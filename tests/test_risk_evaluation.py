"""RESILIXAI-111: score, mapping and API with the real client/HTTP mock."""
import csv
import json
from pathlib import Path

import httpx
import joblib
import pandas as pd
import pytest
from fastapi.testclient import TestClient
from sklearn.ensemble import RandomForestClassifier

from api.main import create_app
from api.opa_client import OPAClient
from api.schemas import FEATURES, validator
from grc.bia_risk_link import IntegrationError, UnknownRiskError, RISK_PATH
from grc.risk_engine import evaluate_risk, api_risk_level, RiskMappingError
from grc.assess_risks import calculate_score

URL = '/api/v1/risks/evaluate'
AUTH = {'Authorization': 'Bearer test-only-token'}


@pytest.mark.parametrize('p,i,expected', [(1, 5, 'low'), (2, 3, 'medium'),
    (2, 5, 'medium'), (3, 4, 'high'), (3, 5, 'high'), (4, 4, 'critical'), (5, 5, 'critical')])
def test_thresholds(p, i, expected):
    assert api_risk_level(calculate_score(p, i)) == expected


@pytest.mark.parametrize('score,level', [(1,'low'),(5,'low'),(6,'medium'),(10,'medium'),
    (11,'high'),(15,'high'),(16,'critical'),(25,'critical')])
def test_level_boundaries(score, level):
    assert api_risk_level(score) == level


@pytest.mark.parametrize('risk_id,service,attack,score,level', [
    ('RISK-001','SVC-PORTAL-DEMO','DDoS',16,'critical'),
    ('RISK-005','SVC-TRANSFER-DEMO','SQL Injection',15,'high'),
    ('RISK-007','SVC-REPORTING-DEMO','Ransomware',9,'medium')])
def test_actual_register(risk_id, service, attack, score, level):
    result = evaluate_risk(service, attack)
    assert result['context']['risk_id'] == risk_id
    assert result['assessment']['risk_score'] == score
    assert result['assessment']['risk_level'] == level
    assert evaluate_risk(service, attack, risk_id) == result


def test_unknown_mapping():
    with pytest.raises(UnknownRiskError):
        evaluate_risk('SVC-PORTAL-DEMO','UNKNOWN')
    with pytest.raises(UnknownRiskError):
        evaluate_risk('SVC-PORTAL-DEMO','DDoS','RISK-999')
    with pytest.raises(RiskMappingError):
        evaluate_risk('SVC-PORTAL-DEMO','DDoS','RISK-005')


def test_invalid_register(tmp_path):
    with RISK_PATH.open(encoding='utf-8-sig', newline='') as f:
        reader = csv.DictReader(f)
        fields, rows = reader.fieldnames, list(reader)
    path = tmp_path / 'risks.csv'
    rows[0]['risk_score'] = '1'
    with path.open('w', encoding='utf-8', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader(); writer.writerows(rows)
    with pytest.raises(ValueError, match='Incorrect score'):
        evaluate_risk('SVC-PORTAL-DEMO','DDoS',risk_path=path)


def test_ambiguous_mapping(tmp_path):
    with RISK_PATH.open(encoding='utf-8-sig', newline='') as f:
        reader = csv.DictReader(f)
        fields, rows = reader.fieldnames, list(reader)
    rows[1]['attack_type'] = rows[0]['attack_type']
    path = tmp_path / 'risks.csv'
    with path.open('w', encoding='utf-8', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader(); writer.writerows(rows)
    with pytest.raises(IntegrationError, match='Ambiguous'):
        evaluate_risk('SVC-PORTAL-DEMO','DDoS',risk_path=path)


@pytest.fixture(scope='module')
def model(tmp_path_factory):
    path = tmp_path_factory.mktemp('risk_rf') / 'model.joblib'
    x = pd.DataFrame([[0]*78,[1]*78,[99]*78,[100]*78], columns=FEATURES)
    joblib.dump(RandomForestClassifier(n_estimators=5, random_state=42).fit(x,[0,0,1,1]), path)
    return path


@pytest.fixture
def client(tmp_path, model, monkeypatch):
    monkeypatch.setenv('SIMULATION_MODE', 'true')
    app = create_app(model_path=model, db_path=tmp_path/'test.sqlite3', token='test-only-token')
    with TestClient(app) as c:
        yield c


@pytest.fixture
def payload():
    return dict(incident_id='INC-102-TEST', service_id='SVC-PORTAL-DEMO',
                attack_type='DDoS', severity='critical', simulation=True)


def mock_transport(client, mode='ok'):
    calls = []
    def handle(request):
        calls.append(request)
        assert request.url.path == '/v1/data/resilix/incident/decision'
        data = json.loads(request.content)['input']
        validator('opa-input').validate(data)
        if mode == 'down':
            raise httpx.ConnectError('offline', request=request)
        rules = {'low': ('normal', 'continue_monitoring'),
                 'medium': ('high','request_analyst_review'),
                 'high': ('high','request_analyst_review'),
                 'critical': ('critical','request_crisis_review')}
        classification, action = rules[data['severity']]
        result = {k:data[k] for k in ('incident_id','risk_id','service_id','attack_type','simulation')}
        result.update(policy_version='1.0.0', source_severity=data['severity'],
                      input_valid=True, classification=classification,
                      escalation_required=classification=='critical', recommended_action=action,
                      reason='Test fixture, not a real OPA decision', human_approval_required=True,
                      execution_allowed=mode=='unsafe')
        if mode == 'mismatch':
            result['risk_id'] = 'RISK-999'
        return httpx.Response(200, json={'result':result})
    client.app.state.opa_client = OPAClient(transport=httpx.MockTransport(handle))
    return calls


@pytest.mark.parametrize('severity,classification', [('low','normal'),('medium','high'),('high','high'),('critical','critical')])
def test_api_severity_independent(client,payload,severity,classification):
    calls = mock_transport(client)
    response = client.post(URL,json={**payload,'severity':severity},headers=AUTH)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body['assessment']['risk_score'] == 16
    assert body['assessment']['risk_level'] == 'critical'
    assert body['context']['rto_minutes'] == 240
    assert body['opa_decision']['classification'] == classification
    assert body['opa_decision']['execution_allowed'] is False
    assert body['opa_decision']['human_approval_required'] is True
    assert len(calls) == 1


def test_api_medium_and_explicit_id(client,payload):
    mock_transport(client)
    response = client.post(URL,json={**payload,'risk_id':'RISK-007','service_id':'SVC-REPORTING-DEMO','attack_type':'Ransomware'},headers=AUTH)
    assert response.status_code == 200, response.text
    assert response.json()['assessment']['risk_level'] == 'medium'
    assert response.json()['context']['risk_level'] == 'moderate'


@pytest.mark.parametrize('change,status', [({'risk_id':'RISK-999'},404),({'risk_id':'RISK-005'},422),
    ({'attack_type':'UNKNOWN'},404),({'simulation':False},422),({'simulation':1},422),
    ({'severity':'normal'},422),({'probability':5},422),({'service_id':'UNKNOWN'},422)])
def test_invalid_requests_do_not_contact_opa(client,payload,change,status):
    calls = mock_transport(client)
    response = client.post(URL,json={**payload,**change},headers=AUTH)
    assert response.status_code == status, response.text
    validator('error').validate(response.json())
    assert not calls


def test_auth(client,payload):
    calls = mock_transport(client)
    response = client.post(URL,json=payload)
    assert response.status_code == 401
    assert not calls


@pytest.mark.parametrize('mode,status',[('down',503),('unsafe',502),('mismatch',502)])
def test_fail_closed(client,payload,mode,status):
    mock_transport(client,mode)
    response = client.post(URL,json=payload,headers=AUTH)
    assert response.status_code == status, response.text
    validator('error').validate(response.json())
    assert 'opa_decision' not in response.json()


def test_live_opa_when_enabled(client,payload,monkeypatch):
    import os
    if os.getenv('RESILIX_LIVE_OPA') != 'true':
        pytest.skip('Start local OPA and set RESILIX_LIVE_OPA=true')
    client.app.state.opa_client = OPAClient(
        base_url='http://127.0.0.1:8181',
        decision_path='/v1/data/resilix/incident/decision',
    )
    for severity, classification in [('low','normal'),('medium','high'),
                                     ('high','high'),('critical','critical')]:
        response = client.post(URL, json={**payload,'severity':severity}, headers=AUTH)
        assert response.status_code == 200, response.text
        data = response.json()
        validator('opa-decision').validate(data['opa_decision'])
        assert data['opa_decision']['classification'] == classification
        assert data['assessment']['risk_score'] == 16
        assert data['opa_decision']['execution_allowed'] is False
        assert data['opa_decision']['human_approval_required'] is True
