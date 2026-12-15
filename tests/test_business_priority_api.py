"""Priority HTTP integration with OPA mock; live test is opt-in."""
import json
import os

import httpx
import pytest

from test_soc_grc_integration import AUTH, GOLDEN, client, model, mock_opa, store, v81, web_alert

RISK = '/api/v1/risks/prioritize'
SOC = '/api/v1/grc/incidents/prioritize'


def priority_mock(client, mode='ok'):
    calls = mock_opa(client)
    opa = client.app.state.opa_client
    legacy = opa.transport
    def handle(request):
        if request.url.path != '/v1/data/resilix/priority/decision':
            return legacy.handle_request(request)
        if mode == 'down':
            raise httpx.ConnectError('offline', request=request)
        if mode == 'missing':
            return httpx.Response(200, json={})
        data = json.loads(request.content)['input']
        c, d = data['context'], data['opa_decision']
        result = {k: c[k] for k in ('risk_id', 'service_id', 'risk_score', 'business_criticality', 'rto_minutes', 'rpo_minutes')}
        result.update({k: d[k] for k in ('incident_id', 'recommended_action', 'escalation_required')})
        result.update(status='ok', policy_version='0.1.0', priority='P2', reason='Mock',
                      simulation=True, human_approval_required=True, execution_allowed=False)
        if mode == 'unsafe': result['execution_allowed'] = True
        if mode == 'mismatch': result['incident_id'] = 'INC-OTHER'
        if mode == 'escalation': result['escalation_required'] = not result['escalation_required']
        if mode == 'invalid': result['priority'] = 'P0'
        return httpx.Response(200, json={'result': result})
    opa.transport = httpx.MockTransport(handle)
    return calls


def risk_body():
    return dict(incident_id='INC-PRIORITY', service_id='SVC-PORTAL-DEMO', attack_type='DDoS', severity='critical', simulation=True)

def test_local_priority_rejects_unconfirmed_upstream(monkeypatch):
    from api.business_priority import local_priority,OPAInvalidDecision
    monkeypatch.setattr('api.business_priority.subprocess.run',lambda *a,**k: pytest.fail('unexpected OPA call'))
    with pytest.raises(OPAInvalidDecision):
        local_priority({'opa_decision':{'simulation':True,'execution_allowed':True}},5)



def test_risk_priority(client):
    priority_mock(client)
    old = client.post('/api/v1/risks/evaluate', json=risk_body(), headers=AUTH)
    new = client.post(RISK, json=risk_body(), headers=AUTH)
    assert new.status_code == 200, new.text
    result = new.json(); priority = result.pop('business_priority')
    assert result == old.json()
    assert priority['priority'] == 'P2' and priority['risk_score'] == 16


def test_soc_priority_preserves_payload(client):
    priority_mock(client)
    store(client, GOLDEN['alert'])
    body = dict(alert_id=GOLDEN['alert']['alert_id'], incident_id='INC-PRIORITY')
    old = client.post('/api/v1/grc/incidents/evaluate', json=body, headers=AUTH)
    new = client.post(SOC, json=body, headers=AUTH)
    assert new.status_code == 200, new.text
    result = new.json(); result.pop('business_priority')
    assert result == old.json() and len(result['soar_payload']) == 12
    assert client.get('/api/v1/incidents/INC-PRIORITY', headers=AUTH).status_code == 404


def test_no_promotion_and_auth(client):
    calls = priority_mock(client)
    body = dict(alert_id='not-qualified', incident_id='INC-PRIORITY')
    assert client.post(SOC, json=body).status_code == 401
    assert client.post(SOC, json=body, headers=AUTH).status_code == 404
    assert not calls


@pytest.mark.parametrize('mode,status', [('down',503),('missing',502),('unsafe',502),('mismatch',502),('escalation',502),('invalid',502)])
def test_priority_failure(client, mode, status):
    priority_mock(client, mode)
    assert client.post(RISK, json=risk_body(), headers=AUTH).status_code == status
    assert client.post('/api/v1/risks/evaluate', json=risk_body(), headers=AUTH).status_code == 200


@pytest.mark.skipif(os.getenv('RESILIX_LIVE_OPA') != 'true', reason='Requires local OPA with priority policy')
def test_live_priority(client):
    for attack, service, severity, expected in [
        ('DDoS','SVC-PORTAL-DEMO','critical','P2'),
        ('Transaction Fraud','SVC-TRANSFER-DEMO','critical','P1'),
        ('Ransomware','SVC-REPORTING-DEMO','low','P4'),
    ]:
        response = client.post(RISK, json={**risk_body(), 'attack_type':attack, 'service_id':service, 'severity':severity}, headers=AUTH)
        assert response.status_code == 200, response.text
        assert response.json()['business_priority']['priority'] == expected
    score = v81()
    assert client.post('/api/v1/surveillance', json=score, headers=AUTH).status_code == 201
    store(client, web_alert(score, 'high'))
    response = client.post(SOC, json={'alert_id':'ALT-WEB-TEST','incident_id':'INC-WEB-PRIORITY'}, headers=AUTH)
    assert response.status_code == 200, response.text
    assert response.json()['business_priority']['priority'] == 'P3'
    assert response.json()['soar_payload'] is None
