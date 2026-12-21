from uuid import uuid4

import pytest
from test_v34d_isolated_incidents import sandbox, prepare

HEADERS = {'x-user':'session-a','origin':'http://studio.local'}


@pytest.mark.parametrize('scenario,severity,can_escalate',[
    ('WEB Reconnaissance','high',False),('DDoS','critical',True)])
def test_exercise_progress_and_policy(sandbox, monkeypatch, scenario, severity, can_escalate):
    client, _, live, repo = sandbox
    monkeypatch.setenv('RESILIX_SOAR_ADMIN_ACCOUNTS','analyste-a')
    monkeypatch.setenv('RESILIX_ISOLATED_INCIDENTS','true')
    monkeypatch.setenv('SIMULATION_MODE','true')
    # Reuse the risk/OPA fixture. Only the dedicated test journal is populated.
    _, _, engine = prepare(sandbox,severity)
    live['_preview'] = engine
    key = str(uuid4())
    body = dict(request_id=key,scenario=scenario)
    assert client.post('/studio-api/soc-exercises',json=body,headers=dict(HEADERS,**{'x-user':'session-b'})).status_code == 403
    aid = client.post('/studio-api/soc-exercises',json=body,headers=HEADERS).json()['id']
    route = '/studio-api/soc/'+aid
    row = client.get(route,headers=HEADERS).json()
    def action(name):
        nonlocal row
        data=dict(action=name,revision=row['revision'],reason='Validation de recette isolée',request_id=str(uuid4()))
        response=client.post(route,json=data,headers=HEADERS)
        assert response.status_code == 200,response.text
        row=response.json()
        assert client.post(route,json=data,headers=HEADERS).json()['revision']==row['revision']
    for name in ('qualify','create_alert','take','evaluate'): action(name)
    assert ('escalate' in row['actions']) == can_escalate
    if can_escalate:
        action('escalate')
        action('reject')
        action('evaluate')
        action('escalate')
        action('approve')
        assert repo.read_studio(row['incident_id'])['approval']['context']['soc_case']==aid
    else:
        action('monitor')
        action('close')
    assert client.get(route,headers=HEADERS).json()['status']==row['status']
