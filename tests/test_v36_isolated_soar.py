"""Isolated transport with a temporary repository and a mocked n8n webhook."""
import httpx
import pytest
from fastapi.testclient import TestClient

from api.database import Database
from api.soar_dispatch import SoarDispatcher
from api.soar_repository import IsolatedIncidents, utc_now
from test_soc_grc_integration import AUTH, client, model, mock_opa
from grc.risk_engine import evaluate_risk


@pytest.mark.parametrize('verdict,terminal',[('approved','approved_simulation'),
    ('rejected','rejected_by_human'),(None,'expired')])
def test_isolated_dispatch_decision_and_correlated_report(client,tmp_path,monkeypatch,verdict,terminal):
    repo=IsolatedIncidents(Database(tmp_path/'isolation.sqlite3'))
    repo.initialize()
    client.app.state.isolated_soar=repo
    client.app.state.reviewer_auth.accounts={'reviewer':object()}
    monkeypatch.setattr(client.app.state.reviewer_auth,'authenticate',
                        lambda username,password: username if (username,password)==('reviewer','secret') else None)
    monkeypatch.setattr('api.isolated_soar.isolated_incident_allowed',lambda evaluation: True)
    mock_opa(client)
    suffix='a'*64
    incident=dict(schema_version='1.0',incident_id='SIM-INC-'+suffix,event_id='SIM-EVT-'+suffix,
                  alert_id='SIM-ALT-'+suffix,service_id='SVC-PORTAL-DEMO',risk_id='RISK-001',
                  severity='critical',attack_type='DDoS',workflow_action='request_crisis_review',
                  timestamp=utc_now(),simulation=True,human_approval_required=True)
    ident=incident['incident_id']
    url='/api/v1/isolated-soar/'+ident
    risk=evaluate_risk(incident['service_id'],incident['attack_type'])
    request={k:incident[k] for k in ('risk_id','service_id','severity','attack_type','simulation')}
    old=client.app.state.opa_client.evaluate(dict(request,incident_id='BEFORE-APPROVAL'))
    evaluation=dict(context=risk['context'],assessment=risk['assessment'],opa_decision=old)
    repo.approve(ident,'request',dict(incident=incident,evaluation=evaluation))
    repo.create_approved(ident)
    calls=[]

    def webhook(request):
        calls.append(request)
        assert repo.get_incident_status(ident)['dispatch_status']=='dispatching'
        assert repo.dispatch_evaluation(ident)['opa_decision']['incident_id']==ident
        return httpx.Response(200,json=dict(incident_id=ident,event_id=incident['event_id'],
                                            status='accepted',simulation=True))

    client.app.state.isolated_dispatcher=SoarDispatcher(enabled=True,
        url='http://127.0.0.1:5678/webhook/resilix-incident',token='test',
        transport=httpx.MockTransport(webhook))
    assert client.post(url+'/dispatch').status_code==401
    repo.set_paused('admin',True)
    assert client.post(url+'/dispatch',headers=AUTH).status_code==503
    assert not calls
    repo.set_paused('admin',False)
    assert client.post(url+'/dispatch',headers=AUTH).json()['dispatch_status']=='accepted'
    assert client.post(url+'/dispatch',headers=AUTH).json()['dispatch_status']=='accepted'
    assert len(calls)==1
    snapshot=client.post(url+'/context',headers=AUTH,json=dict(incident_id=ident,alert_id=incident['alert_id']))
    assert snapshot.json()['soar_payload']==incident and snapshot.json()['source_alert'] is None
    assert client.get('/api/v1/incidents/'+ident+'/status',headers=AUTH).status_code==404
    decision=dict(decision='approved',reason='Simulation revue',simulation=True,timestamp=utc_now())
    assert client.post(url+'/decision',headers=AUTH,json=decision).status_code==403
    local=TestClient(client.app,client=('127.0.0.1',50000))
    assert local.post(url+'/decision',auth=('reviewer','secret'),json=decision).status_code==409
    awaiting=dict(incident_id=ident,event_id=incident['event_id'],status_event_id=incident['event_id']+':awaiting',
                  status='awaiting_approval',timestamp=utc_now(),simulation=True,error_code=None)
    assert client.post(url+'/status',headers=AUTH,json=awaiting).status_code==201
    stamp=utc_now()
    report=dict(incident_id=ident,event_id=incident['event_id'],final_status=terminal,
                engine_execution_id='execution',verified_context_at=stamp,verified_opa_at=stamp,
                review_prepared_at=stamp,completed_at=stamp,simulation=True,execution_allowed=False)
    assert client.post(url+'/report',headers=AUTH,json=report).status_code==409
    # Simulate a loopback reviewer connection rather than the TestClient default host.
    if verdict is None:
        expiry=dict(incident_id=ident,event_id=incident['event_id'],status_event_id=incident['event_id']+':expired',
                    status='expired',error_code='APPROVAL_EXPIRED',timestamp=stamp,simulation=True)
        assert client.post(url+'/status',headers=AUTH,json=expiry).status_code==409
        with repo.database.connection(write=True) as db:
            db.execute("UPDATE soar_incidents SET dispatch_completed_at='2026-01-01T00:00:00Z' WHERE incident_id=?",(ident,))
        assert local.post(url+'/decision',auth=('reviewer','secret'),json=decision).status_code==409
        assert client.post(url+'/status',headers=AUTH,json=expiry).status_code==201
    else:
        assert local.post(url+'/decision',auth=('reviewer','secret'),json=dict(decision,decision=verdict)).status_code==201
        opposite='rejected' if verdict=='approved' else 'approved'
        assert local.post(url+'/decision',auth=('reviewer','secret'),json=dict(decision,decision=opposite)).status_code==409
    assert client.post(url+'/report',headers=AUTH,json=dict(report,event_id='other')).status_code==409
    first=client.post(url+'/report',headers=AUTH,json=report)
    assert first.status_code==200,first.text
    assert client.post(url+'/report',headers=AUTH,json=report).json()==first.json()
    assert repo.orchestration(ident)['report']['final_status']==terminal
