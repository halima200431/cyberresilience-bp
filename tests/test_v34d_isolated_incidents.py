from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4
import sqlite3

import pytest

from api.database import Database
from api.soar_repository import IsolatedIncidents
from frontend_gateway import workflow
from grc.risk_engine import evaluate_risk
from test_v81_prealert_lifecycle import KEY, call, seed, studio


@pytest.fixture(autouse=True)
def isolated_test_environment(monkeypatch):
    monkeypatch.setenv('SIMULATION_MODE', 'true')
    monkeypatch.setenv('RESILIX_ISOLATED_INCIDENTS', 'true')
    monkeypatch.setenv('RESILIX_PRIORITY_ENGINE', 'opa-cli')


@pytest.fixture
def sandbox(tmp_path,monkeypatch):
    repo=IsolatedIncidents(Database(tmp_path/'isolated.sqlite3'))
    repo.initialize()
    register=workflow.register
    monkeypatch.setattr(workflow,'register',lambda *args:register(*args,isolated=repo))
    return (*studio.__wrapped__(tmp_path,monkeypatch),repo)


def prepare(sandbox,severity='critical'):
    client,db,live,_=sandbox
    seed(db,360)
    taken=call(client,'take',0).json()
    typed=call(client,'qualify',taken['revision'],'Revue des preuves',
               extra={'attack_type':'DDoS','evidence_note':'Fenêtres auditées et traces examinées'}).json()
    evaluation_id=str(uuid4())
    def engine(route,payload):
        assert route=='/api/v1/risks/evaluate'
        risk=evaluate_risk(payload['service_id'],payload['attack_type'])
        level='critical' if severity=='critical' else 'normal' if severity=='low' else 'high'
        action={'critical':'request_crisis_review','high':'request_analyst_review','normal':'continue_monitoring'}[level]
        return dict(risk,opa_decision=dict(policy_version='1.0.0',simulation=True,human_approval_required=True,
            execution_allowed=False,input_valid=True,incident_id=payload['incident_id'],risk_id=risk['context']['risk_id'],
            service_id=payload['service_id'],attack_type=payload['attack_type'],source_severity=severity,
            classification=level,escalation_required=level=='critical',recommended_action=action,reason='Fixture'))
    live['_preview']=engine
    result=call(client,'evaluate',typed['revision'],'Examen contextualisé',
                request_id=evaluation_id,extra={'severity':severity})
    assert result.status_code==200,result.text
    return result.json(),evaluation_id,engine


def approve(client,row,evaluation_id,identity='session-a',reason='Approbation isolée justifiée',request_id=None):
    return call(client,'approve_simulated',row['revision'],reason,identity=identity,request_id=request_id,
                extra={'evaluation_id':evaluation_id,'confirmed':True})


def test_approval_precedes_incident_and_replays(sandbox,monkeypatch):
    client,_,_,repo=sandbox
    row,evaluation,_=prepare(sandbox)
    assert row['technical_status']=='ARCHIVE' and 'approve_simulated' in row['actions']
    original=repo.create
    seen=[]
    def check(payload,result):
        assert repo.approval(payload['incident_id'])['actor']=='analyste-a'
        seen.append(payload['incident_id'])
        return original(payload,result)
    monkeypatch.setattr(repo,'create',check)
    assert approve(client,row,evaluation,identity='unknown').status_code==403
    assert approve(client,row,evaluation,reason='').status_code==422
    key=str(uuid4())
    with ThreadPoolExecutor(max_workers=2) as pool:
        results=list(pool.map(lambda _:approve(client,row,evaluation,request_id=key),range(2)))
    assert all(r.status_code==200 for r in results),[r.text for r in results]
    assert len(seen)==1
    sim=results[0].json()['simulated']
    assert sim['incident']['incident_id'].startswith('SIM-INC-')
    assert sim['soar']['mode']=='PREVIEW_ONLY'
    assert sim['soar']['attack_type']=='DDoS'
    assert approve(client,row,evaluation,request_id=str(uuid4())).status_code==409
    summary=client.get('/studio-api/reviews',params={'summary':True,'key':KEY},headers={'x-user':'session-a'}).json()
    assert summary['isolated_incidents']==[sim['incident']]
    assert repo.delivery_state(seen[0])['dispatch_status']=='disabled'


@pytest.mark.parametrize('severity',['low'])
def test_policy_refuses_normal_classification(sandbox,severity):
    client,_,_,repo=sandbox
    row,evaluation,_=prepare(sandbox,severity)
    assert 'approve_simulated' not in row['actions']
    assert approve(client,row,evaluation).status_code==409
    assert not repo.list_studio()


def test_opa_changes_and_failed_create_can_be_safely_retried(sandbox,monkeypatch):
    client,_,live,repo=sandbox
    row,evaluation,engine=prepare(sandbox)
    def changed(route,payload):
        data=engine(route,payload)
        data['opa_decision']['reason']='Politique modifiée'
        return data
    live['_preview']=changed
    key=str(uuid4())
    assert approve(client,row,evaluation,request_id=key).status_code==409
    assert not repo.approval(workflow.isolated_id('V8.1',KEY))
    live['_preview']=engine
    with monkeypatch.context() as m:
        def fail(*args):
            raise sqlite3.OperationalError('fixture')
        m.setattr(repo,'create',fail)
        assert approve(client,row,evaluation,request_id=key).status_code==503
    pending=repo.read_studio(workflow.isolated_id('V8.1',KEY))
    assert pending['approval']['request_id']==key and pending['incident'] is None
    assert approve(client,row,evaluation,request_id=key).status_code==200


def test_isolated_repository_refuses_existing_unmarked_storage(tmp_path):
    path=tmp_path/'main.sqlite3'
    db=Database(path)
    db.initialize()
    with pytest.raises(ValueError,match='isolated'):
        IsolatedIncidents(db).initialize()

@pytest.mark.parametrize("severity,expected_action", [
    ("high", "request_analyst_review"),
    ("critical", "request_crisis_review"),
])
def test_rf_simulation_reuses_qualified_alert_and_has_no_external_calls(tmp_path,monkeypatch,severity,expected_action):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from app import bank_review as journal
    monkeypatch.setattr(journal,'PATH',tmp_path/'review.sqlite3')
    repo=IsolatedIncidents(Database(tmp_path/'isolated.sqlite3'))
    repo.initialize()
    alert=dict(schema_version='1.0',event_id='EVT-RF',alert_id='ALT-RF',
               detector='random_forest',model_version='rf-e0-v1',predicted_label='ATTACK',
               attack_score=.95,severity=severity,service_id='SVC-PORTAL-DEMO',
               attack_type='DDoS',attack_type_source='soc_qualification',
               timestamp='2026-12-19T12:00:00Z',simulation=True)
    requests=[]
    class Backend:
        def get(self,path):
            assert path=='/api/v1/alerts/ALT-RF'
            return alert
        def post(self,path,payload):
            assert path=='/api/v1/grc/incidents/evaluate'
            requests.append(path)
            result=evaluate_risk(alert['service_id'],alert['attack_type'])
            return dict(result,schema_version='1.0',source_alert=alert,soar_payload=None,
                opa_decision=dict(policy_version='1.0.0',simulation=True,human_approval_required=True,
                    execution_allowed=False,input_valid=True,incident_id=payload['incident_id'],
                    risk_id=result['context']['risk_id'],service_id=alert['service_id'],attack_type='DDoS',
                    source_severity=severity,classification=severity,escalation_required=severity=='critical',
                    recommended_action=expected_action,reason='Fixture'))
    app=FastAPI()
    workflow.register(app,Backend,lambda:'session',lambda:None,lambda value:value,
                      {'session':'analyste-fixture'},isolated=repo)
    client=TestClient(app)
    url='/studio-api/reactive/ALT-RF'
    preview=client.post(url,json={})
    assert preview.status_code==200,preview.text
    assert preview.json()['approval_available']
    request=dict(request_id=str(uuid4()),reason='Validation de l’incident de labo',confirmed=True,
                 evaluation_sha256=preview.json()['evaluation_sha256'])
    reply=client.post(url,json=request)
    assert reply.status_code==200,reply.text
    assert reply.json()['approval']['context']['alert']==alert
    assert client.post(url,json=request).json()==reply.json()
    assert len(requests)==2 and len(repo.list_studio())==1
    incident = repo.list_studio()[0]
    assert incident['severity'] == severity
    assert incident['workflow_action'] == expected_action
    assert repo.delivery_state(incident['incident_id'])['dispatch_status'] == 'disabled'



@pytest.mark.parametrize("severity,expected_action", [
    ("medium", "request_analyst_review"),
    ("high", "request_analyst_review"),
    ("critical", "request_crisis_review"),
])
def test_isolated_policy_authorized_creation(
    sandbox, severity, expected_action, monkeypatch
):
    client, _, _, repo = sandbox
    row, evaluation, _ = prepare(sandbox, severity)

    assert "approve_simulated" in row["actions"]
    assert not repo.list_studio()

    original = repo.create

    def verify_atomic_creation(payload, result):
        created = original(payload, result)

        state = repo.delivery_state(payload["incident_id"])
        assert state["dispatch_status"] == "disabled"

        return created

    monkeypatch.setattr(repo, "create", verify_atomic_creation)

    response = approve(client, row, evaluation)

    assert response.status_code == 200, response.text

    simulated = response.json()["simulated"]
    incident = simulated["incident"]

    assert incident["severity"] == severity
    assert incident["workflow_action"] == expected_action
    assert incident["simulation"] is True
    assert incident["human_approval_required"] is True
    assert simulated["soar"]["mode"] == "PREVIEW_ONLY"
    assert simulated["soar"]["execution_allowed"] is False
    assert len(repo.list_studio()) == 1


@pytest.mark.parametrize("variable", [
    "SIMULATION_MODE",
    "RESILIX_ISOLATED_INCIDENTS",
])
def test_creation_refused_when_disabled(
    sandbox, monkeypatch, variable
):
    client, _, _, repo = sandbox
    row, evaluation, _ = prepare(sandbox, "high")

    assert "approve_simulated" in row["actions"]

    monkeypatch.setenv(variable, "false")

    response = approve(client, row, evaluation)

    assert response.status_code == 409
    assert not repo.list_studio()
    assert not repo.approval(
        workflow.isolated_id("V8.1", KEY)
    )


def test_creation_refused_when_opa_unavailable(
    sandbox, monkeypatch
):
    client, _, _, repo = sandbox
    row, evaluation, _ = prepare(sandbox, "high")

    assert "approve_simulated" in row["actions"]

    def unavailable(*args, **kwargs):
        raise OSError("OPA unavailable - test fixture")

    monkeypatch.setattr(
        "api.isolated_policy.subprocess.run",
        unavailable
    )

    response = approve(client, row, evaluation)

    assert response.status_code == 409
    assert not repo.list_studio()
    assert not repo.approval(
        workflow.isolated_id("V8.1", KEY)
    )
