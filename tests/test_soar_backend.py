"""Backend/SQLite are real in process. n8n delivery and reviewer IDs are fixtures.

Individual reviewer authentication is limited to local simulation. No production
authentication capability is claimed.
"""
import copy
from concurrent.futures import ThreadPoolExecutor
import json
import sqlite3

from fastapi.testclient import TestClient
import httpx
from jsonschema import Draft202012Validator, FormatChecker
import pytest

from api.main import create_app
from api.database import Conflict
from api.schemas import ROOT, validator
from api.soar_dispatch import SoarDispatcher
from api.soar_repository import utc_now
from api.soar_schemas import HumanDecisionRequest
from test_soc_grc_integration import AUTH, model, mock_opa, store

GOLDEN = json.loads((ROOT / 'docs/contracts/examples/golden-path.json').read_text(encoding='utf-8-sig'))
OPENAPI = json.loads((ROOT / 'docs/contracts/openapi.json').read_text(encoding='utf-8-sig'))
URL = '/api/v1/incidents'


@pytest.fixture
def backend(tmp_path, model, monkeypatch):
    monkeypatch.delenv('REVIEWER_ACCOUNTS_PATH', raising=False)
    monkeypatch.setenv('SIMULATION_MODE', 'true')
    monkeypatch.setenv('SPLUNK_ENABLED', 'false')
    monkeypatch.setenv('SOAR_DISPATCH_ENABLED', 'false')
    opts = dict(model_path=model, db_path=tmp_path / 'soar.sqlite3', token='test-only-token')
    with TestClient(create_app(**opts)) as client:
        opa_calls = mock_opa(client)
        store(client, GOLDEN['alert'])
        yield client, opts, opa_calls


def dispatch(client, mode='ok', *, enabled=True, url='http://127.0.0.1:5678/webhook-test/resilix-incident'):
    calls = []

    def handle(request):
        payload = json.loads(request.content)
        calls.append(payload)
        assert request.headers['x-webhook-token'] == 'synthetic-webhook-token'
        validator('incident').validate(payload)
        # n8n reads the same existing route while delivery is in progress.
        # This is an in-process substitute, not a real n8n network execution.
        if mode == 'context_callback':
            response = client.post('/api/v1/grc/incidents/evaluate',
                json={'alert_id':payload['alert_id'], 'incident_id':payload['incident_id']}, headers=AUTH)
            assert response.status_code == 200, response.text
        if mode == 'timeout':
            raise httpx.ReadTimeout('synthetic-secret-in-transport-error', request=request)
        if mode == 'down':
            raise httpx.ConnectError('synthetic-secret-in-transport-error', request=request)
        if mode in ('503', '401', '302'):
            return httpx.Response(int(mode), text='synthetic-secret-in-response')
        ack = {key:payload[key] for key in ('event_id','incident_id','simulation')}
        ack['status'] = 'accepted'
        if mode == 'mismatch':
            ack['incident_id'] = 'OTHER'
        if mode == 'extra':
            ack['private_form_url'] = 'https://example.invalid/private'
        if mode == 'malformed':
            return httpx.Response(200, text='synthetic-secret-in-response')
        return httpx.Response(200, json=ack)

    client.app.state.soar_dispatcher = SoarDispatcher(
        enabled=enabled, url=url, token='synthetic-webhook-token', transport=httpx.MockTransport(handle))
    return calls


def create(client, payload=None):
    return client.post(URL, json=payload or copy.deepcopy(GOLDEN['incident']), headers=AUTH)


def schema(name, payload):
    Draft202012Validator(OPENAPI['components']['schemas'][name],
                         format_checker=FormatChecker()).validate(payload)


def test_critical_dispatch_and_exact_replay(backend):
    client, _, opa_calls = backend
    calls = dispatch(client)
    first = create(client)
    assert first.status_code == 201, first.text
    assert first.json() == GOLDEN['incident']
    assert len(calls) == len(opa_calls) == 1
    repository = client.app.state.soar_repository
    state = repository.delivery_state(first.json()['incident_id'])
    assert state['dispatch_status'] == 'accepted'
    assert state['workflow_status'] == 'acknowledged'  # not human approval
    assert state['error_code'] is None
    for field in ('created_at','dispatch_started_at','dispatch_completed_at'):
        assert state[field].endswith('Z')
    for _ in range(2):
        replay = create(client)
        assert replay.status_code == 200 and replay.json() == first.json()
    assert len(calls) == len(opa_calls) == 1
    read = client.get(URL + '/' + first.json()['incident_id'], headers=AUTH)
    assert read.status_code == 200 and read.json() == GOLDEN['incident']
    validator('incident').validate(read.json())


def test_context_callback_does_not_dispatch_or_create_a_loop(backend):
    client, _, opa_calls = backend
    calls = dispatch(client, 'context_callback')
    assert create(client).status_code == 201
    assert len(calls) == 1 and len(opa_calls) == 2
    assert client.app.state.soar_repository.delivery_state('INC-001')['dispatch_status'] == 'accepted'


def test_evaluation_remains_read_only_without_dispatch(backend):
    client, _, _ = backend
    calls = dispatch(client)
    response = client.post('/api/v1/grc/incidents/evaluate',
        json={'alert_id':GOLDEN['alert']['alert_id'],'incident_id':'INC-001'}, headers=AUTH)
    assert response.status_code == 200 and response.json()['soar_payload'] is not None
    assert not calls
    assert client.app.state.soar_repository.get('INC-001') is None


@pytest.mark.parametrize('severity', ['low','medium','high'])
def test_no_dispatch_for_non_escalated_incident(backend, severity):
    client, _, _ = backend
    # Independent qualified alert, not mutation of the existing persisted alert.
    alert = {**GOLDEN['alert'], 'event_id':'EVT-NONCRITICAL', 'alert_id':'ALT-NONCRITICAL', 'severity':severity}
    store(client, alert)
    payload = {**GOLDEN['incident'], 'event_id':alert['event_id'], 'alert_id':alert['alert_id'],
               'incident_id':'INC-NONCRITICAL', 'severity':severity}
    calls = dispatch(client)
    response = create(client, payload)
    assert response.status_code == 422
    validator('error').validate(response.json())
    assert not calls and client.app.state.soar_repository.get(payload['incident_id']) is None


@pytest.mark.parametrize('field,value', [('event_id','OTHER'), ('risk_id','RISK-002'),
    ('service_id','SVC-TRANSFER-DEMO'), ('attack_type','Ransomware'), ('severity','high'),
    ('timestamp','2026-12-01T00:00:00Z')])
def test_incident_must_match_existing_alert_and_opa(backend, field, value):
    client, _, _ = backend
    calls = dispatch(client)
    response = create(client, {**GOLDEN['incident'], field:value})
    assert response.status_code == 422
    assert not calls and client.app.state.soar_repository.get('INC-001') is None


@pytest.mark.parametrize('field,value', [('simulation',False), ('simulation',1),
    ('human_approval_required',False), ('human_approval_required',1),
    ('workflow_action','activate_pca'), ('timestamp','2026-02-30T12:00:00Z'),
    ('event_id',' '), ('decider_id','untrusted')])
def test_incident_contract_and_simulation(backend, field, value):
    client, _, opa_calls = backend
    calls = dispatch(client)
    response = create(client, {**GOLDEN['incident'], field:value})
    assert response.status_code == 422
    assert not calls and not opa_calls
    validator('error').validate(response.json())


def test_identifier_conflict_never_resends(backend):
    client, _, _ = backend
    calls = dispatch(client)
    assert create(client).status_code == 201
    for change in ({'incident_id':'OTHER'}, {'event_id':'OTHER'}, {'attack_type':'OTHER'}):
        response = create(client, {**GOLDEN['incident'], **change})
        assert response.status_code == 409
        validator('error').validate(response.json())
    assert len(calls) == 1


@pytest.mark.parametrize('mode,status,error', [('timeout','unconfirmed','SOAR_UNAVAILABLE'),
    ('down','unconfirmed','SOAR_UNAVAILABLE'), ('503','unconfirmed','SOAR_UNAVAILABLE'),
    ('401','failed','SOAR_HTTP_ERROR'), ('302','failed','SOAR_HTTP_ERROR'),
    ('mismatch','unconfirmed','SOAR_ACK_INVALID'), ('extra','unconfirmed','SOAR_ACK_INVALID'),
    ('malformed','unconfirmed','SOAR_ACK_INVALID')])
def test_delivery_errors_are_sanitized_and_never_automatically_retried(backend, mode, status, error):
    client, _, _ = backend
    calls = dispatch(client, mode)
    assert create(client).status_code == 201  # persisted, no delivery claim in response
    assert create(client).status_code == 200
    state = client.app.state.soar_repository.delivery_state('INC-001')
    assert state['dispatch_status'] == status and state['error_code'] == error
    assert len(calls) == 1
    with client.app.state.database.connection() as conn:
        dump = '\n'.join(conn.iterdump())
    for secret in ('synthetic-secret', 'synthetic-webhook-token', 'private_form_url',
                   'example.invalid', '127.0.0.1:5678', 'X-Webhook-Token'):
        assert secret not in dump


@pytest.mark.parametrize('url', ['https://external.invalid:5678/webhook/resilix-incident',
    'http://user:password@127.0.0.1:5678/webhook/resilix-incident',
    'http://127.0.0.1:5678/webhook/resilix-incident?token=synthetic',
    'http://127.0.0.1:5678/form-waiting/private', 'not-a-url'])
def test_dispatch_configuration_is_local_and_restricted(backend, url):
    client, _, _ = backend
    calls = dispatch(client, url=url)
    assert create(client).status_code == 201
    state = client.app.state.soar_repository.delivery_state('INC-001')
    assert state['error_code'] == 'SOAR_CONFIG_INVALID' and not calls


@pytest.mark.parametrize('token', ['', 'line\r\nvalue', 'token-\u00e9', 'with space'])
def test_invalid_transport_credentials_are_rejected_without_encoding_or_logging(backend, token):
    client, _, _ = backend
    calls = dispatch(client)
    client.app.state.soar_dispatcher.token = token
    assert create(client).status_code == 201
    assert not calls
    assert client.app.state.soar_repository.delivery_state('INC-001')['error_code'] == 'SOAR_CONFIG_INVALID'


def test_disabled_by_default_and_never_sent_item_can_be_released(backend):
    client, _, _ = backend
    assert client.app.state.soar_dispatcher.enabled is False
    assert create(client).status_code == 201
    assert client.app.state.soar_repository.delivery_state('INC-001')['dispatch_status'] == 'disabled'
    calls = dispatch(client)
    assert create(client).status_code == 200
    assert create(client).status_code == 200
    assert len(calls) == 1


@pytest.mark.parametrize('mode,expected', [('down',503), ('unsafe',502), ('mismatch',502)])
def test_opa_errors_never_persist_or_dispatch(backend, mode, expected):
    client, _, _ = backend
    mock_opa(client, mode)
    calls = dispatch(client)
    response = create(client)
    assert response.status_code == expected
    assert not calls and client.app.state.soar_repository.get('INC-001') is None


def test_backend_storage_unavailable_never_dispatches(backend, monkeypatch):
    client, _, _ = backend
    calls = dispatch(client)
    def unavailable(*args, **kwargs):
        raise sqlite3.OperationalError('fixture storage unavailable')
    monkeypatch.setattr(client.app.state.database, 'connection', unavailable)
    response = create(client)
    assert response.status_code == 503
    validator('error').validate(response.json())
    assert not calls


def test_backend_storage_failure_after_ack_does_not_resend(backend, monkeypatch):
    client, _, _ = backend
    calls = dispatch(client)
    repository = client.app.state.soar_repository
    with monkeypatch.context() as patch:
        def unavailable(*args, **kwargs):
            raise sqlite3.OperationalError('fixture ACK persistence failure')
        patch.setattr(repository, 'finish_dispatch', unavailable)
        response = create(client)
        assert response.status_code == 503
        validator('error').validate(response.json())
    assert len(calls) == 1
    assert repository.delivery_state('INC-001')['dispatch_status'] == 'dispatching'
    assert create(client).status_code == 200
    assert len(calls) == 1


@pytest.mark.parametrize('headers,expected', [({},403), ({'Authorization':'Bearer wrong'},403), (AUTH,403)])
@pytest.mark.parametrize('decision', ['approved','rejected'])
def test_http_decisions_always_refuse_unverified_identity(backend, headers, expected, decision):
    client, _, _ = backend
    dispatch(client)
    assert create(client).status_code == 201
    body = {'decision':decision, 'reason':'Synthetic review justification', 'timestamp':utc_now(), 'simulation':True}
    schema('HumanDecisionRequest', body)
    response = client.post(URL+'/INC-001/decision', json=body,
                           headers={**headers, 'X-Decider-Id':'untrusted-free-name'})
    assert response.status_code == expected
    validator('error').validate(response.json())
    assert client.app.state.soar_repository.get_human_decision('INC-001') is None


@pytest.mark.parametrize('change', [{'decision':'expired'}, {'reason':' '}, {'timestamp':'bad'},
    {'simulation':False}, {'simulation':1}, {'decider_id':'free-name'}, {'execution_allowed':True}])
def test_human_request_schema_has_no_identity_or_expiration_extension(change):
    body = {'decision':'approved','reason':'Synthetic justification','timestamp':utc_now(),'simulation':True}
    with pytest.raises(ValueError):
        HumanDecisionRequest.model_validate({**body, **change})


def test_concurrent_replays_reserve_one_network_attempt(backend):
    client, _, _ = backend
    calls = dispatch(client, enabled=False)
    assert create(client).status_code == 201 and not calls
    dispatcher = SoarDispatcher(enabled=True, url='http://127.0.0.1:5678/webhook-test/resilix-incident',
                                token='synthetic-webhook-token', transport=client.app.state.soar_dispatcher.transport)
    repository = client.app.state.soar_repository
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(lambda _: dispatcher.deliver(repository, 'INC-001'), range(8)))
    assert len(calls) == 1
    assert repository.delivery_state('INC-001')['dispatch_status'] == 'accepted'


@pytest.mark.parametrize('decision', ['approved','rejected'])
def test_storage_decisions_idempotence_and_restart_with_explicitly_fictitious_identity(backend, decision):
    # STORAGE TEST ONLY: no HTTP authorization or verified identity is claimed.
    client, opts, _ = backend
    dispatch(client)
    assert create(client).status_code == 201
    repository = client.app.state.soar_repository
    data = {'decision':decision,'reason':'Synthetic repository-only justification', 'timestamp':utc_now(),
            'simulation':True,'incident_id':'INC-001','decider_id':'TEST-FIXTURE-NOT-VERIFIED',
            'execution_allowed':False}
    schema('HumanDecision', data)
    recorded, created = repository.record_human_decision(data)
    assert created
    schema('HumanDecision', recorded)
    assert recorded['timestamp'].endswith('Z')
    assert {k:v for k,v in recorded.items() if k != 'timestamp'} == {k:v for k,v in data.items() if k != 'timestamp'}
    assert repository.record_human_decision(data) == (recorded, False)
    for change in ({'decision':'rejected' if decision=='approved' else 'approved'},
                   {'reason':'changed'}, {'decider_id':'OTHER-FICTITIOUS-ACCOUNT'}):
        with pytest.raises(Conflict):
            repository.record_human_decision({**data, **change})
    with TestClient(create_app(**opts)) as restarted:
        restored = restarted.app.state.soar_repository
        assert restored.get_human_decision('INC-001') == recorded
        assert restored.get('INC-001') == GOLDEN['incident']
        state = restored.delivery_state('INC-001')
        assert state['workflow_status'] == ('approved_simulation' if decision=='approved' else 'rejected_by_human')
        calls = dispatch(restarted)
        assert create(restarted).status_code == 200 and not calls
        assert restarted.post(URL+'/INC-001/decision',json={k:data[k] for k in
            ('decision','reason','timestamp','simulation')},headers=AUTH).status_code == 403


def test_dispatch_reservation_survives_restart_without_resend(backend):
    client, opts, _ = backend
    dispatch(client, enabled=False)
    assert create(client).status_code == 201
    assert client.app.state.soar_repository.claim_dispatch('INC-001', True) is not None
    # Simulated process interruption after reservation, before recording a result.
    with TestClient(create_app(**opts)) as restarted:
        calls = dispatch(restarted)
        assert create(restarted).status_code == 200 and not calls
        assert restarted.app.state.soar_repository.delivery_state('INC-001')['dispatch_status'] == 'dispatching'


def test_invalid_delivery_and_decision_transitions_are_blocked(backend):
    client, _, _ = backend
    assert create(client).status_code == 201
    repository = client.app.state.soar_repository
    with pytest.raises(Conflict):
        repository.finish_dispatch('INC-001','accepted')
    with pytest.raises(ValueError):
        repository.finish_dispatch('INC-001','accepted','arbitrary-error-with-secret')
    with pytest.raises(Conflict):
        repository.record_human_decision({'incident_id':'INC-001','decision':'approved','reason':'Fixture',
            'timestamp':utc_now(),'simulation':True,'execution_allowed':False,'decider_id':'TEST-NOT-VERIFIED'})


def test_public_routes_keep_existing_contracts_and_add_status_interface(backend):
    client, _, _ = backend
    paths = client.get('/openapi.json').json()['paths']
    assert set(paths[URL]) == {'post'}
    assert set(paths[URL+'/{incident_id}']) == {'get'}
    assert set(paths[URL+'/{incident_id}/decision']) == {'post'}
    assert set(paths[URL+'/{incident_id}/status']) == {'get', 'post'}
    assert client.get(URL+'/missing',headers=AUTH).status_code == 404
    assert client.get(URL+'/missing').status_code == 401
    assert client.post(URL,json=GOLDEN['incident']).status_code == 401
