"""RESILIXAI-165: simulated exported n8n graph, not a real n8n execution.

Code/IF/Switch/response expressions come from the exported workflow. HTTP and
Wait are substituted. The final tests additionally use real FastAPI in process,
a temporary SQLite database and mocked (or explicitly enabled live) OPA.
"""
import copy
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import shutil
import subprocess

import pytest
from jsonschema import Draft202012Validator, FormatChecker

from api.schemas import validator
from api.soc_grc import SocEvaluationResponse
from api.soar_schemas import IncidentStatusResponse, WorkflowStatusRequest, WorkflowStatusResponse
from test_soc_grc_integration import AUTH, client, model, mock_opa, store
from test_soar_backend import backend, dispatch, create
from test_soar_reviewer_status import reviewer_file

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / 'soar/workflows/incident-intake.json'
CONTRACTS = ROOT / 'docs/contracts'
OPENAPI = json.loads((CONTRACTS / 'openapi.json').read_text(encoding='utf-8-sig'))
GOLDEN = json.loads((CONTRACTS / 'examples/golden-path.json').read_text(encoding='utf-8-sig'))
WEB = json.loads((CONTRACTS / 'examples/qualified-web-v81.json').read_text(encoding='utf-8-sig'))
NODE = shutil.which('node')
START = '2026-12-13T12:00:00.000Z'
DEADLINE = '2026-12-13T12:05:00.000Z'


def status_ack(incident, status, recorded_at=START):
    suffix = 'awaiting' if status == 'awaiting_approval' else status
    return WorkflowStatusResponse(
        status_event_id=incident['event_id'] + ':' + suffix,
        incident_id=incident['incident_id'], status=status, recorded_at=recorded_at,
        simulation=True, execution_allowed=False).model_dump(mode='json')


def backend_http(incident, evaluation, *, decision='approved', reason='Revue simulée justifiée',
                 final_status='expired'):
    """Explicit wire fixtures from the current FastAPI models, never form identity."""
    human = None if decision is None else {
        'incident_id':incident['incident_id'], 'decider_id':'TEST-BACKEND-REVIEWER',
        'decision':decision, 'reason':reason, 'timestamp':'2026-12-13T12:00:00.500Z',
        'simulation':True, 'execution_allowed':False}
    current = IncidentStatusResponse(
        incident_id=incident['incident_id'], event_id=incident['event_id'],
        dispatch_status='accepted', workflow_status=(
            'awaiting_approval' if human is None else
            'approved_simulation' if decision == 'approved' else 'rejected_by_human'),
        created_at='2026-12-13T11:59:59.000Z',
        dispatch_started_at='2026-12-13T11:59:59.500Z', dispatch_completed_at=START,
        approval_expires_at=DEADLINE, error_code=None, decision=human,
        simulation=True, execution_allowed=False).model_dump(mode='json')
    # GET does not automatically mark an expired row: a subsequent POST does.
    return {
        'evaluate': {'status_code':200, 'body':copy.deepcopy(evaluation)},
        'awaiting': {'status_code':201, 'body':status_ack(incident, 'awaiting_approval')},
        'decision': {'status_code':200, 'body':current},
        'deadline_decision': {'status_code':200, 'body':copy.deepcopy(current)},
        'final_status': {'status_code':201, 'body':status_ack(
            incident, final_status, '2026-12-13T12:00:01.000Z' if final_status == 'blocked'
            else '2026-12-13T12:06:01.000Z')},
    }


def schema(name, value):
    Draft202012Validator(OPENAPI['components']['schemas'][name],
                         format_checker=FormatChecker()).validate(value)


@pytest.mark.parametrize('decision,terminal', [('approved','approved_simulation'),
    ('rejected','rejected_by_human'), (None,'expired')])
def test_isolated_workflow_does_not_require_a_form(scenario,decision,terminal):
    incident,evaluation=copy.deepcopy(scenario)
    incident.update(incident_id='SIM-INC-'+'a'*64,event_id='SIM-EVT-'+'a'*64,alert_id='SIM-ALT-'+'a'*64)
    evaluation.update(source_alert=None,soar_payload=incident)
    evaluation['opa_decision']['incident_id']=incident['incident_id']
    http=backend_http(incident,evaluation,decision=decision)
    http['report']={'status_code':200,'body':{'final_status':terminal}}
    result=run(incident=incident,http=http)
    assert 'Wait - Human Approval' not in result['trace']
    assert result['requests'][-1]['operation']=='report'
    report=result['requests'][-1]['body']
    assert (report['event_id'],report['incident_id'],report['final_status'])==(
        incident['event_id'],incident['incident_id'],terminal)
    assert report['simulation'] is True and report['execution_allowed'] is False
    assert report['engine_execution_id']=='test-execution'


def run(**args):
    assert NODE, 'Node.js is required to execute exported n8n Code nodes'
    expect_error = args.pop('expect_execution_error', False)
    evaluation = args.pop('evaluation', None)
    failure = args.pop('http_error', None)
    backend_decision = args.pop('backend_decision', 'approved')
    backend_reason = args.pop('backend_reason', 'Revue simulée justifiée')
    if not args.get('node') and 'http' not in args:
        args['http'] = backend_http(args['incident'], evaluation, decision=backend_decision,
                                    reason=backend_reason)
    if failure:
        args['http']['evaluate'] = {'error':failure}
    result = subprocess.run([NODE, str(ROOT / 'tests/soar_workflow_runner.cjs')],
                            input=json.dumps(args), text=True, encoding='utf-8',
                            capture_output=True, timeout=15, cwd=ROOT)
    assert result.returncode == 0, result.stderr
    result = json.loads(result.stdout)
    if expect_error:
        assert result['execution_error'] is not None
    else:
        assert result['execution_error'] is None, result['execution_error']
    return result


@pytest.fixture
def scenario():
    # Synthetic, schema-checked fixture already maintained by the GRC owner.
    evaluation = copy.deepcopy(WEB['expected_evaluation'])
    SocEvaluationResponse.model_validate(evaluation)
    return copy.deepcopy(evaluation['soar_payload']), evaluation


def domain_state(result):
    """Final HTTP node outputs an ACK; inspect the actual domain state upstream."""
    for name in ('Prepare Final Backend Handoff', 'No Crisis Escalation',
                 'Prepare Unavailable Error', 'Prepare Invalid Context Error', 'Prepare Human Approval'):
        if name in result['outputs']:
            return result['outputs'][name]
    raise AssertionError('No safe workflow domain state')


def assert_safe(result):
    final = domain_state(result)
    assert final['simulation'] is True
    assert final['human_approval_required'] is True
    assert final['execution_allowed'] is False
    assert final['automatic_activation'] is False
    # The backend now supplies the verified reviewer ID; the form supplies none.
    if final.get('identity_verified') is True:
        assert final['backend_state_verified'] is True
        fetched = result['outputs'].get('Get Final Backend Decision', result['outputs'].get('Get Backend Decision'))
        assert final['decider_id'] == fetched['decision']['decider_id']
        assert final['decision'] == fetched['decision']['decision']
        assert final['approval_status'] in ('approved','rejected')
    elif 'identity_verified' in final:
        assert final['identity_verified'] is False
        assert final.get('decision') is None
    # Keep credential/resume redaction checks on the actual public exchanges;
    # n8n's private execution context legitimately contains its resume URL.
    published = json.dumps({'requests':result['requests'], 'response':result['response']})
    assert 'PRIVATE-RESUME-URL' not in published
    assert 'TEST-SECRET' not in published
    assert 'headers' not in published
    assert not any(request['method'] == 'POST' and request['url'].endswith('/decision')
                   for request in result['requests'])
    if 'Wait - Human Approval' in result['trace']:
        resumed = result['trace'][result['trace'].index('Wait - Human Approval') + 1:]
        assert not any(name.startswith('Respond ') for name in resumed)
        assert result['trace'].count('Prepare Initial Backend Handoff') == 1
        assert 'Route Initial State' not in resumed
        if 'Prepare Final Backend Handoff' in resumed:
            assert resumed.index('Get Backend Decision') < resumed.index('Validate Human Decision')
        if isinstance(result['final'], dict) and result['final'].get('delivery_status') == 'unconfirmed':
            assert 'secret-token' not in json.dumps(result['final'])


@pytest.mark.parametrize('decision,status', [('approved','approved_simulation'), ('rejected','rejected_by_human')])
def test_human_decision(scenario, decision, status):
    incident, evaluation = scenario
    result = run(incident=incident, evaluation=evaluation,
                 backend_decision=decision,
                 submission={'confirmation':'Review recorded in FastAPI'})
    assert result['final']['final_status'] == status
    assert result['final']['reason'] == 'Revue simulée justifiée'
    assert_safe(result)
    schema('WebhookAck', result['response']['body'])
    assert result['response']['status'] == 200
    fetched = result['outputs']['Get Backend Decision']
    schema('HumanDecision', fetched['decision'])
    assert fetched['decision']['timestamp'] == result['final']['submitted_at']
    assert result['final']['delivery_status'] == 'decision_read_from_backend'
    pending = result['outputs']['Prepare Human Approval']
    assert pending['approval_timeout_seconds'] == 300
    assert pending['approval_status'] == 'pending'
    initial = result['outputs']['Prepare Initial Backend Handoff']
    assert 'backend_handoff' not in initial
    assert initial['approval_status'] == 'pending'
    assert result['outputs']['Prepare Final Backend Handoff'] == result['final']
    assert len(result['requests']) == 3
    assert [request['operation'] for request in result['requests']] == ['evaluate','awaiting','decision']
    assert {key:result['requests'][0][key] for key in ('url','method','body')} == {
        'url':'http://host.docker.internal:8010/api/v1/grc/incidents/evaluate',
        'method':'POST', 'body':{'alert_id':incident['alert_id'], 'incident_id':incident['incident_id']}}


@pytest.mark.parametrize('severity,classification,action', [
    ('low','normal','continue_monitoring'),
    ('medium','high','request_analyst_review'),
    ('high','high','request_analyst_review')])
def test_no_escalation(scenario, severity, classification, action):
    incident, evaluation = scenario
    incident['severity'] = evaluation['source_alert']['severity'] = severity
    evaluation['opa_decision'].update(source_severity=severity, classification=classification,
                                     recommended_action=action, escalation_required=False)
    evaluation['soar_payload'] = None
    result = run(incident=incident, evaluation=evaluation)
    assert result['final']['final_status'] == 'no_crisis_escalation'
    assert 'backend_handoff' not in result['final']
    assert [request['operation'] for request in result['requests']] == ['evaluate']
    assert 'Wait - Human Approval' not in result['trace']
    assert_safe(result)
    schema('WebhookAck', result['response']['body'])


@pytest.mark.parametrize('submission', [
    {'decision':'activate_pca'}, {'decision':None}, {'reason':''}, {'reason':'   '},
    {'reason':None}, {'submittedAt':'bad-date'},
    {'submittedAt':'2026-12-13T11:59:59Z'},
    {'submittedAt':'2026-12-13T12:00:02Z'},  # future relative to arrival
    {'submittedAt':'2026-12-13T12:00:01+00:00'},
])
def test_invalid_human_input_blocks(scenario, submission):
    incident, evaluation = scenario
    # Untrusted form fields cannot create/override a backend decision. Pending
    # remains pending until the backend deadline, then the workflow expires it.
    result = run(incident=incident, evaluation=evaluation, submission=submission, backend_decision=None)
    assert domain_state(result)['final_status'] == 'expired'
    assert domain_state(result)['decision'] is None
    assert domain_state(result)['identity_verified'] is False
    assert result['outputs']['Get Backend Decision']['decision'] is None
    WorkflowStatusRequest.model_validate(result['requests'][-1]['body'])
    WorkflowStatusResponse.model_validate(result['final'])
    assert_safe(result)


@pytest.mark.parametrize('wait_ms,expired,submission', [
    (300000, True, {}), (300001, True, {}),
    (300000, False, {'submittedAt':'2026-12-13T12:00:01Z'}),
    (300001, False, {}),
])
def test_expiration_including_backdated_submission(scenario, wait_ms, expired, submission):
    incident, evaluation = scenario
    result = run(incident=incident, evaluation=evaluation, wait_ms=wait_ms,
                 form_timeout=expired, submission=submission, backend_decision=None)
    assert domain_state(result)['final_status'] == 'expired'
    assert domain_state(result)['decision'] is None
    assert result['final']['status'] == 'expired'
    assert result['requests'][-1]['operation'] == 'final_status'
    assert_safe(result)


@pytest.mark.parametrize('section,field,value', [
    ('context','risk_id','RISK-999'), ('context','service_id','SVC-TRANSFER-DEMO'),
    ('context','attack_type','Ransomware'), ('context','rto_minutes',0),
    ('context','rpo_minutes',-1), ('context','business_criticality',True),
    ('context','simulation',False), ('context','recovery_objectives_hypothetical',False),
    ('assessment','risk_score',25), ('assessment','risk_level','critical'),
    ('assessment','probability','4'), ('assessment','assessment_basis','residual'),
    ('source_alert','event_id','OTHER-EVENT'), ('source_alert','timestamp','2026-01-01T00:00:00Z'),
    ('source_alert','severity','low'), ('source_alert','alert_id','OTHER-ALERT'),
    ('opa_decision','incident_id','OTHER-INCIDENT'), ('opa_decision','risk_id','RISK-001'),
    ('opa_decision','execution_allowed',True), ('opa_decision','human_approval_required',False),
    ('opa_decision','simulation',False), ('opa_decision','input_valid',False),
    ('opa_decision','policy_version','2.0.0'), ('opa_decision','escalation_required',False),
    ('opa_decision','recommended_action','activate_pca'), ('opa_decision','reason',' '),
    ('opa_decision','extra',True), ('soar_payload','event_id','OTHER-EVENT'),
    ('soar_payload','extra',True),
])
def test_invalid_backend_response_blocks(scenario, section, field, value):
    incident, evaluation = scenario
    evaluation[section][field] = value
    result = run(incident=incident, evaluation=evaluation)
    assert result['response']['status'] == 502
    validator('error').validate(result['response']['body'])
    assert result['final']['final_status'] == 'blocked'
    assert 'Wait - Human Approval' not in result['trace']
    assert_safe(result)


@pytest.mark.parametrize('missing', ['context','assessment','opa_decision','source_alert','soar_payload'])
def test_missing_backend_sections(scenario, missing):
    incident, evaluation = scenario
    del evaluation[missing]
    result = run(incident=incident, evaluation=evaluation)
    assert result['response']['status'] == 502
    assert_safe(result)


@pytest.mark.parametrize('failure', ['timeout: secret-token', '401 secret-token', '404 secret-token', '503 OPA secret-token'])
def test_dependency_unavailable_redacts_raw_errors(scenario, failure):
    incident, _ = scenario
    result = run(incident=incident, http_error=failure)
    assert result['response']['status'] == 503
    validator('error').validate(result['response']['body'])
    assert 'secret-token' not in json.dumps(result['final'])
    assert 'Wait - Human Approval' not in result['trace']
    assert_safe(result)


@pytest.mark.parametrize('field,value', [('simulation',False), ('human_approval_required',False),
    ('event_id',' '), ('workflow_action','activate_pra'), ('timestamp','2026-02-30T12:00:00Z'),
    ('extra','SECRET-NOT-RETURNED')])
def test_ingress_rejection_before_http(scenario, field, value):
    incident, evaluation = scenario
    incident[field] = value
    # No backend fixture is needed: contacting HTTP at all must fail the test.
    result = run(incident=incident, http={})
    assert result['response']['status'] == 422
    validator('error').validate(result['response']['body'])
    assert not result['requests']
    assert 'SECRET-NOT-RETURNED' not in json.dumps(result['response'])


def workflow_graph():
    workflow = json.loads(WORKFLOW.read_text(encoding='utf-8'))
    nodes = {node['name']: node for node in workflow['nodes']}
    # Inspect all output types and ports, independently of runtime conditions.
    edges = {name: set() for name in nodes}
    for source, output_types in workflow['connections'].items():
        for ports in output_types.values():
            for targets in ports:
                edges[source].update(target['node'] for target in targets)
    return nodes, edges


def descendants(edges, source):
    visited = set()
    pending = list(edges[source])
    while pending:
        node = pending.pop()
        if node not in visited:
            visited.add(node)
            pending.extend(edges[node])
    return visited


def test_workflow_has_no_structural_cycles():
    _, edges = workflow_graph()
    visited = set()
    active = []

    def visit(node):
        assert node not in active, 'Structural cycle: ' + ' -> '.join([*active, node])
        if node in visited:
            return
        active.append(node)
        for target in sorted(edges[node]):
            visit(target)
        active.pop()
        visited.add(node)

    for node in edges:
        visit(node)


def test_no_webhook_response_reachable_after_human_wait():
    nodes, edges = workflow_graph()
    downstream = descendants(edges, 'Wait - Human Approval')
    responses = {name for name in downstream
                 if nodes[name]['type'] == 'n8n-nodes-base.respondToWebhook'}
    assert not responses, f'Respond to Webhook nodes downstream of Wait: {sorted(responses)}'


def test_final_handoff_only_reaches_backend_status_sync_after_wait():
    nodes, edges = workflow_graph()
    downstream = descendants(edges, 'Wait - Human Approval')
    assert {'Validate Human Decision', 'Route Human Decision', 'Record Approved Decision',
            'Record Rejected Decision', 'Block Invalid Decision', 'Prepare Final Backend Handoff',
            'Get Backend Decision', 'Wait For Backend Deadline', 'Get Final Backend Decision',
            'Needs Final Status Sync?', 'Synchronize Final Status', 'Verify Final Status',
            'Synchronization Unconfirmed'} <= downstream
    assert edges['Prepare Final Backend Handoff'] == {'Needs Final Status Sync?'}
    assert edges['Needs Final Status Sync?'] == {'Synchronize Final Status','Report Isolated Outcome'}
    assert not edges['Synchronization Unconfirmed']
    workflow = json.loads(WORKFLOW.read_text(encoding='utf-8'))
    success = workflow['connections']['Synchronize Final Status']['main'][0]
    assert [target['node'] for target in success] == ['Verify Final Status']
    assert [target['node'] for target in workflow['connections']['Verify Final Status']['main'][0]] == ['Report Isolated Outcome']
    assert nodes['Verify Final Status']['onError'] == 'continueErrorOutput'
    assert edges['Verify Final Status'] == {'Synchronization Unconfirmed','Report Isolated Outcome'}
    assert not downstream.intersection({'Route Initial State','Prepare Initial Backend Handoff','Webhook'})
    for name in downstream:
        if nodes[name]['type'] == 'n8n-nodes-base.httpRequest':
            assert nodes[name]['parameters'].get('method', 'GET') in ('GET','POST')
            assert ('/report' if name=='Persist Isolated Report' else '/status') in nodes[name]['parameters']['url']
    for source in ('Record Approved Decision', 'Record Rejected Decision', 'Block Invalid Decision'):
        assert edges[source] == {'Prepare Final Backend Handoff'}
    initial_sources = {source for source, targets in edges.items()
                       if 'Prepare Initial Backend Handoff' in targets}
    assert initial_sources == {'Prepare Human Approval', 'No Crisis Escalation',
                               'Prepare Unavailable Error', 'Prepare Invalid Context Error'}
    assert edges['Prepare Initial Backend Handoff'] == {'Route Initial State'}
    assert edges['Route Initial State'] == {
        'Respond Accepted', 'Respond No Escalation', 'Respond Dependency Error'}


@pytest.mark.parametrize('node', ['Prepare Initial Backend Handoff','Prepare Final Backend Handoff'])
@pytest.mark.parametrize('field,value', [('simulation',False),('execution_allowed',True),('automatic_activation',True)])
def test_initial_and_final_handoff_preserve_safety_guards(node, field, value):
    data = {'simulation':True,'human_approval_required':True,'execution_allowed':False,'automatic_activation':False}
    result = run(node=node, input={**data, field:value}, expect_execution_error=True)
    assert result['final'] is None


def test_preserve_sprint2_export_and_safety():
    workflow = json.loads(WORKFLOW.read_text(encoding='utf-8'))
    nodes = {n['name']:n for n in workflow['nodes']}
    assert {'Review In Studio','Report Isolated Outcome','Persist Isolated Report'} <= nodes.keys()
    assert workflow['active'] is False
    assert nodes['Webhook']['parameters']['authentication'] == 'headerAuth'
    assert nodes['Webhook']['parameters']['path'] == 'resilix-incident'
    assert nodes['Wait - Human Approval']['parameters']['incomingAuthentication'] == 'basicAuth'
    assert nodes['Wait - Human Approval']['parameters']['limitWaitTime'] is True
    assert 'http://127.0.0.1:8010/docs' in nodes['Wait - Human Approval']['parameters']['formDescription']
    assert nodes['Identify Business Service']['parameters']['genericAuthType'] == 'httpBearerAuth'
    http = {n['name']:n['parameters'] for n in workflow['nodes'] if n['type'].endswith('.httpRequest')}
    assert len(http) == 6
    assert {name:params.get('method','GET') for name,params in http.items()} == {
        'Identify Business Service':'POST', 'Send Awaiting Approval':'POST',
        'Get Backend Decision':'GET', 'Get Final Backend Decision':'GET', 'Synchronize Final Status':'POST',
        'Persist Isolated Report':'POST'}
    assert all(p['authentication'] == 'genericCredentialType' and p['genericAuthType'] == 'httpBearerAuth'
               for p in http.values())
    assert all('http://host.docker.internal:8010/api/v1/' in p['url'] for p in http.values())
    assert set(http['Identify Business Service']) >= {'jsonBody','url'}
    assert '/api/v1/grc/incidents/evaluate' in http['Identify Business Service']['url']
    assert all('/status' in params['url'] for name,params in http.items() if name not in ('Identify Business Service','Persist Isolated Report'))
    fields = nodes['Wait - Human Approval']['parameters']['formFields']['values']
    assert [field['fieldLabel'] for field in fields] == ['confirmation']
    assert all('credentials' not in n for n in workflow['nodes'])
    for source, outputs in workflow['connections'].items():
        assert source in nodes
        for port in outputs['main']:
            for target in port:
                assert target['node'] in nodes
    assert workflow['settings']['saveDataSuccessExecution'] == 'none'
    assert workflow['settings']['saveDataErrorExecution'] == 'none'


def test_pending_handoff_uses_internal_state_only(scenario):
    incident, evaluation = scenario
    result = run(incident=incident, evaluation=evaluation)
    pending = result['outputs']['Prepare Human Approval']
    handoff = run(node='Prepare Initial Backend Handoff', input=pending)['final']
    assert handoff == pending
    awaiting = next(request['body'] for request in result['requests'] if request['operation'] == 'awaiting')
    WorkflowStatusRequest.model_validate(awaiting)
    assert awaiting['status'] == 'awaiting_approval'
    assert awaiting['timestamp'] == pending['approval_requested_at']
    assert awaiting['incident_id'] == incident['incident_id']
    assert 'decision' not in awaiting and 'decider_id' not in awaiting
    assert 'PRIVATE-RESUME-URL' not in json.dumps(awaiting)
    WorkflowStatusResponse.model_validate(result['outputs']['Send Awaiting Approval'])


def test_invalid_risk_id_even_when_all_correlations_match(scenario):
    incident, evaluation = scenario
    incident['risk_id'] = 'INVALID-RISK'
    for field in ('context', 'opa_decision', 'soar_payload'):
        evaluation[field]['risk_id'] = incident['risk_id']
    result = run(incident=incident, evaluation=evaluation)
    assert result['response']['status'] == 502
    assert 'Wait - Human Approval' not in result['trace']
    assert_safe(result)


@pytest.mark.parametrize('severity', ['low','medium','high','critical'])
def test_real_fastapi_response_through_simulated_graph(client, severity):
    # Backend and SQLite are real in process. n8n runtime/HTTP/Wait are simulated.
    # OPA is real ONLY when the caller explicitly enables RESILIX_LIVE_OPA.
    if os.environ.get('RESILIX_LIVE_OPA') == 'true':
        from api.opa_client import OPAClient
        client.app.state.opa_client = OPAClient(base_url='http://127.0.0.1:8181',
            decision_path='/v1/data/resilix/incident/decision')
    else:
        mock_opa(client)
    alert = {**GOLDEN['alert'], 'severity':severity}
    store(client, alert)
    response = client.post('/api/v1/grc/incidents/evaluate',
        json={'alert_id':alert['alert_id'],'incident_id':GOLDEN['incident']['incident_id']}, headers=AUTH)
    assert response.status_code == 200, response.text
    evaluation = response.json()
    incident = {**GOLDEN['incident'], 'severity':severity}
    result = run(incident=incident, evaluation=evaluation)
    state = domain_state(result)
    assert state['risk_score'] == evaluation['assessment']['risk_score'] == 16
    assert state['risk_assessment_level'] == evaluation['assessment']['risk_level'] == 'critical'
    assert state['rto_minutes'] == 240
    assert state['rpo_minutes'] == 60
    assert state['final_status'] == ('approved_simulation' if severity == 'critical' else 'no_crisis_escalation')
    assert_safe(result)


def test_pending_review_waits_for_backend_deadline_and_synchronizes_expiration(scenario):
    incident, evaluation = scenario
    result = run(incident=incident, evaluation=evaluation, backend_decision=None)
    assert result['used_mocks'] == ['evaluate','awaiting','decision','deadline_decision','final_status']
    assert 'Wait For Backend Deadline' in result['trace']
    assert result['clock'] == '2026-12-13T12:06:01.000Z'
    assert domain_state(result)['final_status'] == 'expired'
    final_request = result['requests'][-1]['body']
    WorkflowStatusRequest.model_validate(final_request)
    assert final_request == {
        'status_event_id':incident['event_id'] + ':expired', 'event_id':incident['event_id'],
        'incident_id':incident['incident_id'], 'status':'expired', 'timestamp':result['clock'],
        'error_code':'APPROVAL_EXPIRED', 'simulation':True}
    acknowledgement = WorkflowStatusResponse.model_validate(result['final'])
    assert acknowledgement.incident_id == final_request['incident_id']
    assert acknowledgement.status_event_id == final_request['status_event_id']
    assert acknowledgement.status == final_request['status']
    assert result['trace'][-2:] == ['Verify Final Status','Report Isolated Outcome']
    assert_safe(result)


@pytest.mark.parametrize('decision', ['approved','rejected'])
def test_pending_review_can_read_a_decision_recorded_before_deadline_later(scenario, decision):
    incident, evaluation = scenario
    http = backend_http(incident, evaluation, decision=None)
    confirmed = backend_http(incident, evaluation, decision=decision)['decision']
    confirmed['body']['decision']['timestamp'] = '2026-12-13T12:00:02.000Z'
    http['deadline_decision'] = confirmed
    result = run(incident=incident, http=http)
    assert result['clock'] == '2026-12-13T12:06:01.000Z'
    assert result['final']['identity_verified'] is True
    assert result['final']['decision'] == decision
    assert result['used_mocks'] == ['evaluate','awaiting','decision','deadline_decision']
    assert 'Synchronize Final Status' not in result['trace']
    assert_safe(result)


def test_backend_deadline_is_authoritative_over_local_form_deadline(scenario):
    incident, evaluation = scenario
    http = backend_http(incident, evaluation, decision=None)
    http['decision']['body']['approval_expires_at'] = '2026-12-13T12:00:00.500Z'
    result = run(incident=incident, http=http)
    assert 'Wait For Backend Deadline' not in result['trace']
    assert domain_state(result)['final_status'] == 'expired'
    assert result['outputs']['Prepare Human Approval']['approval_expires_at'] == DEADLINE
    assert result['requests'][-1]['operation'] == 'final_status'
    assert_safe(result)


def test_form_only_confirms_and_cannot_invent_backend_approval(scenario):
    incident, evaluation = scenario
    result = run(incident=incident, evaluation=evaluation, backend_decision=None,
                 submission={'decision':'approved','reason':'Forged form reason',
                             'decider_id':'UNTRUSTED-FORM-NAME','identity_verified':True})
    assert result['outputs']['Wait - Human Approval']['confirmation'] == 'Review recorded in FastAPI'
    assert domain_state(result)['decision'] is None
    assert domain_state(result)['identity_verified'] is False
    assert 'Record Approved Decision' not in result['trace']
    assert 'UNTRUSTED-FORM-NAME' not in json.dumps(result['requests'])
    assert_safe(result)


def test_default_form_does_not_generate_a_human_decision(scenario):
    incident, evaluation = scenario
    result = run(incident=incident, evaluation=evaluation)
    assert result['outputs']['Wait - Human Approval'] == {
        'confirmation':'Review recorded in FastAPI', 'submittedAt':'2026-12-13T12:00:01.000Z'}


def test_already_expired_backend_state_does_not_send_a_second_final_status(scenario):
    incident, evaluation = scenario
    http = backend_http(incident, evaluation, decision=None)
    http['decision']['body'].update(workflow_status='expired', error_code='APPROVAL_EXPIRED')
    result = run(incident=incident, http=http, form_timeout=True)
    assert domain_state(result)['final_status'] == 'expired'
    assert result['final']['needs_status_sync'] is False
    assert result['used_mocks'] == ['evaluate','awaiting','decision']
    assert 'Synchronize Final Status' not in result['trace']
    assert result['clock'] == '2026-12-13T12:06:00.000Z'
    assert_safe(result)


@pytest.mark.parametrize('operation', ['awaiting','decision','deadline_decision','final_status'])
@pytest.mark.parametrize('failure', ['unavailable',401,503])
def test_status_http_failures_are_unconfirmed_and_redacted(scenario, operation, failure):
    incident, evaluation = scenario
    http = backend_http(incident, evaluation, decision=None)
    http[operation] = ({'error':'secret-token unavailable'} if failure == 'unavailable' else
                       {'status_code':failure,'body':{'error':{'message':'secret-token raw backend error'}}})
    result = run(incident=incident, http=http)
    assert result['response']['status'] == 200  # Initial ACK already returned.
    assert result['trace'][-1] == 'Synchronization Unconfirmed'
    assert result['final']['delivery_status'] == 'unconfirmed'
    assert result['final']['error_code'] == 'WORKFLOW_ERROR'
    assert 'secret-token' not in json.dumps(result['final'])
    assert not {'Record Approved Decision','Record Rejected Decision'}.intersection(result['trace'])
    assert result['requests'][-1]['operation'] == operation
    assert_safe(result)


@pytest.mark.parametrize('field,value', [('incident_id','OTHER'),('status_event_id','OTHER'),
    ('status','expired'),('simulation',False),('execution_allowed',True)])
def test_awaiting_acknowledgement_must_be_valid_and_correlated(scenario, field, value):
    incident, evaluation = scenario
    http = backend_http(incident, evaluation)
    http['awaiting']['body'][field] = value
    result = run(incident=incident, http=http, expect_execution_error=True)
    assert result['execution_error']['node'] == 'Verify Awaiting Status'
    assert result['final'] is None
    assert 'Wait - Human Approval' not in result['trace']
    assert 'Record Approved Decision' not in result['trace']
    assert_safe(result)


@pytest.mark.parametrize('section,field,value', [
    ('status','incident_id','OTHER'),('status','event_id','OTHER'),
    ('status','simulation',False),('status','execution_allowed',True),
    ('status','dispatch_status','failed'),('status','approval_expires_at',None),
    ('status','workflow_status','awaiting_approval'),
    ('decision','incident_id','OTHER'),('decision','decider_id',''),('decision','decider_id',None),
    ('decision','decision','activate_pca'),('decision','reason',''),('decision','reason','  '),
    ('decision','reason',None),('decision','timestamp','invalid'),('decision','timestamp',DEADLINE),
    ('decision','simulation',False),('decision','execution_allowed',True),
])
def test_invalid_backend_human_decision_never_authorizes(scenario, section, field, value):
    incident, evaluation = scenario
    http = backend_http(incident, evaluation, final_status='blocked')
    target = http['decision']['body']
    if section == 'decision':
        target = target['decision']
    target[field] = value
    result = run(incident=incident, http=http)
    assert domain_state(result)['final_status'] == 'blocked'
    assert domain_state(result)['identity_verified'] is False
    assert domain_state(result)['decision'] is None
    assert not {'Record Approved Decision','Record Rejected Decision'}.intersection(result['trace'])
    assert_safe(result)


@pytest.mark.parametrize('node,decision', [('Record Approved Decision','approved'),('Record Rejected Decision','rejected')])
def test_record_nodes_require_backend_verified_identity(node, decision):
    data = {'valid':True,'identity_verified':False,'decision':decision,'approval_status':decision,
            'processing_status':'decision_validated','simulation':True,'human_approval_required':True,
            'execution_allowed':False,'automatic_activation':False}
    result = run(node=node, input=data, expect_execution_error=True)
    assert result['final'] is None


def test_simulator_is_deterministic_and_requires_explicit_operation_mocks(scenario):
    incident, evaluation = scenario
    http = backend_http(incident, evaluation, decision=None)
    first = run(incident=incident, http=http)
    assert first == run(incident=incident, http=http)
    del http['awaiting']
    process = subprocess.run([NODE,str(ROOT/'tests/soar_workflow_runner.cjs')],
        input=json.dumps({'incident':incident,'http':http}), text=True,encoding='utf-8',
        capture_output=True,timeout=15,cwd=ROOT)
    assert process.returncode != 0
    assert 'No explicit HTTP fixture for POST' in process.stderr


@pytest.mark.parametrize('field,value', [('incident_id','OTHER'),('status_event_id','OTHER'),
    ('status','awaiting_approval'),('simulation',False),('simulation',1),
    ('execution_allowed',True),('execution_allowed',0),('recorded_at','bad-date'),
    ('recorded_at','2026-02-30T12:00:00Z'),
    ('private_form_url','https://example.invalid/PRIVATE-RESUME-URL')])
def test_invalid_final_acknowledgement_cannot_confirm_synchronization(scenario, field, value):
    incident, evaluation = scenario
    http = backend_http(incident, evaluation, decision=None)
    http['final_status']['body'][field] = value
    result = run(incident=incident, http=http)
    # A 2xx transport response alone is not a validated/correlated status ACK.
    assert result['final'].get('delivery_status') == 'unconfirmed', (
        'Production workflow lacks final backend acknowledgement validation: '
        f'{field}={value!r} was returned as a successful terminal output')
    assert result['trace'][-1] == 'Synchronization Unconfirmed'
    assert 'PRIVATE-RESUME-URL' not in json.dumps(result['final'])
    assert_safe(result)


@pytest.mark.parametrize('missing', ['status_event_id','incident_id','status','recorded_at','simulation','execution_allowed'])
def test_incomplete_final_acknowledgement_is_unconfirmed(scenario, missing):
    incident, evaluation = scenario
    http = backend_http(incident, evaluation, decision=None)
    del http['final_status']['body'][missing]
    result = run(incident=incident, http=http)
    assert result['trace'][-1] == 'Synchronization Unconfirmed'
    assert result['final']['delivery_status'] == 'unconfirmed'
    assert_safe(result)


@pytest.mark.parametrize('body', [None, [], 'secret-token raw invalid response'])
def test_nonobject_final_acknowledgement_is_unconfirmed_and_redacted(scenario, body):
    incident, evaluation = scenario
    http = backend_http(incident, evaluation, decision=None)
    http['final_status']['body'] = body
    result = run(incident=incident, http=http)
    assert result['final']['delivery_status'] == 'unconfirmed'
    assert 'secret-token' not in json.dumps(result['final'])
    assert_safe(result)


@pytest.mark.parametrize('decision', ['approved','rejected'])
def test_form_cannot_override_verified_backend_decision(scenario, decision):
    incident, evaluation = scenario
    result = run(incident=incident, evaluation=evaluation, backend_decision=decision,
        submission={'decision':'rejected' if decision == 'approved' else 'approved',
                    'decider_id':'FORGED-FORM-IDENTITY', 'reason':'Untrusted form reason'})
    assert result['final']['decision'] == decision
    assert result['final']['decider_id'] == 'TEST-BACKEND-REVIEWER'
    assert result['final']['reason'] == 'Revue simulée justifiée'
    assert_safe(result)


@pytest.mark.parametrize('decision', ['approved','rejected',None])
def test_real_fastapi_status_and_decision_responses_through_simulated_graph(
        backend, reviewer_file, monkeypatch, decision):
    """Real API/SQLite/authentication of a temporary synthetic reviewer account.

    Its actual wire responses are replayed offline; no real n8n is contacted.
    Both clocks are frozen so backend deadline behavior remains deterministic.
    """
    from fastapi.testclient import TestClient
    import api.soar_repository as repository_module
    from api.reviewer_auth import ReviewerAuth

    elapsed = [0]

    class BackendClock(datetime):
        @classmethod
        def now(cls, tz=None):
            stamp = datetime(2026, 12, 13, 12, tzinfo=timezone.utc) + timedelta(milliseconds=elapsed[0])
            return stamp if tz is None else stamp.astimezone(tz)

    monkeypatch.setattr(repository_module, 'datetime', BackendClock)
    client, _, _ = backend
    dispatch(client)
    response = create(client)
    assert response.status_code == 201, response.text
    incident = response.json()
    evaluation = client.post('/api/v1/grc/incidents/evaluate',
        json={'alert_id':incident['alert_id'],'incident_id':incident['incident_id']}, headers=AUTH)
    assert evaluation.status_code == 200
    http = backend_http(incident, evaluation.json(), decision=None)
    url = '/api/v1/incidents/' + incident['incident_id'] + '/status'
    awaiting_body = {'status_event_id':incident['event_id'] + ':awaiting',
        'incident_id':incident['incident_id'], 'event_id':incident['event_id'],
        'status':'awaiting_approval', 'timestamp':START, 'error_code':None, 'simulation':True}
    awaiting = client.post(url, json=awaiting_body, headers=AUTH)
    assert awaiting.status_code == 201, awaiting.text
    WorkflowStatusResponse.model_validate(awaiting.json())
    http['awaiting'] = {'status_code':awaiting.status_code, 'body':awaiting.json()}
    elapsed[0] = 1000
    if decision is not None:
        path, password = reviewer_file
        client.app.state.reviewer_auth = ReviewerAuth(path)
        reviewer = TestClient(client.app, client=('127.0.0.1',50000))
        try:
            recorded = reviewer.post('/api/v1/incidents/' + incident['incident_id'] + '/decision',
                json={'decision':decision,'reason':'Actual API with synthetic reviewer',
                      'timestamp':START,'simulation':True}, auth=('test_reviewer',password))
        finally:
            reviewer.close()
        assert recorded.status_code == 201, recorded.text
        assert recorded.json()['decider_id'] == 'TEST-REVIEWER-001'
    current = client.get(url, headers=AUTH)
    assert current.status_code == 200
    IncidentStatusResponse.model_validate(current.json())
    http['decision'] = {'status_code':current.status_code, 'body':current.json()}
    if decision is None:
        elapsed[0] = 361000
        deadline_response = client.get(url, headers=AUTH)
        assert deadline_response.status_code == 200
        http['deadline_decision'] = {'status_code':200,'body':deadline_response.json()}
        final_body = {'status_event_id':incident['event_id'] + ':expired',
            'incident_id':incident['incident_id'], 'event_id':incident['event_id'],
            'status':'expired', 'timestamp':'2026-12-13T12:06:01.000Z',
            'error_code':'APPROVAL_EXPIRED', 'simulation':True}
        acknowledgement = client.post(url, json=final_body, headers=AUTH)
        assert acknowledgement.status_code == 201, acknowledgement.text
        http['final_status'] = {'status_code':201, 'body':acknowledgement.json()}
    result = run(incident=incident, http=http)
    assert domain_state(result)['approval_status'] == (decision or 'expired')
    assert_safe(result)
    if decision is not None:
        assert result['final']['decider_id'] == recorded.json()['decider_id']
        assert result['final']['submitted_at'] == recorded.json()['timestamp']
    else:
        assert result['final'] == acknowledgement.json()
        assert client.get(url,headers=AUTH).json()['workflow_status'] == 'expired'
