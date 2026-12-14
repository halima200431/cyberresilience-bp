"""RESILIXAI-165: simulated exported n8n graph, not a real n8n execution.

Code/IF/Switch/response expressions come from the committed workflow. HTTP and
Wait are substituted. The final tests additionally use real FastAPI in process,
a temporary SQLite database and mocked (or explicitly enabled live) OPA.
"""
import copy
import json
import os
from pathlib import Path
import shutil
import subprocess

import pytest
from jsonschema import Draft202012Validator, FormatChecker

from api.schemas import validator
from api.soc_grc import SocEvaluationResponse
from test_soc_grc_integration import AUTH, client, model, mock_opa, store

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / 'soar/workflows/incident-intake.json'
CONTRACTS = ROOT / 'docs/contracts'
OPENAPI = json.loads((CONTRACTS / 'openapi.json').read_text(encoding='utf-8-sig'))
GOLDEN = json.loads((CONTRACTS / 'examples/golden-path.json').read_text(encoding='utf-8-sig'))
WEB = json.loads((CONTRACTS / 'examples/qualified-web-v81.json').read_text(encoding='utf-8-sig'))
NODE = shutil.which('node')


def schema(name, value):
    Draft202012Validator(OPENAPI['components']['schemas'][name],
                         format_checker=FormatChecker()).validate(value)


def run(**args):
    assert NODE, 'Node.js is required to execute exported n8n Code nodes'
    result = subprocess.run([NODE, str(ROOT / 'tests/soar_workflow_runner.cjs')],
                            input=json.dumps(args), text=True, encoding='utf-8',
                            capture_output=True, timeout=15, cwd=ROOT)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


@pytest.fixture
def scenario():
    # Synthetic, schema-checked fixture already maintained by the GRC owner.
    evaluation = copy.deepcopy(WEB['expected_evaluation'])
    SocEvaluationResponse.model_validate(evaluation)
    return copy.deepcopy(evaluation['soar_payload']), evaluation


def assert_safe(result):
    final = result['final']
    assert final['simulation'] is True
    assert final['human_approval_required'] is True
    assert final['execution_allowed'] is False
    assert final['automatic_activation'] is False
    handoff = final['backend_handoff']
    assert handoff['identity_verified'] is False
    assert handoff['transmission_allowed'] is False
    assert handoff['delivery_status'] == 'not_sent'
    assert 'decider_id' not in json.dumps(handoff)
    assert 'PRIVATE-RESUME-URL' not in json.dumps(handoff)
    assert 'TEST-SECRET' not in json.dumps(handoff)
    assert 'headers' not in json.dumps(handoff)
    assert 'Wait - Human Approval' not in result['trace'] or final['approval_status'] in ('approved','rejected','invalid','expired')
    if 'Wait - Human Approval' in result['trace']:
        resumed = result['trace'][result['trace'].index('Wait - Human Approval') + 1:]
        assert not any(name.startswith('Respond ') for name in resumed)
        assert result['trace'][-1] == 'Prepare Final Backend Handoff'
        assert result['trace'].count('Prepare Initial Backend Handoff') == 1
        assert 'Route Initial State' not in resumed


@pytest.mark.parametrize('decision,status', [('approved','approved_simulation'), ('rejected','rejected_by_human')])
def test_human_decision(scenario, decision, status):
    incident, evaluation = scenario
    result = run(incident=incident, evaluation=evaluation,
                 submission={'decision':decision, 'reason':'  Revue simulée justifiée  '})
    assert result['final']['final_status'] == status
    assert result['final']['reason'] == 'Revue simulée justifiée'
    assert_safe(result)
    schema('WebhookAck', result['response']['body'])
    assert result['response']['status'] == 200
    request = result['final']['backend_handoff']['decision_request']
    assert request['path'] == f"/api/v1/incidents/{incident['incident_id']}/decision"
    schema('HumanDecisionRequest', request['body'])
    assert request['body']['timestamp'] == result['final']['submitted_at']
    pending = result['outputs']['Prepare Human Approval']
    assert pending['approval_timeout_seconds'] == 300
    assert pending['approval_status'] == 'pending'
    initial = result['outputs']['Prepare Initial Backend Handoff']
    assert initial['backend_handoff']['decision_request'] is None
    assert initial['backend_handoff']['workflow_state']['approval_status'] == 'pending'
    assert result['outputs']['Prepare Final Backend Handoff'] == result['final']
    assert len(result['requests']) == 1
    assert result['requests'][0] == {
        'url':'http://host.docker.internal:8000/api/v1/grc/incidents/evaluate',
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
    assert result['final']['backend_handoff']['decision_request'] is None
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
    result = run(incident=incident, evaluation=evaluation, submission=submission)
    assert result['final']['final_status'] == 'blocked'
    assert result['final']['decision'] is None
    assert result['final']['backend_handoff']['decision_request'] is None
    validator('error').validate(result['final']['backend_handoff']['error_response'])
    assert_safe(result)


@pytest.mark.parametrize('wait_ms,expired,submission', [
    (300000, True, {}), (300001, True, {}),
    (300000, False, {'submittedAt':'2026-12-13T12:00:01Z'}),
    (300001, False, {}),
])
def test_expiration_including_backdated_submission(scenario, wait_ms, expired, submission):
    incident, evaluation = scenario
    result = run(incident=incident, evaluation=evaluation, wait_ms=wait_ms,
                 expired=expired, submission=submission)
    assert result['final']['final_status'] == 'expired'
    assert result['final']['backend_handoff']['decision_request'] is None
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
    result = run(incident=incident, evaluation=evaluation)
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


def test_final_handoff_is_terminal_and_human_results_stay_after_wait():
    _, edges = workflow_graph()
    assert not edges['Prepare Final Backend Handoff']
    assert descendants(edges, 'Wait - Human Approval') == {
        'Validate Human Decision', 'Route Human Decision', 'Record Approved Decision',
        'Record Rejected Decision', 'Block Invalid Decision', 'Prepare Final Backend Handoff'}
    for source in ('Record Approved Decision', 'Record Rejected Decision', 'Block Invalid Decision'):
        assert edges[source] == {'Prepare Final Backend Handoff'}
    initial_sources = {source for source, targets in edges.items()
                       if 'Prepare Initial Backend Handoff' in targets}
    assert initial_sources == {'Prepare Human Approval', 'No Crisis Escalation',
                               'Prepare Unavailable Error', 'Prepare Invalid Context Error'}
    assert edges['Prepare Initial Backend Handoff'] == {'Route Initial State'}
    assert edges['Route Initial State'] == {
        'Respond Accepted', 'Respond No Escalation', 'Respond Dependency Error'}


def test_initial_and_final_handoff_preserve_the_same_preparation_contract():
    nodes, _ = workflow_graph()
    # Two graph-isolated nodes deliberately share the preparation logic.
    assert nodes['Prepare Initial Backend Handoff']['parameters'] == nodes['Prepare Final Backend Handoff']['parameters']


def test_preserve_sprint2_export_and_safety():
    workflow = json.loads(WORKFLOW.read_text(encoding='utf-8'))
    nodes = {n['name']:n for n in workflow['nodes']}
    assert len(nodes) == 27
    assert workflow['active'] is False
    assert nodes['Webhook']['parameters']['authentication'] == 'headerAuth'
    assert nodes['Webhook']['parameters']['path'] == 'resilix-incident'
    assert nodes['Wait - Human Approval']['parameters']['incomingAuthentication'] == 'basicAuth'
    assert nodes['Wait - Human Approval']['parameters']['limitWaitTime'] is True
    assert nodes['Identify Business Service']['parameters']['genericAuthType'] == 'httpBearerAuth'
    assert [n['name'] for n in workflow['nodes'] if n['type'].endswith('.httpRequest')] == ['Identify Business Service']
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
    handoff = run(node='Prepare Initial Backend Handoff', input=pending)['final']['backend_handoff']
    assert handoff['workflow_state']['processing_status'] == 'awaiting_approval'
    assert handoff['workflow_state']['approval_status'] == 'pending'
    assert handoff['workflow_state']['recorded_at'] == pending['approval_requested_at']
    assert handoff['decision_request'] is None
    assert handoff['error_response'] is None
    assert handoff['transmission_allowed'] is False
    assert 'PRIVATE-RESUME-URL' not in json.dumps(handoff)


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
    assert result['final']['risk_score'] == evaluation['assessment']['risk_score'] == 16
    assert result['final']['risk_assessment_level'] == evaluation['assessment']['risk_level'] == 'critical'
    assert result['final']['rto_minutes'] == 240
    assert result['final']['rpo_minutes'] == 60
    assert result['final']['final_status'] == ('approved_simulation' if severity == 'critical' else 'no_crisis_escalation')
    assert_safe(result)
