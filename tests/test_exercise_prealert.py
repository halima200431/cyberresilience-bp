"""Causal pre-alerts (V8.1) and DDoS alerts (RF E0) in isolated exercises.

Unit tests use synthetic rows only to exercise the decision contract; they never produce
demonstration evidence. Integration tests (RESILIX_TEST_EXERCISES=1) reuse completed local runs.
"""
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from simulation import exercise as ex, prealert, review, transport

TH = prealert.THRESHOLD
WEB_CONTRACT = dict(model=prealert.V81_SHA, threshold=TH, hold_s=120, sources={'source.csv': 'sha'})
DDOS_CONTRACT = dict(model=prealert.RF_SHA, base=78, sources={'train.csv': 'sha'})


def web_row(i, score, on, rule=False, scenario='s', run='a' * 32):
    end = 1_000_020 + 30 * i
    raw = int(score > TH)
    obs = dict(scenario=scenario, start=end - 30, end=end, **{k: 1.0 for k in prealert.FEATURES_V81})
    event = dict(version='8.1', scenario=scenario, window_end=end, score=score, threshold=TH, hold_seconds=120,
                 mode='ai', raw_priority=raw, ai_priority=int(on), rule=int(rule), priority=int(on),
                 action_mode='human_review', replay=True)
    return dict(seq=i, run_id=run, event_id=f'{run}-{i:04}', kind='WEB', scenario=scenario, historical=end,
                observation=obs, scores={'V8.1': score}, decisions={'V8.1': on, 'SIEM': rule, 'RF V8': False, 'LSTM': False},
                inference=dict(time=end, sourcetype='resilix:v81:score', event=event), simulation=True,
                execution_allowed=False, available_utc=ex.now(), T0=None, T3=None, processing_ms=1.0)


def ddos_row(i, minute, ddos, score, run='b' * 32):
    return dict(seq=i, run_id=run, event_id=f'{run}-{i:04}', kind='DDoS', scenario='Friday',
                historical=f'2017-07-07T04:{minute:02}', observation={f'f{k}': 1.0 for k in range(78)},
                scores={'RF E0': score}, decisions={'RF E0': ddos, 'HistGradientBoosting': ddos, 'XGBoost': ddos, 'P99': False},
                simulation=True, execution_allowed=False, available_utc=ex.now(), truth='DDoS')


def test_prealert_before_rule_without_siem():
    rows = [web_row(1, .1, False), web_row(2, .95, True), web_row(3, .5, True), web_row(4, .99, True, rule=True)]
    found = list(prealert.detect(rows, WEB_CONTRACT))
    assert len(found) == 1 and found[0]['admissible'] and found[0]['seq'] == 2
    assert found[0]['corroboration']['SIEM'] is False and found[0]['hold_until'] == rows[1]['historical'] + 120
    assert found[0]['message'] == prealert.WEB_MESSAGE and found[0]['sourcetype'] == prealert.PREALERT_TYPE
    assert [r['seq'] for r in review.candidates(rows, WEB_CONTRACT)] == [2]


def test_threshold_is_strict_and_never_changed():
    rows = [web_row(1, TH, False)]
    assert rows[0]['inference']['event']['raw_priority'] == 0
    assert not list(prealert.detect(rows, WEB_CONTRACT))
    tampered = web_row(1, .9, True)
    tampered['scores']['V8.1'] = .95  # displayed score different from the model output
    found = list(prealert.detect([tampered], WEB_CONTRACT))
    assert found and not found[0]['admissible'] and 'score_traceability' in found[0]['failed_checks']
    assert not list(review.candidates([tampered], WEB_CONTRACT))


def test_hold_does_not_create_new_prealerts_but_new_episode_does():
    rows = [web_row(1, .9, True), web_row(2, .1, True), web_row(3, .1, False), web_row(4, .9, True)]
    assert [a['episode'] for a in prealert.detect(rows, WEB_CONTRACT)] == [1, 2]


def test_wrong_model_or_missing_provenance_is_not_promoted():
    rows = [web_row(1, .9, True)]
    bad = dict(WEB_CONTRACT, model='0' * 64, sources={})
    found = list(prealert.detect(rows, bad))
    assert set(found[0]['failed_checks']) >= {'model_contract', 'provenance'} and not prealert.admissible(rows, bad)


def test_annotations_are_not_read():
    a, b = web_row(1, .9, True), web_row(1, .9, True)
    b.update(T0=123, T3=456, truth='attack', phase='B')
    strip = lambda x: {k: v for k, v in x.items() if k not in ('detected_utc', 'available_utc')}
    assert [strip(x) for x in prealert.detect([a], WEB_CONTRACT)] == [strip(x) for x in prealert.detect([b], WEB_CONTRACT)]


def test_ddos_episodes_and_return_to_normal():
    rows = [ddos_row(1, 0, False, 0.), ddos_row(2, 1, True, 1.), ddos_row(3, 2, True, .9),
            ddos_row(4, 3, False, 0.), ddos_row(5, 7, False, .1)]
    found = list(prealert.detect(rows, DDOS_CONTRACT))
    assert len(found) == 1 and found[0]['admissible'] and found[0]['sourcetype'] == prealert.ALERT_TYPE
    rows.append(ddos_row(6, 9, True, .8))  # false positive after quiet period opens a new, visible episode
    assert [a['episode'] for a in prealert.detect(rows, DDOS_CONTRACT)] == [1, 2]


def test_ddos_label_leakage_blocks_alert():
    row = ddos_row(1, 0, True, 1.)
    row['observation'] = dict(list(row['observation'].items())[:77], Label=1.0)
    found = list(prealert.detect([row], DDOS_CONTRACT))
    assert not found[0]['admissible'] and 'label_leakage' in found[0]['failed_checks']


def test_alert_envelope_scope_and_query(tmp_path, monkeypatch):
    uid = 'c' * 32
    alert = list(prealert.detect([web_row(1, .9, True, run=uid)], WEB_CONTRACT))[0]
    env = transport.envelope(alert)
    assert env['sourcetype'] == prealert.PREALERT_TYPE and env['index'] == transport.INDEX
    with pytest.raises(ValueError):
        transport.envelope(dict(alert, sourcetype='resilix:v81:score'))
    with pytest.raises(ValueError):
        transport.envelope(dict(alert, execution_allowed=True))
    assert 'sourcetype="resilix:exercise:prealert"' in transport.alert_query(uid)
    sent = []
    monkeypatch.setattr(transport, 'send_envelopes', sent.extend)
    cfg = dict(SPLUNK_ENABLED='true', SPLUNK_INDEX=transport.INDEX,
               SPLUNK_HEC_URL='https://127.0.0.1:8088/services/collector/event')
    assert transport.publish(tmp_path, [alert], cfg) and transport.publish(tmp_path, [alert], cfg)
    assert len(sent) == 1
    assert not transport.publish(tmp_path, [alert], dict(cfg, SPLUNK_HEC_URL='https://splunk.example:8088/x'))


def completed(kind):
    for p in ex.history():
        s = ex.read(p)
        if s['kind'] == kind and s['status'] == 'Terminé' and s.get('alerts'):
            return p.parent
    pytest.skip('completed local run with alerts required')


@pytest.mark.parametrize('kind', ['WEB', 'DDoS'])
def test_completed_run_prealerts_match_model_outputs(kind):
    if not os.getenv('RESILIX_TEST_EXERCISES'):
        pytest.skip('local exercise evidence required')
    folder = completed(kind)
    state, rows, saved = ex.read(folder / 'state.json'), ex.events(folder), ex.alerts(folder)
    again = list(prealert.detect(rows, state['contract']))
    assert [a['event_id'] for a in again] == [a['event_id'] for a in saved]
    for a in saved:
        src = next(r for r in rows if r['event_id'] == a['source_event'])
        assert a['admissible'] and a['score'] == src['scores']['V8.1' if kind == 'WEB' else 'RF E0']
        if kind == 'WEB':
            assert a['score'] > TH and src['inference']['event']['raw_priority'] == 1


class Ack(BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        out = json.dumps(dict(event_id=body['event_id'], incident_id=body['incident_id'], status='accepted', simulation=True)).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *args):
        pass


def test_full_chain_ddos_to_human_approval(tmp_path, monkeypatch):
    """Alert -> SOC qualification -> GRC/BIA -> OPA -> SOAR (local stub) -> human decision."""
    if not os.getenv('RESILIX_TEST_EXERCISES'):
        pytest.skip('local exercise evidence and OPA required')
    from api.reviewer_auth import hash_password
    source = completed('DDoS')
    uid = source.name
    monkeypatch.setattr(ex, 'RUNS', tmp_path)
    folder = ex.directory(uid)
    folder.mkdir()
    for f in source.glob('*.json'):
        (folder / f.name).write_bytes(f.read_bytes())
    server = HTTPServer(('127.0.0.1', 0), Ack)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    accounts = tmp_path / 'reviewers.json'
    accounts.write_text(json.dumps({'reviewer': {'password_hash': hash_password('local-test-password'),
                                                 'decider_id': 'REV-TEST', 'role': 'crisis_reviewer', 'enabled': True}}))
    for k in ('SIMULATION_MODE', 'SPLUNK_ENABLED', 'SOAR_DISPATCH_ENABLED', 'OPA_URL', 'OPA_DECISION_PATH'):
        monkeypatch.setenv(k, '')
    monkeypatch.setenv('EXERCISE_N8N_ENABLED', 'true')
    monkeypatch.setenv('EXERCISE_N8N_URL', f'http://127.0.0.1:{server.server_port}/webhook/resilix-incident')
    monkeypatch.setenv('EXERCISE_N8N_TOKEN', 'local-test-token')
    monkeypatch.setenv('REVIEWER_ACCOUNTS_PATH', str(accounts))
    try:
        out = review.review(uid, 'Friday', 'critical', 'Saturation simulée du portail, impact documenté pour test', True, dispatch=True)
        assert out['soar'] == 'accepted' and out['T6'] and out['evaluation']['opa_decision']['execution_allowed'] is False
        assert (folder / 'qualification-Friday.json').exists()
        review.decide(uid, 'Friday', 'reviewer', 'local-test-password', 'approved', 'Test automatisé de contrat')
    finally:
        server.shutdown()
    final = ex.read(folder / 'review-Friday.json')
    assert final['T7'] and final['human']['decision'] == 'approved' and final['execution_allowed'] is False
    assert final['T4'] <= final['T5'] <= final['T6'] <= final['T7']
