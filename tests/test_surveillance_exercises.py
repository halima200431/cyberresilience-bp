"""IA & SOC -> Surveillance bancaire shows the isolated exercise channel with values from run files."""
from streamlit.testing.v1 import AppTest
from simulation import exercise as ex, prealert
from test_exercise_prealert import web_row, ddos_row, WEB_CONTRACT, DDOS_CONTRACT


def make_run(root, kind, rows, contract):
    uid = rows[0]['run_id']
    folder = root / uid
    folder.mkdir()
    for r in rows:
        ex.save(folder / f"event-{r['seq']:04}.json", r)
    ex.save(folder / 'state.json', dict(run_id=uid, kind=kind, started=ex.now(), status='Terminé', completed=len(rows),
                                        contract=contract, simulation=True, execution_allowed=False, independent_test=False, bank={}))
    for a in prealert.detect(rows, contract):
        ex.save(folder / f"alert-{a['scenario']}-{a['episode']:02}.json", a)


def test_surveillance_page_shows_prealert_and_ddos_alert(tmp_path, monkeypatch):
    web = [web_row(1, .01, False), web_row(2, .9731, True)]
    for r in web:
        r.update(logical_s=r['historical'] - 1_000_050, main_ms=1.0)
    ddos = [ddos_row(1, 0, False, 0.), ddos_row(2, 1, True, 1.)]
    for r, phase in zip(ddos, 'AB'):
        r.update(phase=phase, main_ms=1.0, processing_ms=2.0, truth='BENIGN' if phase == 'A' else 'DDoS')
    make_run(tmp_path, 'WEB', web, dict(WEB_CONTRACT, total=2))
    make_run(tmp_path, 'DDoS', ddos, dict(DDOS_CONTRACT, total=2, eligible=2))
    monkeypatch.setattr(ex, 'RUNS', tmp_path)
    a = AppTest.from_file(str(ex.ROOT / 'app/soc_live.py'), default_timeout=60)
    a.session_state['studio_nav'] = 'IA & SOC'
    a.run()
    assert not a.exception
    values = {m.label: m.value for m in a.metric}
    assert values['État · exercice WEB'] == 'Préalerte expérimentale'
    assert values['État · exercice DDoS'] == 'Alerte DDoS expérimentale'
    assert values['Dernier score calculé'] == '0.973100'
    assert values['Seuil de décision V8.1'] == repr(prealert.THRESHOLD)
    assert values['Classés DDoS'] == '1' and values['Classés BENIGN'] == '1'
    text = ' '.join(w.value for w in a.warning)
    assert 'Signal précurseur WEB — qualification SOC requise.' in text and 'Alerte DDoS expérimentale' in text
    assert any(s.value == 'Canal expérimental isolé' for s in a.subheader)
    assert any(b.label == 'Démarrer la simulation WEB' for b in a.button)


def test_bank_counters_are_not_merged_with_exercise_counters(tmp_path, monkeypatch):
    from app.integration import Client
    from api.live_soc import snapshot
    ddos = [ddos_row(1, 0, True, 1.), ddos_row(2, 1, True, 1.)]
    for r in ddos:
        r.update(phase='B', main_ms=1.0, processing_ms=2.0)
    make_run(tmp_path, 'DDoS', ddos, dict(DDOS_CONTRACT, total=2, eligible=2))
    monkeypatch.setattr(ex, 'RUNS', tmp_path)
    d = snapshot(tmp_path / 'empty-runtime')
    d['rf']['bank_experiment'] = dict(status='BANK_EXPERIMENT_SCORED', scores=[{'label': 'BENIGN', 'score': 0.0}],
                                      scored_flows=1, capture_end_utc='2026-12-15T10:00:00+00:00')
    monkeypatch.setattr(Client, 'get', lambda *a, **k: d)
    monkeypatch.setenv('API_TOKEN', 'test-token')
    a = AppTest.from_file(str(ex.ROOT / 'app/soc_live.py'), default_timeout=60)
    a.session_state['studio_nav'] = 'IA & SOC'
    a.run()
    assert not a.exception
    values = {m.label: m.value for m in a.metric}
    assert values['Flux scorés'] == '1' and values['Classe DDoS (modèle)'] == '0'
    assert values['Flux scorés · exercice'] == '2' and values['Classés DDoS'] == '2'
