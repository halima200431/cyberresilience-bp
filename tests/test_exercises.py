import json
import pytest
from simulation import exercise as ex, transport, review


def row(t,ai,rule):
    return dict(scenario='sample',T0=13,T3=112 if t>=112 else None,historical=t,
                decisions={'V8.1':ai,'SIEM':rule},available_utc='test')


def test_causal_timing():
    r=[row(30,True,False),row(60,True,False),row(90,False,True),row(120,True,True)]
    prefix=ex.metrics(r[:2])
    assert not prefix['pairs'] and prefix['episodes']['sample']['T3'] is None
    m=ex.metrics(r)
    assert m['MTTD_ai_s']==47 and m['MTTD_rule_s']==77 and m['episodes']['sample']['lead_s']==52
    assert ex.metrics([r[0],r[2],r[3]])['pairs']==0


def test_false_positive_is_not_t2():
    item=dict(scenario='Friday',T0='03:56',T3=None,historical='03:56',truth='BENIGN',
              decisions={'P99':True,'RF E0':False},available_utc='test')
    m=ex.metrics([item])['episodes']['Friday']
    assert m['T2'] is None and m['false_positives']=={'P99':1}


def test_no_decision_from_annotation():
    r=dict(simulation=True,execution_allowed=False,kind='DDoS',truth='DDoS',decisions={'RF E0':False})
    assert not list(review.candidates([r]))
    r['execution_allowed']=True
    with pytest.raises(ValueError):
        list(review.candidates([r]))


def test_index_scope_and_dedup(tmp_path,monkeypatch):
    uid='a'*32
    with pytest.raises(ValueError):
        transport.query('../')
    data=dict(event_id=uid+'-0001',run_id=uid,available_utc=ex.now(),simulation=True,execution_allowed=False)
    monkeypatch.setenv('SPLUNK_ENABLED','true')
    monkeypatch.setenv('SPLUNK_INDEX',transport.INDEX)
    monkeypatch.setenv('SPLUNK_HEC_URL','https://127.0.0.1:8088/services/collector/event')
    sent=[]
    monkeypatch.setattr(transport,'send_envelopes',sent.extend)
    assert transport.publish(tmp_path,[data]) and transport.publish(tmp_path,[data])
    assert len(sent)==1 and not (tmp_path/'indexed.json').exists()
    assert sent[0]['source']=='resilix:exercise'


def test_ui(tmp_path,monkeypatch):
    from streamlit.testing.v1 import AppTest
    monkeypatch.setattr(ex,'RUNS',tmp_path)
    a=AppTest.from_file(str(ex.ROOT/'app/soc_live.py'),default_timeout=40)
    a.session_state['studio_nav']='Simulations de sécurité'
    a.run()
    assert not a.exception and any(x.label=='Démarrer la simulation' for x in a.button)


@pytest.mark.parametrize('kind,scenario',[('WEB','wheeler'),('DDoS','Friday')])
def test_isolated_opa(tmp_path,monkeypatch,kind,scenario):
    if not __import__('os').getenv('RESILIX_TEST_EXERCISES'):
        pytest.skip('local exercise evidence and OPA required')
    source=next(p for p in ex.history() if ex.read(p)['kind']==kind and ex.read(p)['status']=='Terminé')
    uid=source.parent.name
    data=next(r for r in review.candidates(ex.events(source.parent)) if r['scenario']==scenario)
    monkeypatch.setattr(ex,'RUNS',tmp_path)
    folder=ex.directory(uid)
    folder.mkdir()
    ex.save(folder/'state.json',ex.read(source))
    ex.save(folder/'event-0001.json',data)
    for k in ('SIMULATION_MODE','SPLUNK_ENABLED','SOAR_DISPATCH_ENABLED','OPA_URL','OPA_DECISION_PATH'):
        monkeypatch.setenv(k,'')
    out=review.review(uid,scenario,'medium','Test automatisé de contrat uniquement',True)
    assert out['evaluation']['opa_decision']['execution_allowed'] is False
    assert out['T4'] and out['T5'] and not out['T6'] and not out['T7']
    assert out['evaluation']['assessment']['risk_score']==(12 if kind=='WEB' else 16)
