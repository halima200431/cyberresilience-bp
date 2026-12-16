import pandas as pd
from app import science as s
from streamlit.testing.v1 import AppTest

def test_aging_hold_and_gaps():
    now=pd.Timestamp('2026-12-15T10:00:00Z')
    def row(age,score):
        return dict(window_end_utc=(now-pd.Timedelta(seconds=age)).isoformat(),scored_utc=now.isoformat(),score=score)
    rows=s.observations([row(210,.9),row(180,.4),row(120,.8),row(90,.81),row(60,.1)],now,.8)
    assert [x['recent'] for x in rows]==[False,True,True,True,True]
    assert [x['prioritaire'] for x in rows]==[False,False,False,True,True]

def test_replay_totals_and_pairs():
    d=s.read('reseau')
    for r in d['methods'].values():
        assert sum(r[k] for k in ['TN','FP','FN','TP'])==d['evaluated']
        assert r['anticipés']+r['manqués']==2
    t=s.timeline(d)
    assert (t.T3-t.T1==t.marge_s).all()
    assert (t.T2-t.T1).mean()==d['methods']['ai']['gain_s']
    e=s.read('ddos')
    assert e['temporal_training_matches']>0
    for r in e['methods'].values():
        assert sum(r[k] for k in ['TN','FP','FN','TP'])==e['kept']

def test_dashboard_both_tasks():
    app=AppTest.from_file(str(s.DATA.parents[1]/'app/soc_live.py'),default_timeout=35)
    app.session_state['studio_nav']='Performance IA'
    app.run()
    assert not app.exception
    assert len(app.get('plotly_chart'))>=3
    app.radio(key='benchmark_task').set_value('Classification DDoS').run()
    assert not app.exception and len(app.get('plotly_chart'))>=2
    app.radio(key='studio_theme').set_value('dark').run()
    app.radio(key='studio_nav').set_value('Overview').run()
    assert not app.exception

def test_idle_panel_keeps_archives_separate(monkeypatch):
    from app.integration import Client
    from api.live_soc import snapshot
    d=snapshot()
    d['health']['v81']['availability']='FRESH'
    end='2025-01-01T12:00:00Z'
    row=dict(window_end_utc=end,scored_utc='2025-01-01T12:01:30Z',score=.002,delay_seconds=90)
    d['v81'].update(current_scores=[row],history={'scores':[row]})
    d['rf']['bank_experiment']=dict(status='NO_DATA_BEARING_FLOWS',scores=[],scored_flows=0)
    d['rf_experimental_archive']=[dict(capture_end_utc=end,scores=[{'label':'BENIGN'}])]
    monkeypatch.setattr(Client,'get',lambda *args,**kwargs:d)
    app=AppTest.from_file(str(s.DATA.parents[1]/'app/soc_live.py'),default_timeout=35)
    app.session_state['studio_nav']='IA & SOC'
    app.run()
    assert not app.exception
    values={x.label:x.value for x in app.metric}
    assert values['Score de fenêtre']=='0.002000' and values['Flux scorés']=='1'
    assert any('Historique V8.1' in x.value and '0.002000' in x.value for x in app.markdown)
    assert values['Classe BENIGN (modèle)']=='1'
    assert values['Flux du lot courant']=='0'
