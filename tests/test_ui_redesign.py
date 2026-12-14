"""UI smoke tests use empty synthetic responses; no service or attack traffic."""
from pathlib import Path
from unittest.mock import patch
from streamlit.testing.v1 import AppTest
from app.integration import APIError
ROOT=Path(__file__).resolve().parents[1]

def nav(app,page,sub=None):
    app.radio(key='studio_nav').set_value(page).run(timeout=30)
    if sub:
        key={'IA & SOC':'soc','Incidents':'incidents','GRC & OPA':'grc'}[page]
        app.radio(key='studio_sub_widget_'+key).set_value(sub).run(timeout=30)
    return app

def empty(self,path,**params):
    return {'status':'ok'} if path=='/health' else []

def test_empty_overview_and_navigation(monkeypatch):
    monkeypatch.setenv('API_TOKEN','synthetic-ui-only')
    with patch('app.integration.Client.get',empty):
        app=AppTest.from_file(str(ROOT/'app/main.py')).run(timeout=30)
        assert not app.exception
        assert len(app.metric)==4
        assert app.radio(key='studio_nav').options==['Accueil','Overview','IA & SOC','Incidents','GRC & OPA','Rapports','Continuité']
        for page,sub in [('Overview',None),('Rapports',None),('IA & SOC','Surveillance SOC'),('Incidents','Dossiers & corrélation'),('GRC & OPA','Évaluation GRC / BIA'),('GRC & OPA','Décisions OPA'),('Incidents','SOAR & revue humaine'),('IA & SOC','Simulation RF / V8.1'),('Continuité',None)]:
            nav(app,page,sub)
            assert not app.exception,page

def test_backend_unavailable_does_not_expose_credentials(monkeypatch):
    monkeypatch.setenv('API_TOKEN','synthetic-ui-private')
    with patch('app.integration.Client.get',side_effect=APIError('unavailable')):
        app=AppTest.from_file(str(ROOT/'app/main.py')).run(timeout=30)
        assert not app.exception
        nav(app,'Overview')
        assert app.warning
        assert all('synthetic-ui-private' not in x.value for x in app.warning)
        assert any('laboratoire bancaire' in x.label for x in app.expander)
        assert not app.exception

def test_table_literal_search(monkeypatch):
    monkeypatch.setenv('API_TOKEN','synthetic-ui-only')
    def data(self,path,**params):
        if path=='/health':return {'status':'ok'}
        if path=='/api/v1/alerts':return [{'alert_id':'ALT-[x]','severity':'high','timestamp':'2026-12-14T12:00:00Z'}]
        return []
    with patch('app.integration.Client.get',data):
        app=AppTest.from_file(str(ROOT/'app/main.py')).run(timeout=30)
        nav(app,'Overview')
        assert not app.exception

from datetime import date
import pytest
from app.components.ui import filter_rows

@pytest.mark.parametrize('query,field,value,count',[
 ('[x]','Tous','Tous',1),('.*','Tous','Tous',0),('','severity','high',1),
 ('','detector','baseline',0),('alt','Tous','Tous',2),
])
def test_filters_are_literal_and_scoped(query,field,value,count):
    rows=[{'alert_id':'ALT-[x]','severity':'high','timestamp':'2026-12-14T12:00:00Z'}, {'alert_id':'ALT-2','severity':'low','timestamp':'2026-12-13T12:00:00Z'}]
    assert len(filter_rows(rows,query,field,value))==count

def test_date_filter_excludes_missing_and_preserves_input():
    rows=[{'timestamp':'2026-12-14T12:00:00Z'}, {'timestamp':'invalid'}, {'timestamp':'2026-12-13T12:00:00Z'}]
    assert filter_rows(rows,start=date(2026,12,14),end=date(2026,12,14))==[rows[0]]
    assert len(rows)==3

import json
from grc.bia_risk_link import get_risk_context

def test_populated_read_views_preserve_backend_status(monkeypatch):
    monkeypatch.setenv('API_TOKEN','synthetic-ui-only')
    golden=json.loads((ROOT/'docs/contracts/examples/golden-path.json').read_text(encoding='utf-8-sig'))
    context=get_risk_context('RISK-001')
    evaluation={'context':context,'assessment':{'impact':4,'probability':4,'risk_score':16},'opa_decision':golden['expected_opa_decision']}
    def response(self,path,**params):
        if path=='/health':return {'status':'ok'}
        if path=='/api/v1/alerts':return [golden['alert']]
        if path=='/api/v1/dashboard/incidents':return [golden['incident']]
        if path.endswith('/evaluation'):return evaluation
        if path.endswith('/status'):return {'dispatch_status':'disabled','workflow_status':'pending_dispatch','decision':None,'simulation':True,'execution_allowed':False}
        if '/context' in path:return context
        return []
    with patch('app.integration.Client.get',response),patch('app.integration.Client.post',side_effect=AssertionError('Read navigation must not write')):
        app=AppTest.from_file(str(ROOT/'app/main.py')).run(timeout=30)
        for page,sub in [('Overview',None),('Incidents','Dossiers & corrélation'),('GRC & OPA','Évaluation GRC / BIA'),('GRC & OPA','Décisions OPA'),('Incidents','SOAR & revue humaine'),('Continuité',None)]:
            nav(app,page,sub)
            assert not app.exception,page
            assert not app.error,page
        nav(app,'Incidents','SOAR & revue humaine')
        assert 'disabled' in [m.value for m in app.metric]
        assert not app.text_input  # No approval form without an accepted ACK.


def test_theme_preserves_navigation_without_writes(monkeypatch):
    monkeypatch.setenv('API_TOKEN','synthetic-ui-only')
    with patch('app.integration.Client.get',empty),patch('app.integration.Client.post',side_effect=AssertionError('Theme must not write')):
        app=AppTest.from_file(str(ROOT/'app/main.py')).run(timeout=30)
        nav(app,'Overview')
        before=[m.value for m in app.metric]
        app.radio(key='studio_theme').set_value('dark').run(timeout=30)
        assert not app.exception
        assert app.radio(key='studio_nav').value=='Overview'
        assert [m.value for m in app.metric]==before
        assert any('color-scheme:dark' in m.value for m in app.markdown)
        app.radio(key='studio_theme').set_value('light').run(timeout=30)
        assert any('color-scheme:light' in m.value for m in app.markdown)


def test_home_navigation_buttons(monkeypatch):
    monkeypatch.setenv('API_TOKEN','synthetic-ui-only')
    with patch('app.integration.Client.get',empty),patch('app.integration.Client.post',side_effect=AssertionError('Navigation must not write')):
        app=AppTest.from_file(str(ROOT/'app/main.py')).run(timeout=30)
        app.button(key='hero_incident').click().run(timeout=30)
        assert not app.exception
        assert app.radio(key='studio_nav').value=='Incidents'
        assert app.radio(key='studio_sub_widget_incidents').value=='Dossiers & corrélation'
