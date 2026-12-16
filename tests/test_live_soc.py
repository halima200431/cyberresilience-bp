import json
import sqlite3
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from api import live_soc as s
NOW=1797293500

def write(root,key,**kw):
    folder,scope,states,_=s.REPORTS[key]
    d={'schema_version':1,'scope':scope,'generated_utc':s.utc(NOW-10),'status':states[0]}
    d.update(kw);f=root/folder/'latest.json';f.parent.mkdir(parents=True,exist_ok=True);f.write_text(json.dumps(d));return f

def score(**kw):
    d={'scope':s.V81_SCOPE,'model_sha256':s.V81_SHA,'live_scoring_ready':False,'window_end_utc':s.utc(NOW-180),'scored_utc':s.utc(NOW-50),'conditional_snapshot_score':.0002,'transform_and_inference_ms':12,'window_end_to_score_seconds':130,'active_history_rows':2,'snapshot_zero_source_slots':30};d.update(kw);return d

def test_missing_reports(tmp_path):
    d=s.snapshot(tmp_path,NOW)
    assert all(r['availability']=='MISSING' for r in d['health'].values())
    assert d['pipeline']['window_count'] is None and not d['pipeline']['events'] and d['v81']['history']['availability']=='UNAVAILABLE'
    assert not d['live_scoring_ready'] and not d['rf_ready'] and not list(tmp_path.iterdir())

@pytest.mark.parametrize('key',['pipeline','features','coverage','v81','rf','rf_capture','rf_validation'])
def test_stale_excluded(tmp_path,key):
    write(tmp_path,key,generated_utc=s.utc(NOW-181),window_count=30)
    m,d=s.read_report(tmp_path,key,NOW);assert m['availability']=='STALE' and d=={}

@pytest.mark.parametrize('patch',[{'scope':'untrusted'},{'schema_version':2},{'generated_utc':'x'},{'generated_utc':s.utc(NOW+10)},{'status':'unknown'}])
def test_invalid_report(tmp_path,patch):
    write(tmp_path,'pipeline',**patch);assert s.read_report(tmp_path,'pipeline',NOW)[0]['availability']=='INVALID_OR_UNAVAILABLE'

def test_blocked_report(tmp_path):
    write(tmp_path,'pipeline',state='BLOCKED',windows=[{'start':NOW-60}]);d=s.snapshot(tmp_path,NOW)
    assert d['health']['pipeline']['availability']=='BLOCKED' and d['pipeline']['windows']==[]

def test_projection(tmp_path):
    src=dict.fromkeys(s.SOURCES,0);src['nginx']=5;src['suricata']=3
    write(tmp_path,'pipeline',state='RUNNING',window_count=1,counters={'total_inserted':'123'},latest_event_by_source={'nginx':s.utc(NOW-60)},windows=[{'start':NOW-60,'observed_source_counts':src,'quality_counts':{'CAPTURE_QUALITY':1}}],recent_observations=[{'source':'nginx','kind':'http_access','event_time':NOW-30,'fields':{'path':'/health','status':200,'request_id':'SECRET-ID','password':'SECRET-VAL','src_ip':'10.0.0.1'}},{'source':'nginx','kind':'http_access','event_time':NOW-29,'fields':{'path':'/account?secret=SECRET-QUERY'}}])
    write(tmp_path,'coverage',state='RUNNING',sources={'suricata':{'container':{'running':True},'read_usable':True,'continuity':{'state':'OBSERVED_OVERLAP_STABLE'}}},source_window_states={'OBSERVED_RECORDS_RECONCILED':3},authorized_zero_count=0)
    d=s.snapshot(tmp_path,NOW);p=d['pipeline'];assert p['total_inserted']==123 and p['windows'][0]['nginx']==5 and p['quality']=={'CAPTURE_QUALITY':1}
    assert p['events'][0]['health_check'] and p['events'][1]['health_check'] is False
    assert p['sources'][2]['stable_overlap'] and p['sources'][2]['records_in_windows']==3
    assert all(x not in json.dumps(d) for x in ('SECRET','10.0.0.1','/account'))

def test_v81_history(tmp_path):
    write(tmp_path,'v81',status='SNAPSHOT_EXPERIMENT',scores=[score(),score(model_sha256='other')],history_score_count=3,eligible_active_windows=1)
    path=tmp_path/'v81_qualified_snapshot/scores.sqlite3'
    with sqlite3.connect(path) as db:
        db.execute('CREATE TABLE scores (input_sha256 TEXT PRIMARY KEY, window_end INTEGER NOT NULL, payload TEXT NOT NULL)')
        for i,row in enumerate([score(),score(scored_utc=s.utc(NOW-30),conditional_snapshot_score=.0001),score(scope='wrong')]):db.execute('INSERT INTO scores VALUES (?,?,?)',(str(i),NOW-180,json.dumps(row)))
    before=path.read_bytes();d=s.snapshot(tmp_path,NOW);assert len(d['v81']['current_scores'])==1 and d['v81']['history']['scores'][0]['score']==.0001
    assert path.read_bytes()==before
    write(tmp_path,'v81',generated_utc=s.utc(NOW-181),scores=[score()]);d=s.snapshot(tmp_path,NOW)
    assert d['v81']['current_scores']==[] and len(d['v81']['history']['scores'])==1

@pytest.mark.parametrize('bad',[float('nan'),float('inf'),-1,1.1,True,'0.5'])
def test_bad_score(bad):assert s.v81_score(score(conditional_snapshot_score=bad)) is None

def test_offline_rf_separate(tmp_path):
    r={'scope':s.RF_SCOPE,'origin':'SYNTHETIC_FIXTURE_NOT_BANK_TRAFFIC','model_sha256':s.RF_SHA,'live_scoring_ready':False,'conditional_rf_score':.026,'predicted_label':'BENIGN','inference_ms':64.46,'scored_utc':s.utc(NOW-5000)}
    write(tmp_path,'rf_smoke',status='SYNTHETIC_RF_SMOKE_TEST',generated_utc=s.utc(NOW-5000),scores=[r,dict(r,origin='bank')],matched_features=52,different_features=25,missing_original_features=['Fwd Header Length.1'])
    d=s.snapshot(tmp_path,NOW);assert d['health']['rf_smoke']['availability']=='OFFLINE_ARTIFACT' and len(d['rf']['smoke_scores'])==1
    assert d['rf']['different_features']==25 and not d['rf_ready']

def test_endpoint_auth(tmp_path):
    app=FastAPI();app.state.token='secret-test';s.register_live_soc(app,tmp_path)
    with TestClient(app) as c:
        path='/api/v1/live/overview';assert c.get(path).status_code==401;assert c.get(path,headers={'Authorization':'Bearer wrong'}).status_code==401
        assert c.get(path,headers={'Authorization':'Bearer secret-test'}).json()['scope']=='LOCAL_BANK_SOC_READ_ONLY'
        assert c.post(path,headers={'Authorization':'Bearer secret-test'}).status_code==405

def test_existing_routes_preserved(tmp_path):
    from api.main import create_app
    old=create_app();new=s.register_live_soc(create_app(),tmp_path)
    paths=lambda app:{(r.path,tuple(sorted(r.methods or []))) for r in app.routes if hasattr(r,'methods')}
    assert paths(new)-paths(old)=={('/api/v1/live/overview',('GET',))}
    assert paths(old)<=paths(new)

def test_ui_entrypoint():
    import ast
    from pathlib import Path
    root=Path(__file__).resolve().parents[1]
    text=(root/'app/soc_live.py').read_text(encoding='utf-8');ast.parse(text)
    assert 'st.fragment' in text and "workspaces.render('SOAR et revue humaine'" in text
    assert "client().get('/api/v1/live/overview')" in text


def test_rf_capture_superseded_only_when_bank_rf_is_fresh(tmp_path):
    write(tmp_path,'rf_capture',generated_utc=s.utc(NOW-500))
    assert s.snapshot(tmp_path,NOW)['health']['rf_capture']['availability']=='STALE'
    write(tmp_path,'rf_bank')
    h=s.snapshot(tmp_path,NOW)['health']
    assert h['rf_bank']['availability']=='FRESH' and h['rf_capture']['availability']=='SUPERSEDED' and h['rf_capture']['superseded_by']=='rf_bank'


def test_v81_blocked_report_distinguished_from_invalid(tmp_path):
    write(tmp_path,'v81',status='BLOCKED')
    result=s.snapshot(tmp_path,NOW)
    assert result['health']['v81']['availability']=='BLOCKED'
    assert result['v81']['scorer_status']=='BLOCKED'
    assert result['v81_review']['status']=='BLOCKED'

def test_v81_no_active_windows_diagnostics(tmp_path):
    write(tmp_path,'v81',status='NO_ELIGIBLE_ACTIVE_WINDOWS',
          scores=[],window_states={'EMPTY_RECONCILED_NOT_SCORED':30},
          reasons={},new_scores=0)
    result=s.snapshot(tmp_path,NOW)
    assert result['v81']['scorer_status']=='NO_ELIGIBLE_ACTIVE_WINDOWS'
    assert result['v81']['window_states']=={'EMPTY_RECONCILED_NOT_SCORED':30}
    assert result['v81']['new_scores']==0
    assert result['v81']['current_scores']==[]
