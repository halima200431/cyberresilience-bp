"""Integration tests: real FastAPI/SQLite, tiny test RF, simulated OPA/n8n transports."""
import csv
import io
import json
import pytest
import httpx
from app.integration import (Client, APIError, FEATURES, historical_records, normalize_scores,
    qualify, rf_request, read_rf_csv, incident_id, continuity, local_url)
from test_soc_grc_integration import client, model, mock_opa, AUTH, v81
from test_soar_backend import dispatch
from api.reviewer_auth import hash_password, ReviewerAuth


def test_historical_demo_sources():
    for name in ('wheeler','wilson'):
        records=historical_records(name)
        out=normalize_scores(records,'test128')
        assert len(out)==7 and any(x['priority'] for x in out)
        assert all(x['test_only'] and x['replay'] for x in out)
        assert [x['window_end'] for x in out]==sorted(x['window_end'] for x in out)
        with pytest.raises(ValueError): normalize_scores(records+records,'test128')


def test_rf_input_no_label():
    buf=io.StringIO(); w=csv.DictWriter(buf,fieldnames=[*FEATURES,'Label']); w.writeheader(); w.writerow({**dict.fromkeys(FEATURES,1),'Label':'DDoS'})
    rows=read_rf_csv(buf.getvalue().encode()); assert set(rows[0])==set(FEATURES)
    with pytest.raises(ValueError): read_rf_csv(b'Label\nDDoS\n')
    assert rf_request(rows[0],'demo',1,'2026-12-14T12:00:00Z','high',False)['attack_type']=='UNKNOWN'


@pytest.mark.parametrize('url',['https://example.com:8010','http://example.com:8010','http://127.0.0.1:8010/path','http://user@localhost:8010','http://localhost'])
def test_local_client_only(url):
    with pytest.raises(ValueError): local_url(url)


def test_api_client_no_redirect_or_secret_in_error():
    calls=[]
    def handle(req):
        calls.append(req); return httpx.Response(302,headers={'location':'http://example.invalid'},text='private-secret')
    c=Client('http://127.0.0.1:8010','private-secret',httpx.MockTransport(handle))
    with pytest.raises(APIError,match='302') as exc: c.get('/health')
    assert 'private-secret' not in str(exc.value) and len(calls)==1


def test_read_projections_auth(client):
    for path in ['/api/v1/dashboard/detections','/api/v1/dashboard/incidents','/api/v1/dashboard/incidents/missing/evaluation']:
        assert client.get(path).status_code==401
    assert client.get('/api/v1/dashboard/detections',headers=AUTH).json()==[]
    assert client.get('/api/v1/dashboard/incidents',headers=AUTH).json()==[]
    assert client.get('/api/v1/dashboard/incidents/missing/evaluation',headers=AUTH).status_code==404
    assert client.get('/api/v1/dashboard/detections?limit=1001',headers=AUTH).status_code==422


def pipeline(c, alert):
    iid=incident_id(alert)
    e=c.post('/api/v1/grc/incidents/evaluate',headers=AUTH,json={'alert_id':alert['alert_id'],'incident_id':iid})
    assert e.status_code==200,e.text
    e=e.json(); assert e['source_alert']==alert
    assert e['opa_decision']['execution_allowed'] is False
    assert c.post('/api/v1/incidents',headers=AUTH,json=e['soar_payload']).status_code==201
    assert c.post('/api/v1/incidents',headers=AUTH,json=e['soar_payload']).status_code==200
    state=c.get(f'/api/v1/incidents/{iid}/status',headers=AUTH).json()
    assert state['event_id']==alert['event_id'] and state['dispatch_status']=='accepted' and state['decision'] is None
    snapshot=c.get(f'/api/v1/dashboard/incidents/{iid}/evaluation',headers=AUTH).json()
    assert snapshot=={k:e[k] for k in ('context','assessment','opa_decision')}
    return iid,e


def test_ddos_and_web_correlated(client):
    c=client; mock_opa(c); deliveries=dispatch(c)
    # This tiny fitted test RF is not the actual E0 model.
    p=rf_request(dict.fromkeys(FEATURES,1.0),'test128',1,'2026-12-14T12:00:00Z','critical',True)
    r=c.post('/api/v1/detections',headers=AUTH,json=p); assert r.status_code==201,r.text
    rf=r.json(); assert rf['predicted_label']=='ATTACK'
    assert c.get('/api/v1/dashboard/detections',headers=AUTH).json()==[rf]
    iid1,e1=pipeline(c,rf['alert']); assert e1['context']['risk_id']=='RISK-001'
    scores=normalize_scores(historical_records('wheeler'),'test128-web')
    for score in scores: assert c.post('/api/v1/surveillance',headers=AUTH,json=score).status_code==201
    assert len(c.get('/api/v1/alerts',headers=AUTH).json())==1
    positive=next(s for s in scores if s['priority'])
    with pytest.raises(ValueError): qualify(positive,'critical',False)
    a=qualify(positive,'critical',True)
    assert c.post('/api/v1/alerts',headers=AUTH,json=a).status_code==201
    assert c.post('/api/v1/alerts',headers=AUTH,json=a).status_code==200
    iid2,e2=pipeline(c,a); assert e2['context']['risk_id']=='RISK-011'
    assert iid1!=iid2 and len(deliveries)==2
    assert len(c.get('/api/v1/dashboard/incidents',headers=AUTH).json())==2
    assert c.post('/api/v1/incidents/'+iid2+'/decision',headers=AUTH,json={'decision':'approved','reason':'test','timestamp':'2026-12-14T12:00:00Z','simulation':True}).status_code in (401,403)


def test_high_no_escalation_and_opa_failure(client):
    c=client; mock_opa(c); calls=dispatch(c)
    score=v81(); assert c.post('/api/v1/surveillance',headers=AUTH,json=score).status_code==201
    a=qualify(score,'high',True); assert c.post('/api/v1/alerts',headers=AUTH,json=a).status_code==201
    p={'alert_id':a['alert_id'],'incident_id':incident_id(a)}
    e=c.post('/api/v1/grc/incidents/evaluate',headers=AUTH,json=p).json()
    assert e['soar_payload'] is None and not calls
    mock_opa(c,'down'); assert c.post('/api/v1/grc/incidents/evaluate',headers=AUTH,json=p).status_code==503
    assert c.get('/api/v1/dashboard/incidents',headers=AUTH).json()==[]


def test_continuity_no_automatic_rto_gain():
    same=continuity(240,60,195,1200,600,1000)
    assert same['IA']['indisponibilite_simulee_s']==same['Règles']['indisponibilite_simulee_s']==1000
    different=continuity(240,60,195,700,600,14350)
    assert different['IA']['rto_respecte_simulation'] is True
    assert different['Règles']['rto_respecte_simulation'] is False
    with pytest.raises(ValueError): continuity(0,60,195,700,600,1000)


def test_workflow_port_copy_preserves_original():
    from app.prepare_workflow import configured_workflow, ROOT
    source=json.loads((ROOT/'soar/workflows/incident-intake.json').read_text(encoding='utf-8-sig'))
    adapted,n=configured_workflow(8010); assert n==5
    for old,new in zip(source['nodes'],adapted['nodes']):
        if old['type']=='n8n-nodes-base.httpRequest':
            assert 'host.docker.internal:8010/' in new['parameters']['url']
            new['parameters']['url']=old['parameters']['url']
        assert old==new
    assert adapted==source


def test_hec_one_shot(tmp_path,monkeypatch):
    import app.integration as m
    monkeypatch.setenv('SPLUNK_ENABLED','true');monkeypatch.setenv('SPLUNK_HEC_URL','https://localhost:8088/services/collector/event')
    calls=[]
    def fake(source,receipt,run_id,*,test_only):
        calls.append((run_id,test_only)); return len(source.read_text().splitlines())
    monkeypatch.setattr(m,'publish_file',fake)
    records=historical_records('wheeler')
    with pytest.raises(ValueError): m.publish_demo_hec(records,'test-hec',False,tmp_path)
    result=m.publish_demo_hec(records,'test-hec',True,tmp_path)
    assert result['hec_accepted']==7 and result['indexation_verified'] is False
    with pytest.raises(ValueError): m.publish_demo_hec(records,'test-hec',True,tmp_path)
    assert calls==[('test-hec',True)]


def test_sample_generator_never_sends_label(tmp_path):
    from app.prepare_demo import rf_sample
    source=tmp_path/'test.csv'
    with source.open('w',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=[*FEATURES,'Label']); writer.writeheader()
        for label in (0,1): writer.writerow({**dict.fromkeys(FEATURES,label),'Label':label})
    out=tmp_path/'samples'; rf_sample(source,out)
    assert read_rf_csv((out/'rf_benign.csv').read_bytes())==[dict.fromkeys(FEATURES,0.0)]
    assert read_rf_csv((out/'rf_ddos.csv').read_bytes())==[dict.fromkeys(FEATURES,1.0)]
