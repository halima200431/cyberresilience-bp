from test_v81_prealert_lifecycle import KEY, call, seed, studio
from test_soar_backend import AUTH, backend, dispatch
from test_soc_grc_integration import model

from app import bank_review as journal
from grc.risk_engine import evaluate_risk


def classify(client,revision,attack='WEB Reconnaissance',request_id=None):
    return call(client,'qualify',revision,'Qualification humaine après revue',
                request_id=request_id,extra={'attack_type':attack,'evidence_note':'Preuve audit et fenêtre V8.1'})


def test_human_qualification_keeps_evidence_and_requires_current_revision(studio):
    client,db,live=studio
    seed(db,360)
    assert classify(client,0).status_code==409
    row=call(client,'take',0).json()
    assert row['qualification'] is None
    assert call(client,'qualify',row['revision'],'Justification',extra={'attack_type':'DDoS'}).status_code==422
    qualify=classify(client,row['revision'],'DDoS')
    assert qualify.status_code==200,qualify.text
    result=qualify.json()
    assert result['technical_status']=='ARCHIVE' and result['status']=='En investigation'
    evidence=result['qualification']
    assert evidence['actor']=='analyste-a'
    assert evidence['qualification']['attack_type']=='DDoS'
    assert result['evidence']==row['evidence'] and result['audit']==row['audit']
    assert classify(client,row['revision']).status_code==409
    repeated=classify(client,row['revision'],'DDoS',evidence['request_id'])
    assert repeated.status_code==200 and repeated.json()['revision']==result['revision']
    assert len(journal.read_case(KEY,db)['history'])==2


def test_qualified_preview_uses_documented_context_and_stays_read_only(studio):
    client,db,live=studio
    seed(db)
    taken=call(client,'take',0).json()
    classification=classify(client,taken['revision'],'DDoS').json()
    def engine(route,payload):
        assert route=='/api/v1/risks/evaluate'
        assert payload['attack_type']=='DDoS' and payload['simulation'] is True
        result=evaluate_risk(payload['service_id'],payload['attack_type'])
        context=result['context']
        return dict(result,opa_decision=dict(policy_version='1.0.0',incident_id=payload['incident_id'],
            risk_id=context['risk_id'], service_id=payload['service_id'],attack_type=payload['attack_type'],
            source_severity='critical',classification='critical',input_valid=True,
            escalation_required=True,recommended_action='request_crisis_review',reason='fixture',
            simulation=True,human_approval_required=True,execution_allowed=False))
    live['_preview']=engine
    result=call(client,'evaluate',classification['revision'],'Analyse justifiée',extra={'severity':'critical'})
    assert result.status_code==200,result.text
    evidence=result.json()['evaluations'][0]
    assert evidence['scope']=='QUALIFIED_PREALERT_PREVIEW_ONLY'
    assert evidence['qualification_request_id']==classification['qualification']['request_id']
    assert evidence['result']['context']['asset_id']
    assert result.json()['dossier'] is None and 'Exécution SOAR interdite' in result.json()['operational_blocker']


def test_bridge_requires_web_qualification_and_live_incident_is_rejected(studio,backend):
    studio_client,db,_=studio
    client,_,_=backend
    calls=dispatch(client)
    seed(db)
    with journal.store(db) as con:
        import json
        raw=con.execute('SELECT evidence FROM reviews WHERE id=?',(KEY,)).fetchone()[0]
        evidence=json.loads(raw)
        evidence['review']['candidate']['candidate_id']='c'*64
        con.execute('UPDATE reviews SET evidence=? WHERE id=?',(json.dumps(evidence),KEY))
    take=call(studio_client,'take',0).json()
    payload=dict(review_key=KEY,severity='critical',service_id='SVC-PORTAL-DEMO',
                 justification='Qualification explicite après étude',simulation=True)
    assert client.post('/api/v1/prealerts/qualify',json=payload,headers=AUTH).status_code==422
    assert classify(studio_client,take['revision']).status_code==200
    qualified=client.post('/api/v1/prealerts/qualify',json=payload,headers=AUTH)
    assert qualified.status_code==201,qualified.text
    first=qualified.json()
    replay=client.post('/api/v1/prealerts/qualify',json=payload,headers=AUTH)
    assert replay.json()==first
    out=client.post('/api/v1/grc/incidents/evaluate',
                    json={'alert_id':first['alert_id'],'incident_id':'INC-V81-LIVE-FIXTURE'},headers=AUTH)
    assert out.status_code==200,out.text
    incident=out.json()['soar_payload']
    assert incident and incident['alert_id']==first['alert_id']
    assert client.post('/api/v1/incidents',json=incident,headers=AUTH).status_code==422
    assert client.get('/api/v1/incidents/INC-V81-LIVE-FIXTURE',headers=AUTH).status_code==404
    assert calls==[]

def test_bridge_rolls_back_alert_write_failure_and_retries(studio,backend,monkeypatch):
    import json
    import sqlite3
    studio_client,db,_=studio
    client,_,_=backend
    seed(db)
    with journal.store(db) as con:
        raw=con.execute('SELECT evidence FROM reviews WHERE id=?',(KEY,)).fetchone()[0]
        evidence=json.loads(raw)
        evidence['review']['candidate']['candidate_id']='d'*64
        con.execute('UPDATE reviews SET evidence=? WHERE id=?',(json.dumps(evidence),KEY))
    take=call(studio_client,'take',0).json()
    assert classify(studio_client,take['revision']).status_code==200
    original=client.app.state.database._insert_alert
    def fail(*args):
        raise sqlite3.OperationalError('fixture write failure')
    payload=dict(review_key=KEY,severity='high',service_id='SVC-PORTAL-DEMO',
                 justification='Qualification sécurité avec preuve',simulation=True)
    with monkeypatch.context() as m:
        m.setattr(client.app.state.database,'_insert_alert',fail)
        assert client.post('/api/v1/prealerts/qualify',json=payload,headers=AUTH).status_code>=500
    with client.app.state.database.connection() as con:
        assert con.execute('SELECT count(*) FROM live_prealert_qualifications').fetchone()[0]==0
    assert client.app.state.database._insert_alert==original
    assert client.post('/api/v1/prealerts/qualify',json=payload,headers=AUTH).status_code==201



def test_unknown_spelling_is_not_a_qualification(studio):
    client, db, _ = studio
    seed(db)
    revision = call(client, 'take', 0).json()['revision']
    assert classify(client, revision, 'Web reconnaissance').status_code == 422
    assert journal.read_case(KEY, db)['qualification'] is None


def test_studio_creates_alert_only_after_current_preview_and_corroboration(studio, backend):
    import json
    from test_soc_grc_integration import mock_opa
    client, db, live = studio
    api, _, _ = backend
    mock_opa(api)
    seed(db)
    with journal.store(db) as con:
        evidence = json.loads(con.execute('SELECT evidence FROM reviews WHERE id=?', (KEY,)).fetchone()[0])
        evidence['review']['candidate']['candidate_id'] = 'c' * 64
        con.execute('UPDATE reviews SET evidence=? WHERE id=?', (json.dumps(evidence), KEY))
    row = classify(client, call(client, 'take', 0).json()['revision']).json()
    def business(path, payload):
        result = api.post(path, json=payload, headers=AUTH)
        assert result.is_success, result.text
        return result.json()
    live['_preview'] = business
    assert 'create_alert' not in row['actions']
    revision = row['revision']
    preview = call(client, 'evaluate', revision, 'Analyse des preuves', extra={'severity': 'high'})
    assert 'create_alert' in preview.json()['actions']
    assert call(client, 'create_alert', revision, 'Preuves corroborées').status_code == 422
    result = call(client, 'create_alert', revision, 'Preuves corroborées', extra={'confirmed': True})
    assert result.status_code == 200, result.text
    assert result.json()['alert_id'] == api.get('/api/v1/prealerts/qualifications', headers=AUTH).json()[0]['alert_id']
    assert result.json()['status'] == 'Alerte SOC associée'
    assert call(client, 'create_alert', revision, 'Preuves corroborées', extra={'confirmed': True}).status_code == 409
