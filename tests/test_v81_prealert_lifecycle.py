from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
from uuid import uuid4

from fastapi import FastAPI, Header, HTTPException
from fastapi.testclient import TestClient
import pytest

from app import bank_review as journal
from frontend_gateway import workflow
from grc.risk_engine import evaluate_risk

NOW = 1800000000
KEY = 'a' * 64


@pytest.fixture
def studio(tmp_path, monkeypatch):
    db = tmp_path / 'review.sqlite3'
    monkeypatch.setattr(journal, 'PATH', db)
    monkeypatch.setattr(workflow.time, 'time', lambda: NOW)
    live = {'status': 'REVIEW_CANDIDATE', 'candidate': {'trigger_input_sha256': KEY}}

    class Backend:
        def get(self, path):
            assert path == '/api/v1/live/overview'
            return {'v81_review': live}

        def post(self, *args, **kwargs):
            if '_preview' in live:
                return live['_preview'](*args, **kwargs)
            pytest.fail('Qualification locale must not call downstream POST')

    def auth(x_user: str = Header(default='')):
        if not x_user:
            raise HTTPException(401)
        return x_user

    def same_origin(origin: str = Header(default='')):
        if origin != 'http://studio.local':
            raise HTTPException(403)

    app = FastAPI()
    workflow.register(app, Backend, auth, same_origin, lambda s: s,
                      {'session-a': 'analyste-a', 'session-b': 'analyste-b'})
    return TestClient(app), db, live


def seed(path, age=30):
    utc = datetime.fromtimestamp(NOW-age, timezone.utc).isoformat()
    evidence = {'generated_utc': utc,
                'v81_review': {'status': 'REVIEW_CANDIDATE', 'execution_allowed': False,
                               'operational': False, 'human_review_required': True,
                               'candidate': {'trigger_input_sha256': KEY, 'trigger_window_utc': utc,
                                             'trigger_score': .91, 'trigger_scored_utc': utc}},
                'v81_audit_context': {'aligned': True, 'snapshot_provenance': {'audit_sha256': 'b'*64}}}
    assert journal.capture(evidence, path)
    assert not journal.capture(evidence, path)


def call(client, action, revision, reason='', identity='session-a', request_id=None, extra=None):
    return client.post('/studio-api/reviews/'+KEY,
                       headers={'x-user': identity, 'origin': 'http://studio.local'},
                       json=dict(action=action,reason=reason,revision=revision,
                                 request_id=request_id or str(uuid4()),**(extra or {})))


def stored_evidence(db):
    with journal.store(db) as connection:
        return hashlib.sha256(connection.execute('SELECT evidence FROM reviews').fetchone()[0].encode()).hexdigest()


@pytest.mark.parametrize('age,qualification,expected', [
    (30,'confirm','Signal confirmé'), (360,'false_positive','Faux positif'),
    (360,'inconclusive','Non corroborée')])
def test_lifecycle_and_immutable_evidence(studio, age, qualification, expected):
    client, db, live = studio
    seed(db, age)
    digest = stored_evidence(db)
    headers = {'x-user':'session-a'}
    row = client.get('/studio-api/reviews', headers=headers).json()[0]
    assert row['technical_status'] == ('ACTIVE' if age<180 else 'ARCHIVE')
    assert row['status']=='À examiner' and row['actions']==['take']
    taken = call(client,'take',0).json()
    assert taken['status']=='En investigation'
    live.update(status='NO_RECENT_SCORE',candidate=None)
    row = client.get('/studio-api/reviews', params={'key':KEY}, headers=headers).json()
    assert row['status']=='En investigation'
    assert row['fresh'] is False
    assert row['technical_status'] != 'ACTIVE'
    note = call(client,'note',taken['revision'],'Vérification manuelle').json()
    assert note['history'][-1]['reason']=='Vérification manuelle'
    assert call(client,qualification,note['revision'],'   ').status_code==422
    qualified = call(client,qualification,note['revision'],'Justification analyste').json()
    assert qualified['status']==expected and qualified['history'][-1]['actor']=='analyste-a'
    closed = call(client,'close',qualified['revision'],'Revue terminée').json()
    assert closed['status']=='Clôturé' and closed['actions']==[]
    assert closed['fresh'] is False
    assert journal.read_case(KEY,db)['decision']=='Clôturé'
    assert stored_evidence(db)==digest
    assert call(client,'take',closed['revision']).status_code==409


def test_expiration_during_investigation(studio,monkeypatch):
    client,db,_=studio
    seed(db)
    assert call(client,'take',0).json()['status']=='En investigation'
    monkeypatch.setattr(workflow.time,'time',lambda:NOW+181)
    row=client.get('/studio-api/reviews',params={'key':KEY},headers={'x-user':'session-a'}).json()
    assert row['technical_status']=='ARCHIVE' and row['status']=='En investigation'


def test_concurrent_transition_idempotency_and_authorization(studio):
    client,db,_=studio
    seed(db,360)
    assert client.get('/studio-api/reviews').status_code==401
    assert call(client,'take',0,identity='unmapped').status_code==403
    assert call(client,'take',0,extra={'actor':'victim','role':'admin'}).status_code==422
    assert call(client,'confirm',0,'Justification').status_code==409
    assert client.post('/studio-api/reviews/'+KEY,headers={'x-user':'session-a'},
                       json=dict(action='take',revision=0,request_id=str(uuid4()))).status_code==403
    with ThreadPoolExecutor(max_workers=2) as executors:
        results=list(executors.map(lambda actor:call(client,'take',0,identity=actor),
                                   ('session-a','session-b')))
    assert sorted(r.status_code for r in results)==[200,409]
    current=journal.read_case(KEY,db)
    ident=str(uuid4())
    first=call(client,'note',current['revision'],'Note traçable',request_id=ident)
    again=call(client,'note',current['revision'],'Note traçable',request_id=ident)
    assert first.status_code==again.status_code==200
    assert first.json()['revision']==again.json()['revision']
    assert len(again.json()['history'])==2
    assert call(client,'note',current['revision'],'Contenu différent',request_id=ident).status_code==409
    with pytest.raises(ValueError,match='Studio React'):
        journal.save(KEY,'À examiner','',None,[],db)

@pytest.mark.parametrize('age',[30,360])
def test_preview_is_explicit_simulated_and_idempotent(studio,age):
    client,db,live=studio
    seed(db,age)
    calls=[]
    def evaluate(route,payload):
        assert route=='/api/v1/risks/evaluate'
        assert payload==dict(incident_id='PREVIEW-'+KEY,service_id='SVC-PORTAL-DEMO',
                             attack_type='WEB Reconnaissance',severity='high',simulation=True)
        calls.append(payload)
        risk=evaluate_risk(payload['service_id'],payload['attack_type'])
        context=risk['context']
        decision=dict(incident_id=payload['incident_id'],risk_id=context['risk_id'],
                      service_id=payload['service_id'],attack_type=payload['attack_type'],
                      source_severity='high',execution_allowed=False,simulation=True,
                      human_approval_required=True,policy_version='1.0.0',input_valid=True,
                      classification='high',escalation_required=False,reason='Fixture',
                      recommended_action='request_analyst_review')
        return dict(risk,opa_decision=decision)
    live['_preview']=evaluate
    args={'reason':'Hypothèse à examiner','extra':{'severity':'high'},'request_id':str(uuid4())}
    assert call(client,'evaluate',0,**args).status_code==409
    taken=call(client,'take',0).json()
    rev=taken['revision']
    assert not calls
    for _ in range(2):
        response=call(client,'evaluate',rev,**args)
        assert response.status_code==200,response.text
        result=response.json()
        assert result['revision']==rev and result['status']=='En investigation'
        assert len(result['evaluations'])==1
        assert result['evaluations'][0]['studio_request']['actor']=='analyste-a'
        assert result['evaluations'][0]['evidence_reference']['audit_sha256']=='b'*64
        assert 'interdites' in result['operational_blocker']
    assert len(calls)==1


@pytest.mark.parametrize('kind',['unavailable','unsafe','missing','uncorrelated'])
def test_preview_failure_stays_closed(studio,kind):
    client,db,live=studio
    seed(db,360)
    row=call(client,'take',0).json()
    def evaluate(route,payload):
        assert route=='/api/v1/risks/evaluate'
        if kind=='unavailable':
            raise HTTPException(503)
        if kind=='missing':
            return {}
        context={k:payload[k] for k in ('service_id','attack_type')}
        context['risk_id']='FIXTURE-RISK'
        return dict(context=context,opa_decision=dict(context,
            incident_id='wrong' if kind=='uncorrelated' else payload['incident_id'],
            source_severity='high',execution_allowed=kind=='unsafe',simulation=True,
            human_approval_required=True))
    live['_preview']=evaluate
    request={'reason':'Analyse hypothétique','extra':{'severity':'high'}}
    assert call(client,'evaluate',row['revision'],identity='unmapped',**request).status_code==403
    assert call(client,'evaluate',row['revision'],**request).status_code==502
    detail=client.get('/studio-api/reviews',params={'key':KEY},headers={'x-user':'session-a'}).json()
    assert detail['evaluations']==[] and detail['status']=='En investigation'

def test_dashboard_global_business_and_active_counts_are_independent(studio,monkeypatch):
    client,db,live=studio
    seed(db)
    taken=call(client,'take',0).json()
    with journal.store(db) as connection:
        raw=connection.execute('SELECT evidence FROM reviews WHERE id=?',(KEY,)).fetchone()[0]
        connection.executemany('INSERT INTO reviews(id,evidence,decision) VALUES (?,?,?)',
                               ((f'{i:064x}',raw,'Clôturé' if i==1 else 'À examiner') for i in range(1,503)))
    def dashboard():
        response=client.get('/studio-api/reviews',params={'summary':'true','key':KEY},headers={'x-user':'session-a'})
        assert response.status_code==200
        return response.json()
    data=dashboard()
    assert len(data['items'])==500
    assert data['counts']==dict(active=1,pending=501,investigating=1,closed=1,open=502,total=503)
    assert data['selected']['status']=='En investigation'
    assert data['selected']['revision']==taken['revision']
    deadline=datetime.fromisoformat(data['selected']['timing']['freshness_expires_utc']).timestamp()
    assert deadline==NOW-30+180
    live.update(status='NO_RECENT_SCORE',candidate=None)
    assert dashboard()['counts']['active']==0
    assert dashboard()['selected']['technical_status']=='NO_RECENT_SCORE'
    monkeypatch.setattr(workflow.time,'time',lambda:NOW+151)
    data=dashboard()
    assert data['counts']['investigating']==1 and data['selected']['technical_status']=='ARCHIVE'
    live.update(status='BLOCKED')
    assert dashboard()['counts']['active'] is None
    assert dashboard()['counts']['pending']==501


def test_dashboard_late_score_and_missing_timestamps(studio):
    client,db,_=studio
    seed(db,178)
    with journal.store(db) as connection:
        raw=connection.execute('SELECT evidence FROM reviews').fetchone()[0]
        e=json.loads(raw)
        e['review']['candidate']['trigger_scored_utc']=datetime.fromtimestamp(NOW-2,timezone.utc).isoformat()
        e['first_seen_utc']=datetime.fromtimestamp(NOW-1,timezone.utc).isoformat()
        connection.execute('UPDATE reviews SET evidence=?',(json.dumps(e),))
    def timing():
        return client.get('/studio-api/reviews?summary=true',headers={'x-user':'session-a'}).json()['latest']['timing']
    assert timing()['window_to_score_s']==176 and timing()['score_to_first_seen_s']==1
    e['review']['candidate']['trigger_scored_utc']='unavailable'
    with journal.store(db) as connection:
        connection.execute('UPDATE reviews SET evidence=?',(json.dumps(e),))
    assert timing()['scored_utc'] is None and timing()['score_to_first_seen_s'] is None
