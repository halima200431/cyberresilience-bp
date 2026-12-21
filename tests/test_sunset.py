import time
import pytest
from fastapi.testclient import TestClient
from frontend_gateway import main
from app import bank_review as journal
from app.integration import now
from demo_lab.sensors.feature_engineering import revision,await_report


def test_revision(tmp_path):
    path=tmp_path/'report'
    previous=revision(path)
    path.write_text('ok')
    start=time.monotonic()
    await_report(path,previous,10)
    assert time.monotonic()-start<1


def test_access(monkeypatch):
    monkeypatch.setattr(main.ReviewerAuth,'authenticate',lambda self,u,p: 'test' if (u,p)==('fixture','human') else None)
    with TestClient(main.create_app(token='server-only'),base_url='http://localhost') as c:
        assert c.get('/studio-api/reviews').status_code==401
        body=dict(username='fixture',password='human')
        assert c.post('/studio-api/login',json=body).status_code==403
        c.headers['Origin']='http://localhost'
        assert c.post('/studio-api/login',json=dict(body,password='server-only')).status_code==401
        assert c.post('/studio-api/login',json=body).status_code==200
        assert c.get('/studio-api/reviews').status_code==200
        assert c.post('/studio-api/incidents/test/decision',json=dict(body,username='another',decision='rejected',reason='test')).status_code==403
        assert c.post('/studio-api/logout').status_code==200
        assert c.get('/studio-api/reviews').status_code==401


def test_no_crisis(tmp_path,monkeypatch):
    from frontend_gateway import workflow
    from app import prealert_panel
    store=journal.store
    db=tmp_path/'review.db'
    monkeypatch.setattr(journal,'store',lambda *a:store(db))
    monkeypatch.setattr(main.ReviewerAuth,'authenticate',lambda *a:'fixture')
    key='a'*64
    candidate=dict(trigger_window_utc=now(),trigger_input_sha256=key,trigger_score=.95)
    assert journal.capture(dict(v81_review=dict(status='REVIEW_CANDIDATE',execution_allowed=False,candidate=candidate),
                         v81_audit_context=dict(aligned=True),generated_utc=now()),db)
    calls=[]
    def evaluate(*args):
        calls.append(args[3])
        return {'result':{}}
    monkeypatch.setattr(prealert_panel,'evaluate',evaluate)
    with TestClient(main.create_app(client=object(),token='local'),base_url='http://localhost') as c:
        c.headers['Origin']='http://localhost'
        c.post('/studio-api/login',json=dict(username='fixture',password='test'))
        for _ in range(2):
            r=c.post('/studio-api/reviews/'+key,json=dict(reason='check',severity='medium',confirmed=False))
            assert r.status_code==200 and 'incident' not in r.json()
        assert len(calls)==2

def test_segmented_json(tmp_path,monkeypatch):
    from demo_lab.sensors import forward_native_splunk as native
    from collections import Counter
    source=tmp_path/'sample'
    source.write_text('{"sample":"été"}\n{"sample":2}\n',encoding='utf8')
    monkeypatch.setattr(native,'MAX_FILE',4)
    monkeypatch.setattr(native,'suricata',lambda row:row)
    assert list(native.suricata_file(source,Counter()))==[{'sample':'été'},{'sample':2}]
    monkeypatch.setattr(native,'MAX_TOTAL',15)
    with pytest.raises(ValueError):
        list(native.suricata_file(source,Counter()))
