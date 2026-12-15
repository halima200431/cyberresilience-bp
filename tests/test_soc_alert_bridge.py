import hashlib
import json
import sqlite3
from contextlib import closing
import httpx
import pytest
from demo_lab.sensors import soc_alert_bridge as b
from api.schemas import Alert, validator


def event(t, i, reason='credentials', **fields):
    oid='bank-'+hashlib.sha256(str(i).encode()).hexdigest()
    f=dict(event='login_refused',route='/login',reason_code=reason,request_id=f'{i:032x}')
    f.update(fields)
    return oid,t,json.dumps(dict(observation_id=oid,source='application',kind='application',event_time=t,fields=f))


def alerts(rows):
    return list(b.candidates(rows,120,180))


def test_schema_and_threshold():
    out=alerts([event(121+i,i) for i in range(5)])
    assert len(out)==1
    a=out[0]; Alert.model_validate(a); validator('alert').validate(a)
    assert a['detector']=='baseline' and a['severity']=='medium' and a['simulation'] is True
    assert a['attack_type']=='Brute Force'


def test_below_threshold():
    assert not alerts([event(121+i,i) for i in range(4)])


def test_rate_limit():
    assert len(alerts([event(121,1,'rate_limit')]))==1


def test_no_duplicate_or_late_mutation():
    rows=[event(121+i,i) for i in range(5)]
    assert not alerts([rows[0]]*20)
    assert alerts(rows)==alerts(rows+[event(150,10,'rate_limit')])


@pytest.mark.parametrize('fields',[{'route':'/transfer'},{'event':'login_succeeded'},{'reason_code':'other'},{'request_id':None}])
def test_filter(fields):
    assert not alerts([event(121+i,i,**fields) for i in range(5)])


def test_outside_window():
    assert not alerts([event(180+i,i,'rate_limit') for i in range(5)])


def test_nonapplication():
    row=event(121,1,'rate_limit'); d=json.loads(row[2]); d['source']='wazuh'
    assert not alerts([(row[0],row[1],json.dumps(d))])


def test_source(tmp_path):
    with sqlite3.connect(tmp_path/'observations.sqlite3') as db:
        db.execute('CREATE TABLE observations (id TEXT PRIMARY KEY,event_time REAL,data TEXT)')
        db.execute('INSERT INTO observations VALUES (?,?,?)',event(121,1,'rate_limit'))
    (tmp_path/'latest.json').write_text(json.dumps(dict(scope='LOCAL_BANK_DIAGNOSTIC_ONLY',state='RUNNING',generated_utc=b.utc(200))))
    rows,start,end=b.source_rows(tmp_path,200)
    assert len(list(b.candidates(rows,start,end)))==1
    with pytest.raises(ValueError): b.source_rows(tmp_path,500)


def test_delivery_and_persistent_receipts(tmp_path):
    a=alerts([event(121,1,'rate_limit')])[0]; calls=[]
    def handler(req):
        calls.append(req)
        assert req.url.path=='/api/v1/alerts'
        return httpx.Response(201,json=a)
    with httpx.Client(base_url=b.API,transport=httpx.MockTransport(handler)) as c:
        with closing(b.receipts(tmp_path/'r.sqlite')) as db: assert b.deliver(c,db,a)=='created'
        with closing(b.receipts(tmp_path/'r.sqlite')) as db: assert b.deliver(c,db,a)=='already_recorded'
    assert len(calls)==1


def test_uncertain_then_idempotent_replay(tmp_path):
    a=alerts([event(121,1,'rate_limit')])[0]; calls=[]
    def handler(req):
        calls.append(json.loads(req.content));
        if len(calls)==1: raise httpx.ReadTimeout('unconfirmed',request=req)
        return httpx.Response(200,json=a)
    with closing(b.receipts(tmp_path/'r.sqlite')) as db, httpx.Client(base_url=b.API,transport=httpx.MockTransport(handler)) as c:
        assert b.deliver(c,db,a)=='unconfirmed'
        assert b.deliver(c,db,a)=='replayed'
    assert calls==[a,a]


def test_conflict_no_overwrite(tmp_path):
    a=alerts([event(121,1,'rate_limit')])[0]; calls=[]
    def handler(req):
        calls.append(req); return httpx.Response(409)
    with closing(b.receipts(tmp_path/'r.sqlite')) as db,httpx.Client(base_url=b.API,transport=httpx.MockTransport(handler)) as c:
        assert b.deliver(c,db,a)=='conflict'
        assert b.deliver(c,db,a)=='conflict'
    assert len(calls)==1


def test_db_existing_contract(tmp_path):
    from api.database import Database
    db=Database(tmp_path/'backend.sqlite'); db.initialize()
    a=alerts([event(121,1,'rate_limit')])[0]
    assert db.record_alert(a)==(a,True)
    assert db.record_alert(a)==(a,False)
    assert db.list_alerts()==[a]
