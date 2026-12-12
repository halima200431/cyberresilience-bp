import json
from unittest.mock import patch
import pytest
from test_surveillance_v81 import client, model, record, AUTH, URL
from ai.proactive_v81.adapt_v81 import adapt
from ai.proactive_v81.publish_api_v81 import load_records, publish, compare_ids, validate_base


def data(tmp_path):
    ps=[adapt(record(score=.9 if i==0 else .1,t=1643155260+i*30,priority=int(i==0)), 'test142','SVC-PORTAL-DEMO',test_only=True) for i in range(4)]
    path=tmp_path/'input.jsonl';path.write_text(''.join(json.dumps(p)+'\n' for p in ps))
    return load_records(path,'test142')


def test_real_routes_no_hec_and_idempotence(client,tmp_path,monkeypatch):
    c,db=client;c.headers.update(AUTH);monkeypatch.setenv('SPLUNK_ENABLED','true');records,h=data(tmp_path)
    with patch('api.main.publish_alert_to_splunk') as hec, patch('api.main.send_alert') as transport:
        a=publish(c,records,'test142',tmp_path/'first',h)
        b=publish(c,records,'test142',tmp_path/'second',h)
        assert a['created']==4 and a['replayed']==2 and a['priorities']==1
        assert b['already_present']==4 and b['persisted']==4 and b['duplicates']==0
        hec.assert_not_called();transport.assert_not_called()


def test_invalid_and_conflict(client,tmp_path):
    c,_=client;c.headers.update(AUTH);records,h=data(tmp_path)
    p=next(iter(records.values()));c.post(URL,json={**p,'score':.95})
    with pytest.raises(RuntimeError,match='409'):publish(c,records,'test142',tmp_path/'failed',h)
    r=json.loads((tmp_path/'failed/report.json').read_text());assert r['status']=='FAIL' and r['created']==0


def test_no_token_stops(client,tmp_path):
    c,_=client;records,h=data(tmp_path)
    with pytest.raises(RuntimeError,match='401'):publish(c,records,'test142',tmp_path/'failed',h)


def test_preflight_rejects_duplicate_and_scope(tmp_path):
    records,h=data(tmp_path);p=next(iter(records.values()));path=tmp_path/'bad.jsonl'
    path.write_text((json.dumps(p)+'\n')*2)
    with pytest.raises(ValueError,match='Duplicate'):load_records(path,'test142')
    path.write_text(json.dumps({**p,'test_only':False}))
    with pytest.raises(ValueError,match='test_only'):load_records(path,'test142')


def test_id_csv(tmp_path):
    a=tmp_path/'a.csv';b=tmp_path/'b.csv';a.write_text('score_id\na\nb\n');b.write_text('score_id\nb\na\n')
    assert compare_ids(a,b)['status']=='PASS';b.write_text('score_id\na\na\n')
    assert compare_ids(a,b)['status']=='FAIL'


def test_endpoint_local():
    assert validate_base('http://127.0.0.1:8010/')=='http://127.0.0.1:8010'
    for s in ('http://example.com:8010','http://localhost:8088','http://localhost:8010/x'):
        with pytest.raises(ValueError):validate_base(s)
