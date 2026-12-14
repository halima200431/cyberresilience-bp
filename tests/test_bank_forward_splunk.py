import json
from demo_lab.scripts.forward_splunk import envelope

def test_http():
    row=dict(kind='http_access',component='nginx',simulation=True,timestamp='2026-12-14T12:00:00+00:00',request_id='abc',status=200,path='/health',password='secret')
    p=envelope(json.dumps(row))
    assert p['index']=='resilix_web' and p['sourcetype']=='resilix:bank:http_access'
    assert 'password' not in p['event'] and p['event']['request_id']=='abc'
    assert p==envelope(json.dumps(row))

def test_application():
    row=dict(kind='application',component='resilix_bank',simulation=True,timestamp='2026-12-14T12:00:00Z',event='login',request_id='abc')
    assert envelope(json.dumps(row))['event']['kind']=='application'
    row['simulation']=False
    assert envelope(json.dumps(row)) is None

def test_ignore_noise():
    for s in ['startup','[]','{"kind":"other"}','{"kind":"http_access","simulation":true}']:
        assert envelope(s) is None
