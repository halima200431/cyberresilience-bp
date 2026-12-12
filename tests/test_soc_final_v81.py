import json
from pathlib import Path
import pytest
from test_surveillance_v81 import client, model, record, AUTH
from ai.proactive_v81.adapt_v81 import adapt
from ai.proactive_v81.publish_api_v81 import load_records, publish
from ai.proactive_v81.verify_soc_final import verify

class Anonymous:
    def __init__(self,c): self.c=c
    def get(self,*a,**kw):
        return self.c.get(*a,headers={'Authorization':'Bearer invalid-token'},**kw)

@pytest.fixture
def prepared(client,tmp_path):
    c,_=client;c.headers.update(AUTH)
    ps=[adapt(record(score=.9 if i==0 else .1,t=1643155260+i*30,priority=int(i==0)), 'test-final','SVC-PORTAL-DEMO',test_only=True) for i in range(4)]
    source=tmp_path/'input.jsonl';source.write_text(''.join(json.dumps(p)+'\n' for p in ps))
    records,h=load_records(source,'test-final');proof=tmp_path/'proof';publish(c,records,'test-final',proof,h)
    splunk=tmp_path/'splunk.csv';splunk.write_bytes((proof/'api_score_ids.csv').read_bytes())
    return c,source,proof,splunk

def check(prepared):
    c,source,proof,splunk=prepared
    return verify(c,Anonymous(c),source,proof,splunk,run='test-final',expected_counts={'wheeler':4},expected_priorities=1)

def test_read_only_acceptance(prepared):
    r=check(prepared);assert r['status']=='PASS' and r['persisted']==4 and r['priorities']==1

def test_bad_splunk_ids(prepared):
    prepared[3].write_text('score_id\nwrong\n')
    with pytest.raises(RuntimeError,match='Splunk CSV mismatch'):check(prepared)

def test_proof_integrity(prepared):
    p=prepared[2]/'report.json';r=json.loads(p.read_text());r['source_sha256']='wrong';p.write_text(json.dumps(r))
    with pytest.raises(RuntimeError,match='proof does not match'):check(prepared)

def test_dashboard_aggregation():
    from xml.etree import ElementTree as ET
    p=Path(__file__).resolve().parents[1]/'splunk/dashboards/soc_proactive_v81.xml'
    root=ET.parse(p);queries=[q.text or '' for q in root.findall('.//query')];charts=[q for q in queries if '| timechart' in q]
    assert len(charts)==2 and all('span=5m' in q and 'span=30s' not in q for q in charts)
