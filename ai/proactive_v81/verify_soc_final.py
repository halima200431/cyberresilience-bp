"""Read-only SOC acceptance for a previously published historical V8.1 run."""
import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
from collections import Counter
import httpx
from ai.proactive_v81.publish_api_v81 import (
    ROOT, URL, canonical, checked, compare_ids, list_run, load_records, validate_base,
)

RUN = 'replay146-20261212-182955-51a5af9b'
COUNTS = {'wheeler': 13855, 'wilson': 17259}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def verify(client, anonymous, input_file, proof, splunk_csv, *, run=RUN, expected_counts=None, expected_priorities=117):
    expected_counts = COUNTS if expected_counts is None else expected_counts
    records, digest = load_records(input_file, run)
    counts = dict(Counter(p['scenario'] for p in records.values()))
    priorities = {k for k,p in records.items() if p['priority']}
    require(counts == expected_counts and len(priorities) == expected_priorities, 'Unexpected historical scenario counts or priorities')
    proof = Path(proof)
    report = json.loads((proof/'report.json').read_text(encoding='utf-8-sig'))
    require(report.get('status') == 'PASS' and report.get('run_id') == run and report.get('source_sha256') == digest, 'Prior publication proof does not match input')
    require(all(report.get(k) == v for k,v in {'expected':len(records),'persisted':len(records),'priorities':len(priorities),'duplicates':0,'qualified_alerts_unchanged':True,'all_payloads_match':True}.items()), 'Prior publication proof failed')
    require(report.get('replayed',0) == len(priorities | {next(iter(records)),next(reversed(records))}), 'Unexpected retransmission count')
    require(checked(anonymous.get('/health'),(200,)) == {'status':'ok'}, 'Health failed')
    require(anonymous.get(URL).status_code == 401, 'Unauthenticated access not rejected')
    require(client.get(URL,params={'limit':1001}).status_code == 422, 'Invalid pagination not rejected')
    stored = list_run(client,run)
    require(set(stored) == set(records), 'Live API ID mismatch')
    require(all(canonical(row['score']) == canonical(records[k]) for k,row in stored.items()), 'Live API payload mismatch')
    require(set(list_run(client,run,True)) == priorities, 'Priority filter mismatch')
    require(set(list_run(client,run,False)) == set(records)-priorities, 'Nonpriority filter mismatch')
    # Validate original export against both the new Splunk export and live API.
    with (proof/'api_score_ids.csv').open(encoding='utf-8-sig',newline='') as f:
        ids=[r['score_id'] for r in csv.DictReader(f)]
    require(len(ids)==len(records) and set(ids)==set(records), 'Saved API ID export mismatch')
    comparison=compare_ids(proof/'api_score_ids.csv',splunk_csv)
    require(comparison['status']=='PASS' and comparison['api_count']==len(records), 'Splunk CSV mismatch')
    return dict(status='PASS',run_id=run,source_sha256=digest,scope='historical test-only; read-only API and exported Splunk IDs; not live detection or GRC/SOAR',scenario_counts=counts,persisted=len(stored),priorities=len(priorities),nonpriorities=len(stored)-len(priorities),auth_rejection=401,pagination_rejection=422,all_payloads_match=True,prior_retransmissions=report['replayed'],prior_qualified_alerts_unchanged=True,**{k:v for k,v in comparison.items() if k!='status'},splunk_csv_sha256=hashlib.sha256(Path(splunk_csv).read_bytes()).hexdigest())


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--input',type=Path,required=True);p.add_argument('--proof',type=Path,required=True)
    p.add_argument('--splunk-csv',type=Path,required=True);p.add_argument('--out',type=Path,required=True)
    p.add_argument('--base-url',default='http://127.0.0.1:8010')
    a=p.parse_args()
    try:
        if a.out.exists(): raise RuntimeError('Output already exists')
        from dotenv import load_dotenv
        load_dotenv(ROOT/'.env',override=True)
        token=os.getenv('API_TOKEN','').strip()
        require(bool(token),'API_TOKEN missing')
        base=validate_base(a.base_url)
        with httpx.Client(base_url=base,headers={'Authorization':'Bearer '+token},timeout=30,trust_env=False,follow_redirects=False) as c, httpx.Client(base_url=base,timeout=30,trust_env=False,follow_redirects=False) as anon:
            r=verify(c,anon,a.input,a.proof,a.splunk_csv)
        a.out.parent.mkdir(parents=True,exist_ok=True)
        with a.out.open('x',encoding='utf-8') as f: json.dump(r,f,indent=2)
        print(json.dumps(r,indent=2));return 0
    except Exception as e:
        print('SOC FINAL FAIL:', str(e) if type(e) is RuntimeError else type(e).__name__);return 1

if __name__=='__main__': raise SystemExit(main())
