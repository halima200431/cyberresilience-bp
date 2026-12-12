"""Publish a frozen, test-only V8.1 replay to local FastAPI; no HEC calls."""
import argparse
import hashlib
import json
import os
from pathlib import Path
from urllib.parse import urlsplit
import httpx
from api.proactive_contract import validate_surveillance

URL = '/api/v1/surveillance'
ROOT = Path(__file__).resolve().parents[2]


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)


def load_records(path, run):
    raw = Path(path).read_bytes()
    records = {}
    for line in raw.decode('utf-8-sig').splitlines():
        p = validate_surveillance(json.loads(line))
        if p['run_id'] != run or p['test_only'] is not True:
            raise ValueError('Expected the same run and test_only=true')
        if p['score_id'] in records:
            raise ValueError('Duplicate score ID in input')
        records[p['score_id']] = p
    if not records:
        raise ValueError('Empty input')
    return records, hashlib.sha256(raw).hexdigest()


def validate_base(url):
    u = urlsplit(url)
    if (u.scheme not in ('http', 'https') or u.hostname not in ('127.0.0.1','localhost','::1')
            or u.username is not None or u.password is not None or u.query or u.fragment
            or u.path not in ('','/') or not u.port or u.port in (8000,8088,8089)):
        raise ValueError('Use an explicit local FastAPI port, not a Splunk port')
    return url.rstrip('/')


def checked(response, expected):
    if response.status_code not in expected:
        raise RuntimeError(f'Unexpected HTTP status {response.status_code}')
    return response.json()


def receipt(response, payload, statuses):
    data = checked(response, statuses)
    if (not isinstance(data, dict) or set(data) != {'score','ingested_at'}
            or canonical(data['score']) != canonical(payload)
            or not isinstance(data['ingested_at'], str) or not data['ingested_at'].endswith('Z')):
        raise RuntimeError('Receipt does not match sent score')
    return data['ingested_at']


def list_run(client, run, priority=None):
    found = {}; offset = 0
    while True:
        params = dict(run_id=run, limit=1000, offset=offset)
        if priority is not None:
            params['priority'] = str(priority).lower()
        page = checked(client.get(URL, params=params), (200,))
        if not isinstance(page,list) or len(page)>1000:
            raise RuntimeError('Invalid pagination response')
        for row in page:
            p = row['score']; k = p['score_id']
            validate_surveillance(p)
            if p['run_id'] != run or k in found or (priority is not None and p['priority'] != priority):
                raise RuntimeError('Unexpected or duplicate persisted score')
            found[k] = row
        if len(page) < 1000:
            return found
        offset += len(page)


def publish(client, records, run, out, input_hash):
    out = Path(out); out.mkdir(parents=True, exist_ok=False)
    report = dict(status='FAIL',run_id=run,source_sha256=input_hash,expected=len(records),created=0,already_present=0,replayed=0,scope='historical test-only surveillance; no HEC publication or human qualification')
    try:
        if checked(client.get('/health'),(200,)) != {'status':'ok'}:
            raise RuntimeError('Backend health failed')
        before = checked(client.get('/api/v1/alerts'), (200,))
        stamps={}
        with (out/'api_receipts.jsonl').open('x',encoding='utf-8') as log:
            def send(p, replay=False):
                key=p['score_id']
                log.write(json.dumps(dict(score_id=key,status='pending',replay_check=replay))+'\n');log.flush()
                try:
                    response=client.post(URL,json=p)
                    stamp=receipt(response,p,(200,) if replay else (200,201))
                    if replay and stamp!=stamps[key]:
                        raise RuntimeError('Ingestion timestamp changed during duplicate submission')
                    stamps[key]=stamp
                except Exception:
                    log.write(json.dumps(dict(score_id=key,status='unconfirmed',replay_check=replay))+'\n');log.flush();raise
                log.write(json.dumps(dict(score_id=key,status='accepted',http_status=response.status_code,ingested_at=stamp,replay_check=replay))+'\n');log.flush()
                if replay: report['replayed']+=1
                else: report['created' if response.status_code==201 else 'already_present']+=1
            for i,p in enumerate(records.values(),1):
                send(p)
                if i%1000==0: print(f'API accepted {i}/{len(records)}',flush=True)
            keys=list(records)
            priority_keys={k for k,p in records.items() if p['priority']}
            for k in records:
                if k in priority_keys or k in (keys[0],keys[-1]): send(records[k],True)
        stored=list_run(client,run)
        if set(stored)!=set(records): raise RuntimeError('Persisted score set differs from source')
        for k,row in stored.items():
            if canonical(row['score'])!=canonical(records[k]) or row['ingested_at']!=stamps[k]: raise RuntimeError('Persisted content differs')
        priority_rows=list_run(client,run,True)
        if set(priority_rows)!=priority_keys: raise RuntimeError('Priority filter mismatch')
        after=checked(client.get('/api/v1/alerts'),(200,))
        if canonical(before)!=canonical(after): raise RuntimeError('Qualified alerts changed during the test')
        with (out/'api_score_ids.csv').open('x',encoding='utf-8') as f:
            f.write('score_id\n');f.writelines(k+'\n' for k in sorted(stored))
        report.update(status='PASS',persisted=len(stored),priorities=len(priority_rows),duplicates=0,qualified_alerts_unchanged=True,all_payloads_match=True)
    except Exception as exc:
        report['error']=str(exc) if type(exc) is RuntimeError else type(exc).__name__
        raise
    finally:
        (out/'report.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    return report


def compare_ids(api_csv,splunk_csv):
    import csv
    def read(path):
        with Path(path).open(encoding='utf-8-sig',newline='') as f:
            rows=csv.DictReader(f)
            if 'score_id' not in (rows.fieldnames or []): raise ValueError('Missing score_id CSV column')
            ids=[r['score_id'] for r in rows]
            if not ids or any(not k for k in ids): raise ValueError('Empty ID data')
            return ids
    a,b=read(api_csv),read(splunk_csv)
    result=dict(api_count=len(a),splunk_count=len(b),api_duplicates=len(a)-len(set(a)),splunk_duplicates=len(b)-len(set(b)),missing_in_splunk=len(set(a)-set(b)),missing_in_api=len(set(b)-set(a)))
    result['status']='PASS' if not any(result[k] for k in ('api_duplicates','splunk_duplicates','missing_in_splunk','missing_in_api')) else 'FAIL'
    return result


def main():
    ap=argparse.ArgumentParser(description=__doc__); sub=ap.add_subparsers(dest='command',required=True)
    p=sub.add_parser('publish');p.add_argument('--input',required=True,type=Path);p.add_argument('--run-id',required=True);p.add_argument('--out',required=True,type=Path);p.add_argument('--base-url',default='http://127.0.0.1:8010')
    p=sub.add_parser('compare');p.add_argument('--api-csv',required=True,type=Path);p.add_argument('--splunk-csv',required=True,type=Path)
    a=ap.parse_args()
    try:
        if a.command=='compare':
            report=compare_ids(a.api_csv,a.splunk_csv)
        else:
            from dotenv import load_dotenv
            load_dotenv(ROOT/'.env',override=False)
            token=os.environ.get('API_TOKEN','').strip()
            if not token: raise RuntimeError('API_TOKEN missing')
            records,h=load_records(a.input,a.run_id)
            with httpx.Client(base_url=validate_base(a.base_url),headers={'Authorization':'Bearer '+token},timeout=15,trust_env=False,follow_redirects=False) as c:
                report=publish(c,records,a.run_id,a.out,h)
        print(json.dumps(report,indent=2));return 0 if report['status']=='PASS' else 1
    except Exception as exc:
        print('FAILED:', str(exc) if type(exc) is RuntimeError else type(exc).__name__)
        print('No automatic retry; check receipt/report before explicitly rerunning with a new evidence directory.')
        return 1

if __name__=='__main__': raise SystemExit(main())
