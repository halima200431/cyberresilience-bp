"""Convert existing inference JSONL to the additive surveillance contract. No I/O to SOC."""
import argparse
import json
from pathlib import Path
from api.proactive_contract import THRESHOLD, score_id, utc, validate_surveillance

FIELDS = {'version','scenario','window_end','score','threshold','hold_seconds','mode','raw_priority','ai_priority','rule','priority','action_mode','replay'}


def adapt(record, run_id, service_id, *, test_only=False):
    if not isinstance(record, dict) or set(record) != {'time','sourcetype','event'} or record['sourcetype'] != 'resilix:v81:score':
        raise ValueError('Invalid inference envelope')
    e, t = record['event'], record['time']
    if not isinstance(e, dict) or set(e) != FIELDS:
        raise ValueError('Invalid inference fields')
    if type(t) is not int or not 30 <= t <= 253402300799 or t % 30 or type(e['window_end']) is not int or e['window_end'] != t:
        raise ValueError('Invalid original window')
    if (e['version'], e['mode'], e['threshold'], e['hold_seconds'], e['action_mode']) != ('8.1','ai',THRESHOLD,120,'human_review') or e['replay'] is not True:
        raise ValueError('Invalid frozen policy')
    if any(type(e[k]) is not int or e[k] not in (0,1) for k in ('raw_priority','ai_priority','rule','priority')) or e['priority'] != e['ai_priority']:
        raise ValueError('Invalid priority')
    uid = score_id(run_id, e['scenario'], t)
    return validate_surveillance(dict(schema_version='1.0',event_kind='surveillance_score',event_id=uid,score_id=uid,correlation_id=uid,run_id=run_id,scenario=e['scenario'],detector='gradient_boosting',model_version='8.1',service_id=service_id,window_start=utc(t-30),window_end=utc(t),decision_timestamp=utc(t),score=e['score'],threshold=THRESHOLD,hold_seconds=120,raw_priority=bool(e['raw_priority']),priority=bool(e['priority']),rule=bool(e['rule']),qualification_status='pending_review' if e['priority'] else 'not_required',action_mode='human_review',simulation=True,replay=True,test_only=test_only))


def convert(source, out, run_id, service_id, *, test_only=False):
    seen=set(); n=0; priorities=0
    with Path(source).open(encoding='utf-8-sig') as src, Path(out).open('x',encoding='utf-8',newline='\n') as dst:
        try:
            for line in src:
                p=adapt(json.loads(line),run_id,service_id,test_only=test_only)
                if p['score_id'] in seen: raise ValueError('Duplicate score')
                seen.add(p['score_id']); n+=1; priorities+=p['priority']
                dst.write(json.dumps(p,allow_nan=False)+'\n')
            if not n: raise ValueError('Empty input')
        except BaseException:
            dst.close(); Path(out).unlink(); raise
    return n,priorities


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input',required=True,type=Path);parser.add_argument('--out',required=True,type=Path)
    parser.add_argument('--run-id',required=True);parser.add_argument('--service-id',required=True);parser.add_argument('--test-only',action='store_true')
    a=parser.parse_args();n,p=convert(a.input,a.out,a.run_id,a.service_id,test_only=a.test_only)
    print(f'RESILIXAI-145: PASS; {n} scores, {p} priorities, run={a.run_id}')
