"""Publish complete historical replay in bounded HEC batches, then evaluation events."""
import argparse, hashlib, json, os, re
from pathlib import Path
from publish_v81 import make_envelope, send_envelopes, SplunkError

SCENARIOS=('wheeler','wilson')

def digest(path):
    h=hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda:f.read(1024*1024),b''):h.update(chunk)
    return h.hexdigest()

def prepare(directory,run):
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,80}',run):raise ValueError('invalid run id')
    report=json.loads((directory/'report.json').read_text(encoding='utf-8'))
    source=directory/'scores.jsonl'
    if report['status']!='PASS' or report['independent_test'] is not False or report['scores_sha256']!=digest(source):raise ValueError('invalid replay evidence')
    payloads=[]; seen=set(); counts={s:0 for s in SCENARIOS}
    with source.open(encoding='utf-8') as f:
        for line in f:
            env=make_envelope(json.loads(line),run,test_only=True); e=env['event']; key=e['score_id']
            if key in seen or e['scenario'] not in counts:raise ValueError('duplicate/invalid score')
            seen.add(key);counts[e['scenario']]+=1;payloads.append(env)
    if len(payloads)!=report['score_windows'] or not all(counts.values()):raise ValueError('incomplete score set')
    ai={r['scenario']:r for r in report['ai']['opportunities']}; rules={r['scenario']:r for r in report['rules']['opportunities']}
    metrics=[]
    for s in SCENARIOS:
        a,b=ai[s],rules[s]; x,y=a['latency_seconds'],b['latency_seconds']; both=x is not None and y is not None
        event=dict(run_id=run,scenario=s,metric_id='v81-metric-'+hashlib.sha256((run+':'+s).encode()).hexdigest(),event_kind='historical_evaluation',simulation=True,test_only=True,historical_test_reused=True,independent_test=False,score_windows=counts[s],early_start=a['early_start'],critical_start=a['critical_start'],ai_first=a['first_decision'],rule_first=b['first_decision'],ai_ttd=x,rule_ttd=y,paired=both,gain_seconds=y-x if both else None,ai_margin=a['margin_seconds'],rule_margin=b['margin_seconds'])
        metrics.append(dict(index=os.getenv('SPLUNK_INDEX','resilix_alerts'),source='resilix:replay_146',sourcetype='resilix:v81:metrics',time=a['critical_start'],event=event))
    return payloads,metrics

def publish(directory,run):
    scores,metrics=prepare(directory,run)
    with (directory/'hec_replay_receipt.jsonl').open('x',encoding='utf-8') as f:
        def send(batch,kind,number):
            ids=[e['event'].get('score_id',e['event'].get('metric_id')) for e in batch]
            row=dict(kind=kind,batch=number,count=len(batch),ids=ids)
            f.write(json.dumps(dict(row,status='pending'))+'\n');f.flush()
            try: send_envelopes(batch)
            except SplunkError:
                f.write(json.dumps(dict(row,status='unconfirmed'))+'\n');f.flush();raise
            f.write(json.dumps(dict(row,status='accepted'))+'\n');f.flush()
        for i in range(0,len(scores),200):send(scores[i:i+200],'scores',i//200)
        send(metrics,'metrics',0)
    print(f'HEC ACCEPTED: {len(scores)} scores, {len(metrics)} metrics; RUN ID: {run}')
    print('Indexation still requires Splunk validation. No automatic retry.')

if __name__=='__main__':
    from dotenv import load_dotenv
    ap=argparse.ArgumentParser();ap.add_argument('--directory',type=Path,required=True);ap.add_argument('--run-id',required=True);a=ap.parse_args()
    load_dotenv(Path(__file__).resolve().parents[1]/'.env',override=True)
    if os.getenv('SPLUNK_ENABLED','').lower()!='true':raise SystemExit('Splunk disabled')
    try:publish(a.directory,a.run_id)
    except (OSError,ValueError,SplunkError) as exc:raise SystemExit(str(exc) if isinstance(exc,SplunkError) else type(exc).__name__) from None
