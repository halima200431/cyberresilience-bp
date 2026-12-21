"""Read-only bank feature diagnostics. No scoring, no model deserialization or publication."""
import argparse
from collections import Counter, defaultdict
from contextlib import closing
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import sqlite3
import time

from demo_lab.scripts.collection_guard import single_writer
from demo_lab.sensors import live_pipeline as p

ROOT = p.ROOT
STATE = ROOT / 'demo_lab/sensors/runtime/feature_engineering'
INPUT = p.STATE / 'latest.json'
DB = p.STATE / 'observations.sqlite3'
MAX_ROWS = 50000
MAX_AGE = 180  # operator freshness policy, not a coverage certificate
FEATURES = p.FEATURES
FLOW = ('flows','incomplete_tcp','udp','max_client_targets','max_client_ports')
CATEGORIES = ('high_alerts','scan_alerts','auth_failures','web_alerts')
SOURCES = tuple(p.FIELDS)
COUNTERS = ('decoder_pkts','decoder_bytes','decoder_tcp','decoder_udp','decoder_invalid','kernel_packets','kernel_drops','kernel_ifdrops')


def rf_contract(root=ROOT):
    names = json.loads((root/'api/features.json').read_text(encoding='utf-8'))
    if not isinstance(names,list) or len(names)!=78 or len(set(names))!=78 or not all(isinstance(x,str) for x in names):
        raise ValueError('RF schema invalid')
    return names


def v81_contract():
    units = {k:'observed records per 30 s' for k in FEATURES}
    units.update(max_client_targets='distinct destination IP addresses per client, maximum',max_client_ports='distinct destination ports per client, maximum')
    desc = {'flows':'completed/incomplete TCP and UDP records by flow end',
            'incomplete_tcp':'tcp_nocomplete.csv records by flow end', 'udp':'UDP records by flow end',
            'max_client_targets':'maximum distinct destination IP addresses for one client, independent of destination port',
            'max_client_ports':'maximum distinct server ports for one client',
            'alerts':'Wazuh plus non-training AMiner observations',
            'suricata':'Wazuh descriptions starting Suricata: (no second EVE count)',
            'aminer':'AMiner observations explicitly outside training',
            'high_alerts':'training parser severity >= 10',
            'scan_alerts':'training parser scan description category',
            'auth_failures':'training parser authentication description category',
            'web_alerts':'training parser web description category'}
    return [{'name':k,'sources':(['tstat'] if k in FLOW else ['wazuh'] if k=='suricata' else ['aminer'] if k=='aminer' else ['wazuh','aminer']),
             'unit':units[k],'definition':desc[k]} for k in FEATURES]


def transformed_names():
    # Names/order transcribed from v8_data.arrays(network, step=30, enhanced=True),
    # used by v81.matrix(hard_positive). No fabricated numeric model vectors.
    names=[k+'_log' for k in FEATURES]
    ratios=(('incomplete_tcp','flows'),('udp','flows'),('suricata','alerts'),('scan_alerts','alerts'),('web_alerts','alerts'),('max_client_ports','flows'))
    names.extend(a+'_per_'+b for a,b in ratios)
    names.extend(k+'_delta_past300' for k in FEATURES)
    for w in (60,300):
        names.extend(k+f'_trailing{w}' for k in FEATURES)
        names.append(f'active_fraction{w}')
    return names


def metadata_status(root):
    # JSON only: no joblib/pickle deserialization. Reference archive excludes binaries.
    base=root/'ai/proactive_v81'
    path=base/'evidence/selection_frozen.json'
    result={'v81_model_file_present':(base/'models/ai.joblib').is_file(),
            'rf_model_file_present':(root/'models/random_forest.joblib').is_file(),
            'v81_frozen_metadata':'UNAVAILABLE','model_binary_validation':'NOT_PERFORMED'}
    if path.is_file():
        try:
            if path.stat().st_size>1024*1024: raise ValueError()
            m=json.loads(path.read_text(encoding='utf-8'))['policies']['ai']
            match=(m['base']==list(FEATURES) and m['features']==transformed_names() and
                   (m['mode'],m['variant'],m['step'],m['hold_seconds'])==('ai','hard_positive',30,120))
            result['v81_frozen_metadata']='SCHEMA_MATCH' if match else 'SCHEMA_MISMATCH'
        except (OSError,ValueError,KeyError,TypeError): result['v81_frozen_metadata']='INVALID'
    return result


def timestamp(s):
    d=datetime.fromisoformat(s.replace('Z','+00:00'))
    if d.tzinfo is None: raise ValueError('timezone missing')
    return d.timestamp()


def read_snapshot(path, now):
    s=p.read_json_report(path)
    if (s['schema_version'],s['scope'],s['state'],s['coverage'])!=(1,'LOCAL_BANK_DIAGNOSTIC_ONLY','RUNNING','UNVERIFIED_PARTIAL'):
        raise ValueError('unexpected or stopped upstream snapshot')
    if any(s[k] is not False for k in ('live_scoring_ready','rf_ready','v81_ready')): raise ValueError('unexpected upstream readiness')
    generated=timestamp(s['generated_utc']); cutoff=timestamp(s['cutoff_utc'])
    if not -5<=now-generated<=MAX_AGE: raise ValueError('upstream snapshot stale or future')
    if s['window_seconds']!=30 or s['holdback_seconds'] not in (30,60) or cutoff!=int((generated-s['holdback_seconds'])//30)*30: raise ValueError('window contract mismatch')
    windows=s['windows']
    if not isinstance(windows,list) or len(windows)!=s['window_count'] or len(windows)>30: raise ValueError('invalid window count')
    prev=cutoff-930
    for w in windows:
        a,b=w['start'],w['end']
        if type(a) is not int or type(b) is not int or a%30 or b-a!=30 or a<=prev or not cutoff-900<=a<b<=cutoff: raise ValueError('unaligned, overlapping or out-of-range window')
        prev=a
        if set(w['candidate_observed_features'])!=set(FEATURES) or w['live_scoring_ready'] is not False: raise ValueError('unexpected feature schema')
        if any(v is not None and (type(v) is not int or v<0) for v in w['candidate_observed_features'].values()): raise ValueError('invalid feature count')
    return s, generated, int(cutoff)


def read_rows(path, start, end, generation=None):
    # No creation, schema migration, checkpoint or deletion in the upstream database.
    with closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True,timeout=5)) as db:
        db.execute('PRAGMA query_only=ON'); db.execute('BEGIN')
        sql='SELECT id,event_time,index_time,data FROM observations WHERE event_time>=? AND event_time<?'
        args=[start,end]
        if generation is not None:
            boundary=generation['rowid_max']
            if type(boundary) is not int or boundary<0: raise ValueError('invalid observation generation')
            sql+=' AND rowid<=?'
            args.append(boundary)
        data=db.execute(sql+' ORDER BY event_time,id LIMIT ?', (*args,MAX_ROWS+1)).fetchall()
        if len(data)>MAX_ROWS: raise ValueError('audit row cap reached')
        rows=[]
        for oid,t,ing,raw in data:
            x=json.loads(raw)
            if (oid,t,ing)!=(x['observation_id'],x['event_time'],x['index_time']) or x['source'] not in SOURCES or x['kind'] not in p.KINDS[x['source']] or not isinstance(x['fields'],dict): raise ValueError('invalid stored observation')
            rows.append(x)
        db.rollback()
    if generation is not None and p.snapshot_digest(rows)!=generation['sha256']:
        raise ValueError('observation generation digest mismatch')
    return rows


def stat_deltas(rows):
    stats=[r for r in rows if r['source']=='suricata' and r['kind']=='stats' and r['fields'].get('quality')=='CUMULATIVE_COUNTERS']
    out={}
    for key in COUNTERS:
        samples=0; total=0; rejected=0; seconds=0.0
        for a,b in zip(stats,stats[1:]):
            x,y=a['fields'].get(key),b['fields'].get(key); elapsed=b['event_time']-a['event_time']
            # Restrict to pairs within the same window, plausible adjacent timestamps, monotonic counters.
            # A reset between two samples can still be invisible; never assert full interval coverage.
            if type(x) is not int or type(y) is not int or not 0<=x<=y or not 0<elapsed<=20:
                rejected+=1; continue
            samples+=1; total+=y-x; seconds+=elapsed
        out[key]={'observed_delta':total if samples else None,'accepted_pairs':samples,'rejected_pairs':rejected,'observed_pair_seconds':round(seconds,3)}
    return out


def audit_window(start,rows,published,contracts):
    current=p.summarize(rows)
    vals=current['candidate_observed_features']; used=current['feature_records_used']
    checks={k:current[k]==published[k] for k in ('observed_source_counts','observed_kinds','quality_counts','candidate_observed_features','feature_records_used','feature_issues')} if published else {}
    provenance=[]
    for c in contracts:
        k=c['name']; sources=c['sources']; n={s:used.get(s,0) for s in sources}
        absent=[s for s in sources if not n[s]]
        v=vals[k]
        provenance.append({'name':k,'observed_value':v,'unit':c['unit'],'source_records_used':n,
                           'sources_without_eligible_records':absent,
                           'state':'MISSING' if v is None else 'PARTIAL_OBSERVATION',
                           'coverage_verified':False,'model_value':None})
    web=[r for r in rows if r['source']=='nginx']; paths=[r['fields'].get('path') for r in web]
    known=sum(isinstance(x,str) and x.startswith('/') for x in paths)
    tech=Counter(r['source'] for r in rows if r['fields'].get('quality')=='CAPTURE_QUALITY')
    relays=sum(r['source']=='wazuh' and r['fields'].get('quality')=='CAPTURE_QUALITY' and str(r['fields'].get('rule_description','')).lower().startswith('suricata:') for r in rows)
    return {'start':start,'end':start+30,'status':'DIAGNOSTIC_ONLY','live_scoring_ready':False,
            'observed_source_counts':current['observed_source_counts'],'quality_counts':current['quality_counts'],
            'feature_issues':current['feature_issues'],'v81_features':provenance,'v81_observed_count':sum(v is not None for v in vals.values()),
            'v81_model_input':None,'rf_model_input':None,
            'upstream_summary_match':bool(checks) and all(checks.values()),'upstream_summary_checks':checks,
            'indexed_after_window_end':sum(r['index_time']>start+30 for r in rows),
            'web_diagnostics':{'health_requests':paths.count('/health'),'other_known_paths':known-paths.count('/health'),'unknown_paths':len(paths)-known,'application_events':current['observed_source_counts']['application']},
            'capture_quality_observations':dict(tech),'technical_suricata_relays_observed':relays,
            'suricata_counter_deltas_within_window':stat_deltas(rows),
            'rf_destination_port_candidate_records':sum(r['source']=='tstat' and type(r['fields'].get('dest_port')) is int and 0<=r['fields']['dest_port']<=65535 for r in rows)}


def audit(snapshot_path,db_path,now,root=ROOT):
    snap,generated,cutoff=read_snapshot(snapshot_path,now)
    rows=read_rows(db_path,cutoff-900,cutoff,snap['observation_generation'])
    buckets=defaultdict(list)
    for r in rows: buckets[int(r['event_time']//30)*30].append(r)
    published={w['start']:w for w in snap['windows']}; contracts=v81_contract()
    windows=[audit_window(t,v,published.get(t),contracts) for t,v in sorted(buckets.items())]
    names=rf_contract(root)
    counts=Counter(w['v81_observed_count'] for w in windows)
    freshness={k:None if snap['latest_event_by_source'][k] is None else round(generated-timestamp(snap['latest_event_by_source'][k]),3) for k in SOURCES}
    return {'schema_version':1,'scope':'LOCAL_BANK_FEATURE_DIAGNOSTIC_ONLY','state':'RUNNING','generated_utc':p.utc(now),
            'observation_generation':snap['observation_generation'],'upstream_generated_utc':snap['generated_utc'],'cutoff_utc':snap['cutoff_utc'],'coverage':'UNVERIFIED_PARTIAL',
            'live_scoring_ready':False,'rf_ready':False,'v81_ready':False,
            'source_age_seconds_at_upstream_snapshot':freshness,'upstream_counters':snap['counters'],
            'window_count':len(windows),'upstream_window_count':len(published),'observations_in_windows':len(rows),
            'window_summary_mismatches':sum(not w['upstream_summary_match'] for w in windows)+len(set(published)-set(buckets)),
            'v81':{'base_count':12,'transformed_count':56,'window_seconds':30,'history_seconds':300,'hold_seconds':120,
                   'input_contract':contracts,'ordered_transformed_features':transformed_names(),'observed_feature_count_histogram':dict(sorted(counts.items())),
                   'fully_observed_windows':counts[12],'model_ready_windows':0,
                   'blockers':['coverage_not_certified','training_equivalence_not_validated','temporal_availability_not_certified']},
            'rf':{'expected_count':78,'certified_count':0,'ordered_features':[{'name':k,'status':'CANDIDATE_ONLY' if k=='Destination Port' else 'UNAVAILABLE_FROM_NORMALIZED_SCHEMA',
                   'source':'tstat.dest_port' if k=='Destination Port' else None,'unit':'port number' if k=='Destination Port' else None,
                   'reason':'flow direction and training equivalence unverified' if k=='Destination Port' else 'exact per-flow measure not available in ZIP03 normalized records'} for k in names],
                   'model_ready_flows':0},
            'local_artifacts':metadata_status(root),'windows':windows,'limitations':['Snapshot and SQLite may differ because of late arrivals; mismatch is diagnostic, not corruption proof.',
                'All windows are revisable and not sealed. No synthetic windows or missing-value imputation.',
                'A numeric zero is an observed count only; coverage is not certified. Technical Wazuh relays are retained for training-definition parity, not confirmed attacks.',
                'Suricata deltas are within-window sample differences, not full-window totals. No cross-window extrapolation.',
                'NGINX other paths are not proof of human activity. No model loaded or invoked; no scores, API, HEC, SOAR or changes to sensors.']}


def feature_proof(report):
    return {key: report[key] for key in (
        'generated_utc', 'upstream_generated_utc', 'cutoff_utc',
        'observation_generation', 'window_summary_mismatches')}


def matching_feature_proof(report, audit, now):
    if (report.get('schema_version'), report.get('scope'), report.get('state'),
            report.get('coverage'), report.get('live_scoring_ready'),
            report.get('window_summary_mismatches')) != (
                1, 'LOCAL_BANK_FEATURE_DIAGNOSTIC_ONLY', 'RUNNING', 'UNVERIFIED_PARTIAL', False, 0):
        raise ValueError('feature report blocked or incompatible')
    if report['live_scoring_ready'] is not False or not -5 <= now - timestamp(report['generated_utc']) <= MAX_AGE:
        raise ValueError('feature report stale or incompatible')
    proofs = report.get('snapshot_proofs', [])
    if not isinstance(proofs, list) or len(proofs) > 32:
        raise ValueError('invalid feature proofs')
    for proof in [feature_proof(report), *reversed(proofs)]:
        if (proof['upstream_generated_utc'], proof['cutoff_utc'], proof['observation_generation']) != (
                audit['upstream_generated_utc'], audit['cutoff_utc'], audit['observation_generation']):
            continue
        if (proof['window_summary_mismatches'] == 0
                and 0 <= timestamp(proof['generated_utc']) - timestamp(proof['upstream_generated_utc'])
                and -5 <= now - timestamp(proof['generated_utc']) <= MAX_AGE):
            return proof
    return None


def revision(path):
    try:
        info=path.stat()
        return info.st_ino, info.st_size, info.st_mtime_ns
    except OSError:
        return None


def await_report(path,previous,interval):
    deadline=time.monotonic()+interval
    while revision(path)==previous:
        remaining=deadline-time.monotonic()
        if remaining<=0:
            break
        time.sleep(min(.5,remaining))


def main():
    parser=argparse.ArgumentParser(description=__doc__); parser.add_argument('--once',action='store_true'); parser.add_argument('--interval',type=int,default=15); a=parser.parse_args()
    if not 10<=a.interval<=120: parser.error('interval 10..120')
    STATE.mkdir(parents=True,exist_ok=True)
    try:
        with single_writer(STATE/'feature_engineering.lock'):
            proofs=[]
            while True:
                try:
                    tick=time.perf_counter()
                    previous=revision(INPUT)
                    out=audit(INPUT,DB,time.time())
                    out['feature_audit_ms']=(time.perf_counter()-tick)*1000
                    out['generated_utc']=p.utc(time.time())
                    if out['window_summary_mismatches'] == 0:
                        proof=feature_proof(out)
                        proofs=[x for x in proofs if timestamp(out['generated_utc'])-timestamp(x['generated_utc']) <= MAX_AGE]
                        proofs=[*proofs[-31:], proof]
                    out['snapshot_proofs']=proofs
                except (OSError,ValueError,KeyError,TypeError,AttributeError,OverflowError,sqlite3.Error) as e:
                    proofs=[]
                    out={'schema_version':1,'scope':'LOCAL_BANK_FEATURE_DIAGNOSTIC_ONLY','state':'BLOCKED','generated_utc':p.utc(time.time()),'coverage':'UNVERIFIED_PARTIAL','live_scoring_ready':False,'rf_ready':False,'v81_ready':False,'error_type':type(e).__name__,'reason':str(e) if isinstance(e,ValueError) and len(str(e))<160 else 'input or local database unavailable'}
                p.atomic_json(STATE/'latest.json',out)
                print(json.dumps({'status':out['state'],'windows':out.get('window_count',0),'v81_observed_histogram':out.get('v81',{}).get('observed_feature_count_histogram',{}),'rf_certified_features':0,'model_ready_windows':0,'summary_mismatches':out.get('window_summary_mismatches'),'reason':out.get('reason'),'live_scoring_ready':False},sort_keys=True),flush=True)
                if a.once: return int(out['state']!='RUNNING')
                await_report(INPUT,previous,a.interval)
    except KeyboardInterrupt:
        print('Stopped. Check report freshness.'); return 0
    except (RuntimeError, OSError) as e:
      import traceback

      print(
        'BLOCKED:',
        type(e).__name__,
        str(e),
        flush=True
      )

      traceback.print_exc()
      return 1

if __name__=='__main__': raise SystemExit(main())
