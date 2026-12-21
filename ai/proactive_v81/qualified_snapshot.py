"""Retrospective, read-only local bank snapshot experiment. Not a live detector.
The experiment counts retrieved records, including empty reconciled sources; never
certifies actual absence, nor manufactures active windows or SOC decisions.
"""
import argparse
from collections import Counter, defaultdict
from contextlib import closing
import csv
import hashlib
import json
import math
from pathlib import Path
import sqlite3
import subprocess
import time

import live_v81 as old
import proactive as p
import v81
import numpy as np
from threadpoolctl import threadpool_limits
from demo_lab.sensors import coverage_audit_v2 as audit, feature_engineering as fe, live_pipeline as lp
from demo_lab.scripts.collection_guard import single_writer

STATE=old.RUNTIME/'v81_qualified_snapshot'
SCOPE='LOCAL_BANK_RECONCILED_SNAPSHOT_EXPERIMENT_ONLY'
POLICY='active_buckets_reconciled_snapshot_v1'
SOURCES=('suricata','tstat','wazuh','aminer')
REFERENCE_SHA='0105afe55eb2afe6454d076a5deacd7f90421fba6f3bf3ae62e83c0e5dda6b25'
TRAIN=('fox','harrison','russellmitchell','santos','shaw')
DEFAULT_REFERENCE=old.ROOT.parent/'artifacts/proactive/20261211-220603-1b0274e9/results/windows_scored.csv'


def validate(a, upstream, now):
    if (a['schema_version'],a['audit_revision'],a['scope'],a['state'],a['coverage'])!=(1,'04B.2','LOCAL_BANK_COVERAGE_DIAGNOSTIC_ONLY','RUNNING','UNVERIFIED_PARTIAL'):
        raise ValueError('audit report blocked or incompatible')
    if any(a[k] is not False for k in ('live_scoring_ready','rf_ready','v81_ready')) or a['authorized_zero_count']!=0 or a['model_ready_windows']!=0:
        raise ValueError('unexpected readiness')
    t,u,c=(old.timestamp(a[k]) for k in ('generated_utc','upstream_generated_utc','cutoff_utc'))
    holdback=a.get('holdback_seconds',60)
    if holdback not in (30,60) or upstream.get('holdback_seconds',60)!=holdback: raise ValueError('holdback transition: wait for new audit')
    if not (-5<=now-t<=180 and -5<=now-u<=180 and u<=t+5 and c==int((u-holdback)//30)*30):
        raise ValueError('stale or inconsistent audit time')
    if (upstream['state'],upstream['scope'],upstream['schema_version'],upstream['coverage'])!=('RUNNING','LOCAL_BANK_DIAGNOSTIC_ONLY',1,'UNVERIFIED_PARTIAL') or any(upstream[k] is not False for k in ('live_scoring_ready','v81_ready','rf_ready')):
        raise ValueError('upstream stopped')
    if not -5<=now-old.timestamp(upstream['generated_utc'])<=180 or old.timestamp(upstream['generated_utc'])<u or old.timestamp(upstream['cutoff_utc'])<c:
        raise ValueError('upstream stale or behind audit')
    generation=a['observation_generation']; current=upstream['observation_generation']
    if (type(generation['rowid_max']) is not int or generation['rowid_max'] < 0
            or type(current['rowid_max']) is not int
            or (old.timestamp(upstream['generated_utc']) == u and current != generation)):
        raise ValueError('audit generation inconsistent')
    # Pipeline's rowid ceiling is scoped to its horizon; it can fall as old
    # rows age out. The pinned digest, not a global rowid assumption, verifies data.
    if a['window_summary_mismatches']!=0 or set(a['sources'])!=set(SOURCES):
        raise ValueError('audit mismatch')
    if a['window_count']!=30 or len(a['windows'])!=30 or [w['start'] for w in a['windows']]!=list(range(int(c)-900,int(c),30)):
        raise ValueError('audit window grid mismatch')
    for w in a['windows']:
        if type(w['start']) is not int or w['end']!=w['start']+30 or w['status']!='DIAGNOSTIC_ONLY' or w['v81_model_input'] is not None or w['live_scoring_ready'] is not False:
            raise ValueError('audit window schema')
    return int(c)


def check_health(a):
    # Current container generation, not merely a stale running flag. No changes to Docker.
    for s in SOURCES:
        current=audit.inspect_sensor(s)
        if current['running'] is not True or current['generation']!=a['sources'][s]['container']['generation']:
            raise ValueError('sensor stopped or generation changed: '+s)
    raw,_=audit.native.docker_text('inspect','--format','{{range .Config.Env}}{{if eq . "AMINER_LEARN=false"}}false{{end}}{{end}}','resilix-bank-sensors-aminer-1')
    if raw.strip()!='false': raise ValueError('AMiner detection configuration not confirmed')


def bucket(rows):
    # Same parser/category definitions as ZIP03 and original offline training.
    summary=lp.summarize(rows)
    if summary['feature_issues']: raise ValueError('ineligible feature record')
    b=p.Bucket()
    for x in rows:
        f=x['fields']; s=x['source']; t=x['event_time']
        if s=='tstat': b.flow((t,f['src_ip'],f['dest_ip'],f['dest_port'],f['flow_kind']))
        elif s=='wazuh': b.alert(p.alert_event({'data':{'timestamp':t},'rule':{'description':f['rule_description'],'level':f['rule_level']}},'wazuh'))
        elif s=='aminer': b.alert(p.alert_event({'LogData':{'DetectionTimestamp':t},'AnalysisComponent':{'AnalysisComponentName':f['analysis_component']}},'aminer'))
    return b.features(),summary


def classify(w,rows,sources):
    if w.get('observation_digest') != lp.snapshot_digest(rows):
        return None,'snapshot_changed'
    if w['upstream_summary_match'] is not True or w['feature_issues']:
        return None,'feature_quality_or_mismatch'
    if set(w['sources'])!=set(SOURCES): raise ValueError('source schema')
    counts=Counter(r['source'] for r in rows)
    for s in SOURCES:
        info=sources[s]; x=w['sources'][s]; n=counts[s]
        if info['read_usable'] is not True or info['container']['running'] is not True or info['continuity']['state']!='OBSERVED_OVERLAP_STABLE':
            return None,'source_not_stable'
        con=info['continuity']
        if any(con.get(k,0)!=0 for k in ('disappeared','changed','new_in_overlap')) or not con['overlap_start']<=w['start']<w['end']<=con['overlap_end']:
            return None,'awaiting_stable_overlap'
        if x['state'] not in ('ZERO_IN_RECONCILED_SNAPSHOT','OBSERVED_RECORDS_RECONCILED'):
            return None,'source_not_reconciled'
        if any(x[k]!=0 for k in ('not_in_sqlite','not_in_native_snapshot','payload_conflicts')) or x['coverage_verified'] is not False or x['zero_authorized_for_model'] is not False:
            return None,'source_conflict'
        if type(x['native_count']) is not int or type(x['sqlite_count']) is not int or x['native_count']!=n or x['sqlite_count']!=n or (x['state']=='ZERO_IN_RECONCILED_SNAPSHOT')!=(n==0):
            return None,'snapshot_changed'
    try: values,summary=bucket(rows)
    except (ValueError,KeyError,TypeError,OverflowError): return None,'invalid_feature_records'
    if summary['candidate_observed_features']!=w['observed_features'] or summary['feature_issues']!=w['feature_issues']:
        return None,'snapshot_changed'
    if any(summary['feature_records_used'].get(s,0)!=counts[s] for s in ('tstat','wazuh','aminer')):
        return None,'ineligible_feature_records'
    # Training creates only active buckets. A genuinely empty reconciled record set
    # is represented as a gap in the experiment, not an all-zero synthetic row.
    material=[audit.signature(r) for r in rows if r['source'] in SOURCES]
    result={'start':w['start'],'end':w['end'],'counts':dict((s,counts[s]) for s in SOURCES),
            'snapshot_digest':hashlib.sha256(lp.canonical(sorted(material)).encode()).hexdigest(),
            'technical_records':sum(r['fields'].get('quality')=='CAPTURE_QUALITY' for r in rows if r['source']=='wazuh'),
            'snapshot_zero_sources':[s for s in ('tstat','wazuh','aminer') if counts[s]==0],
            'row':old.validate_window(dict(scenario='bank-reconciled-snapshot',start=w['start'],end=w['end'],**values)) if values['flows'] or values['alerts'] else None}
    return result,'ACTIVE_RECONCILED' if result['row'] else 'EMPTY_RECONCILED_NOT_SCORED'


def lag_summary(rows):
    out={}
    for s in SOURCES:
        rr=[r for r in rows if r['source']==s]
        samples=[]; same_second=0; indexed_late=0
        for r in rr:
            event,index=r['event_time'],r['index_time']
            if not (math.isfinite(event) and math.isfinite(index)):
                samples.append(math.nan)
                continue
            indexed_late+=index>(int(event//30)+1)*30
            # Splunk _indextime is recorded at whole-second precision. EVE
            # retains fractions, so order within the same second is unknown.
            if index==math.floor(event):
                same_second+=1
            else:
                samples.append(index-event)
        stats=lp.latency_stats(samples)
        out[s]={'indexed_records':len(rr),'negative_or_invalid_lag':stats['invalid'],
                'same_second_unresolved':same_second,
                'event_to_index_p50_s':stats['median'],'event_to_index_p95_s':stats['p95'],
                'event_to_index_max_s':stats['maximum'],
                'index_after_window_end':indexed_late}
    return out


def training_reference(path):
    if path is None: return None
    path=Path(path)
    if path.stat().st_size>128*1024*1024: raise ValueError('training reference too large')
    raw=path.read_bytes()
    if hashlib.sha256(raw).hexdigest()!=REFERENCE_SHA: raise ValueError('training reference SHA mismatch')
    records=[]; counts=Counter(); seen=set()
    import io
    for r in csv.DictReader(io.StringIO(raw.decode('utf-8-sig'))):
        if r['scenario'] not in TRAIN: continue
        t=int(r['start']); key=(r['scenario'],t)
        if key in seen or t%30 or int(r['end'])!=t+30: raise ValueError('training window invalid')
        seen.add(key); vals={k:int(r[k]) for k in p.FEATURES}
        if any(x<0 for x in vals.values()) or not(vals['flows'] or vals['alerts']): raise ValueError('training feature invalid')
        records.append(vals); counts[r['scenario']]+=1
    if set(counts)!=set(TRAIN): raise ValueError('training scenarios missing')
    return {'sha256':REFERENCE_SHA,'scenario_counts':dict(counts),'features':distribution(records)}


def distribution(rows):
    if not rows:return {}
    return {k:{'n':len(rows),'min':float(min(r[k] for r in rows)), 'p50':float(np.median([r[k] for r in rows])),
               'p95':float(np.percentile([r[k] for r in rows],95)), 'max':float(max(r[k] for r in rows))} for k in p.FEATURES}


def score(engine,rows):
    tick=time.perf_counter()
    with threadpool_limits(limits=1):
        x,names=v81.matrix(rows,engine.meta['variant'])
        if names!=engine.meta['features'] or x.shape!=(len(rows),56) or not np.isfinite(x).all(): raise ValueError('matrix mismatch')
        value=float(engine.model.predict_proba(x[-1:])[0,1])
    if not math.isfinite(value) or not 0<=value<=1: raise ValueError('invalid score')
    return value,round((time.perf_counter()-tick)*1000,3)


def evaluate(a, upstream, rows, engine, db, now, reference=None):
    cutoff=validate(a,upstream,now)
    buckets=defaultdict(list)
    for r in rows:
        if not cutoff-900<=r['event_time']<cutoff: raise ValueError('rows out of audit horizon')
        buckets[int(r['event_time']//30)*30].append(r)
    accepted={}; states=Counter(); reasons=Counter(); active=[]; detail=[]; scores=[]; new=0; new_delays=[]; audit_delays=[]
    for w in a['windows']:
        item,status=classify(w,buckets[w['start']],a['sources']); states[status]+=1
        detail.append({'start':w['start'],'state':status,'snapshot_zero_sources':item['snapshot_zero_sources'] if item else [],'snapshot_counts':item['row'] if item and item['row'] else None})
        if item: accepted[w['start']]=item
        if item and item['row']: active.append(item['row'])
    with db:
        for t,item in reversed(accepted.items()):
            if not item['row']:continue
            slots=list(range(t-300,t+30,30))
            if any(x not in accepted for x in slots): reasons['insufficient_reconciled_elapsed_history']+=1;continue
            hist=[accepted[x] for x in slots]; records=[x['row'] for x in hist if x['row'] is not None]
            # Separate policy and store: never equate a snapshot count to a certified input.
            evidence={'model':old.MODEL_SHA256,'policy':POLICY,'generations':{s:a['sources'][s]['container']['generation'] for s in SOURCES},'history':hist}
            ident=hashlib.sha256(lp.canonical(evidence).encode()).hexdigest()
            previous=db.execute('SELECT payload FROM scores WHERE input_sha256=?',(ident,)).fetchone()
            if previous: scores.append(json.loads(previous[0]));continue
            started=time.time()
            val,ms=score(engine,records); finished=time.time()
            source_report=old.timestamp(a['upstream_generated_utc'])
            audited=old.timestamp(a['generated_utc'])
            if not t+30<=source_report<=audited<=started<=finished:
                raise ValueError('non-monotonic snapshot clock')
            result={'input_sha256':ident,'window_end_utc':lp.utc(t+30),'scored_utc':lp.utc(finished),'conditional_snapshot_score':val,
                    'active_history_rows':len(records),'reconciled_history_slots':11,'snapshot_zero_source_slots':sum(len(x['snapshot_zero_sources']) for x in hist),
                    'technical_wazuh_records_in_history':sum(x['technical_records'] for x in hist),'transform_and_inference_ms':ms,'window_end_to_score_seconds':round(finished-t-30,3),
                    'scope':SCOPE,'policy':POLICY,'model_sha256':old.MODEL_SHA256,'live_scoring_ready':False,'coverage':'UNVERIFIED_PARTIAL'}
            result.update(timing_class='RECENT_EXPERIMENT' if finished-t-30<=180 else 'BACKFILL',
                          close_to_pipeline_s=source_report-t-30,
                          pipeline_to_audit_s=audited-source_report,
                          audit_to_transform_s=started-audited,
                          transform_wall_s=finished-started)
            db.execute('INSERT INTO scores VALUES (?,?,?)',(ident,t+30,json.dumps(result,allow_nan=False)));scores.append(result);new+=1
            new_delays.append(finished-t-30);audit_delays.append(finished-audited)
    scores.sort(key=lambda r:r['window_end_utc'])
    return {'schema_version':1,'scope':SCOPE,'policy':POLICY,'generated_utc':lp.utc(time.time()),'audit_generated_utc':a['generated_utc'],'coverage':'UNVERIFIED_PARTIAL','live_scoring_ready':False,'v81_ready':False,'rf_ready':False,'authorized_zero_count':0,'model_ready_windows':0,
            'model_integrity':'VERIFIED','model_sha256':old.MODEL_SHA256,'status':'SNAPSHOT_EXPERIMENT' if scores else 'NO_ELIGIBLE_ACTIVE_WINDOWS',
            'window_count':30,'window_states':dict(states),'eligible_active_windows':len(scores),'reasons':dict(reasons),'new_scores':new,'history_score_count':db.execute('SELECT count(*) FROM scores').fetchone()[0],
            'snapshot_zero_source_slots':sum(len(x['snapshot_zero_sources']) for x in accepted.values()),
            'source_production_observed':{s:{'records_in_horizon':sum(r['source']==s for r in rows),'parsed_records_reported_all_times':a['sources'][s]['parsed_records_all_times'],'completeness':'NOT_ESTABLISHED'} for s in SOURCES},
            'new_score_latency_seconds':{'window_to_score':lp.latency_stats(new_delays),
                                         'audit_to_score':lp.latency_stats(audit_delays)},
            'event_to_index_latency':lag_summary(rows),'bank_snapshot_active_distribution':distribution(active),'training_reference':reference,'training_comparison_status':'DESCRIPTIVE_ONLY' if reference else 'REFERENCE_CSV_NOT_SUPPLIED',
            'windows':detail,'scores':scores,'limitations':['Retrospective experiment only. Zero means zero eligible retrieved records in reconciled snapshots, not proven absence; no certified model zeros.',
            'Only active windows enter the frozen transform, consistent with original training. Empty reconciled windows are gaps, not synthetic rows.',
            'Event to index time includes buffering and forwarding; actual Tstat emission time and availability at window close are not measured.',
            'No proof of complete sensor production, capture, log retention, delay bounds, training equivalence or predictive performance. No publication or SOC decisions.']}


def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--allow-snapshot-experiment',action='store_true',required=True);ap.add_argument('--once',action='store_true');ap.add_argument('--interval',type=int,default=30);ap.add_argument('--training-windows',type=Path);args=ap.parse_args()
    if not 15<=args.interval<=120:ap.error('interval 15..120')
    STATE.mkdir(parents=True,exist_ok=True)
    try:
        with single_writer(STATE/'qualification.lock'):
            engine=old.load_engine()
            reference=training_reference(args.training_windows or (DEFAULT_REFERENCE if DEFAULT_REFERENCE.is_file() else None))
            with closing(old.open_history(STATE/'scores.sqlite3')) as db:
                while True:
                    audit_file=audit.STATE/'latest.json'
                    revision=fe.revision(audit_file)
                    feature_file=fe.STATE/'latest.json'
                    feature_revision=fe.revision(feature_file)
                    waiting_for_features=False
                    try:
                        tick=time.perf_counter()
                        if sum(f.stat().st_size for f in STATE.glob('scores.sqlite3*'))>128*1024*1024: raise ValueError('local score store cap')
                        a=lp.read_json_report(audit_file);up=lp.read_json_report(fe.INPUT)
                        cutoff=validate(a,up,time.time())
                        waiting_for_features=True
                        proof=fe.matching_feature_proof(lp.read_json_report(feature_file),a,time.time())
                        if proof is None:
                            raise ValueError('waiting for Features on the audited snapshot')
                        waiting_for_features=False
                        reports_done=time.perf_counter()
                        check_health(a)
                        health_done=time.perf_counter()
                        rows=fe.read_rows(fe.DB,cutoff-900,cutoff,a['observation_generation'])
                        rows_done=time.perf_counter()
                        out=evaluate(a,up,rows,engine,db,time.time(),reference)
                        out['scorer_timing_ms']={'reports':(reports_done-tick)*1000,
                                                 'sensor_checks':(health_done-reports_done)*1000,
                                                 'sqlite_snapshot':(rows_done-health_done)*1000,
                                                 'evaluation':(time.perf_counter()-rows_done)*1000}
                        out['features_to_audit_report_seconds']=round(
                            old.timestamp(a['generated_utc'])-old.timestamp(proof['generated_utc']),3)
                        out['snapshot_evidence']={
                            'audit':a,
                            'audit_sha256':hashlib.sha256(lp.canonical(a).encode()).hexdigest(),
                            'features':proof,
                        }
                    except (OSError,RuntimeError,ValueError,KeyError,TypeError,AttributeError,OverflowError,sqlite3.Error,subprocess.SubprocessError) as e:
                        out={'schema_version':1,'scope':SCOPE,'generated_utc':lp.utc(time.time()),'status':'BLOCKED','reason':str(e)[:150] if isinstance(e,ValueError) else type(e).__name__,'coverage':'UNVERIFIED_PARTIAL','live_scoring_ready':False,'authorized_zero_count':0,'model_ready_windows':0,'scores':[]}
                    # While the parallel Features process catches up, let the API
                    # revalidate any previously published score against current reports.
                    if not waiting_for_features or not (STATE/'latest.json').exists():
                        lp.atomic_json(STATE/'latest.json',out)
                    print(json.dumps({k:out.get(k) for k in ('status','reason','window_states','eligible_active_windows','new_scores','history_score_count','training_comparison_status','authorized_zero_count','live_scoring_ready')},sort_keys=True),flush=True)
                    if args.once:return int(out['status']=='BLOCKED')
                    deadline=time.monotonic()+args.interval
                    while time.monotonic()<deadline:
                        time.sleep(.5)
                        if fe.revision(audit_file)!=revision:
                            break
                        if waiting_for_features and fe.revision(feature_file)!=feature_revision:
                            break
    except KeyboardInterrupt: print('Stopped. Check report freshness.');return 0
    except (OSError,RuntimeError,ValueError,KeyError,sqlite3.Error) as e: print('BLOCKED:',type(e).__name__,flush=True);return 1

if __name__=='__main__': raise SystemExit(main())
