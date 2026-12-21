"""Read-only projections of local lab reports. No inference, publication or decisions."""
import hmac
import json
import math
import sqlite3
import time
from collections import defaultdict
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from fastapi import HTTPException, Request, Depends
from fastapi.security import HTTPBearer
from app.soc_manager import read_status
from api.v81_review_signal import review_signal
from demo_lab.sensors.live_pipeline import read_json_report

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / 'demo_lab/sensors/runtime'
SOURCES = ('nginx','application','suricata','tstat','wazuh','aminer')
V81_SCOPE = 'LOCAL_BANK_RECONCILED_SNAPSHOT_EXPERIMENT_ONLY'
RF_SCOPE = 'RF_SYNTHETIC_MODERN_REFERENCE_SMOKE_ONLY'
V81_SHA = '71d0cf081ea3f2fe20e7ca6bfc541a61f527ae4b4dcc586d66b7b03edba1d8f9'
RF_SHA = '000a90eeae683176b4de16798a7af352efc66dc5d9016f19069a5857ca868b87'
# Name, exact scope, allowed states, maximum age (None = offline artifact).
REPORTS = {
 'rf_bank': ('rf_bank_live_experiment','RF_LOCAL_BANK_LOOPBACK_EXPERIMENT_ONLY',('CAPTURING','BANK_EXPERIMENT_SCORED','NO_DATA_BEARING_FLOWS','CAPTURE_QUALITY_BLOCKED','BLOCKED_MODEL','BLOCKED_CAPTURE','STOPPED'),90),
 'pipeline': ('live_pipeline','LOCAL_BANK_DIAGNOSTIC_ONLY',('RUNNING','BLOCKED','STOPPED'),180),
 'features': ('feature_engineering','LOCAL_BANK_FEATURE_DIAGNOSTIC_ONLY',('RUNNING','BLOCKED','STOPPED'),180),
 'coverage': ('coverage_audit','LOCAL_BANK_COVERAGE_DIAGNOSTIC_ONLY',('RUNNING','BLOCKED','STOPPED'),180),
 'v81': ('v81_qualified_snapshot',V81_SCOPE,('SNAPSHOT_EXPERIMENT','NO_ELIGIBLE_ACTIVE_WINDOWS','BLOCKED'),180),
 'rf': ('rf_live','LOCAL_BANK_RF_EXPLICIT_BATCH_EXPERIMENT_ONLY',('WAITING_COMPATIBLE_FLOW_EXPORT','EXPLICIT_BATCH_EXPERIMENT','BLOCKED_MODEL','BLOCKED_BATCH'),180),
 'rf_capture': ('rf_network_features','LOCAL_BANK_RF_CANDIDATE_FEATURES_ONLY',('CANDIDATE_FEATURES_EXTRACTED','PARTIAL_CANDIDATE_FEATURES_EXTRACTED','NO_COMPLETE_CANDIDATE_FLOWS','CAPTURE_QUALITY_BLOCKED','BLOCKED'),180),
 'rf_validation': ('rf_feature_validation','LOCAL_BANK_RF_MATCHED_REFERENCE_EXPERIMENT_ONLY',('AUDIT_ONLY','REFERENCE_COMPARED','NO_ELIGIBLE_DATA_FLOWS','MATCHED_REFERENCE_EXPERIMENT','BLOCKED_REFERENCE_OR_EXPERIMENT'),180),
 'rf_smoke': ('rf_cicids_compat',RF_SCOPE,('SYNTHETIC_RF_SMOKE_TEST','BLOCKED','COMPATIBILITY_AUDIT','MODERN_REFERENCE_AUDITED','MODERN_REFERENCE_COMPARED'),None),
}

def utc(t): return datetime.fromtimestamp(t,timezone.utc).isoformat()
def stamp(s):
    if not isinstance(s,str): raise ValueError('timestamp')
    d=datetime.fromisoformat(s.replace('Z','+00:00'))
    if d.tzinfo is None: raise ValueError('timezone')
    return d.timestamp()
def safe_stamp(s):
    try: return utc(stamp(s))
    except (ValueError,TypeError,OverflowError,OSError): return None

def count(x): return x if type(x) is int and 0<=x<=10**15 else None

def counter(x):
    return count(int(x)) if isinstance(x,str) and x.isascii() and x.isdigit() and len(x)<=16 else count(x)

def num(x, hi=10**15):
    return float(x) if type(x) in (int,float) and 0<=x<=hi and math.isfinite(x) else None

def obj(x): return x if isinstance(x,dict) else {}
def counts(d, keys): return {k:count(obj(d).get(k)) for k in keys}
def rows(x, n): return x[:n] if isinstance(x,list) else []

def read_report(runtime, key, now):
    folder,scope,states,max_age=REPORTS[key]
    meta={'availability':'MISSING','reported_state':None,'generated_utc':None,'age_seconds':None,'offline_artifact':max_age is None}
    try:
        d=read_json_report(runtime/folder/'latest.json')
        if not isinstance(d,dict) or d.get('scope')!=scope or d.get('schema_version')!=1: raise ValueError('schema')
        age=now-stamp(d['generated_utc']); state=d.get('state',d.get('status'))
        if age < -5 or state not in states: raise ValueError('state')
        meta.update(reported_state=state,generated_utc=safe_stamp(d['generated_utc']),age_seconds=round(max(0,age),1))
        meta['availability']='OFFLINE_ARTIFACT' if max_age is None else ('STALE' if age>max_age else 'BLOCKED' if state.startswith('BLOCKED') or state=='STOPPED' else 'FRESH')
        if state.startswith('BLOCKED') or state=='STOPPED':
            reason=d.get('reason')
            if isinstance(reason,str): meta['reported_reason']=reason[:150]
            return meta,{}
        if max_age is not None and age>max_age: return meta,{}
        return meta,d
    except FileNotFoundError: return meta,{}
    except (OSError,ValueError,KeyError,TypeError,OverflowError):
        meta['availability']='INVALID_OR_UNAVAILABLE'; return meta,{}

def v81_score(r):
    if not isinstance(r,dict) or r.get('scope')!=V81_SCOPE or r.get('model_sha256')!=V81_SHA or r.get('live_scoring_ready') is not False: return None
    val=num(r.get('conditional_snapshot_score'),1); end=safe_stamp(r.get('window_end_utc')); scored=safe_stamp(r.get('scored_utc'))
    if val is None or not end or not scored or stamp(scored)<stamp(end):return None
    return {'window_end_utc':end,'scored_utc':scored,'score':val,'inference_ms':num(r.get('transform_and_inference_ms')),'delay_seconds':num(r.get('window_end_to_score_seconds')),'active_history_rows':count(r.get('active_history_rows')),'snapshot_zero_source_slots':count(r.get('snapshot_zero_source_slots'))}

def history(runtime):
    path=runtime/'v81_qualified_snapshot/scores.sqlite3'
    try:
        with closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True,timeout=1)) as db:
            db.execute('PRAGMA query_only=ON')
            # Bounded historic display. Revisions: retain most recent scored value per window.
            raw=db.execute('SELECT payload FROM scores ORDER BY window_end DESC LIMIT 300').fetchall()
        valid={}
        for (payload,) in raw:
            if len(payload)>65536: continue
            try: r=v81_score(json.loads(payload))
            except (ValueError,TypeError): continue
            if r and (r['window_end_utc'] not in valid or r['scored_utc']>valid[r['window_end_utc']]['scored_utc']):valid[r['window_end_utc']]=r
        return {'availability':'HISTORICAL_READ','scores':sorted(valid.values(),key=lambda r:r['window_end_utc'])[-100:]}
    except (OSError,sqlite3.Error,ValueError,TypeError):return {'availability':'UNAVAILABLE','scores':[]}

def bank_rf_projection(d, now):
    # Only fresh experimental scores from the separately scoped passive collector.
    empty={'status':'UNAVAILABLE','model_loaded':False,'scores':[],'scored_flows':None,'data_bearing_flows':None,'capture_end_utc':None,'batch_inference_ms':None,'quarantined_tuples':None,'drops':None}
    if (not d or d.get('origin')!='OBSERVED_LOCAL_BANK_TCP_METADATA' or d.get('model_sha256')!=RF_SHA
        or d.get('live_scoring_ready') is not False or d.get('rf_ready') is not False
        or d.get('model_input_authorized') is not False or d.get('training_equivalence')!='NOT_ESTABLISHED'
        or d.get('certified_features')!=0):return empty
    end=safe_stamp(d.get('capture_end_utc')); scored=safe_stamp(d.get('scored_utc'))
    start=safe_stamp(d.get('capture_start_utc'))
    if not start or not end or not 0<=stamp(end)-stamp(start)<=45:
        start=None
    status=d.get('status'); result=dict(empty,status=status,model_loaded=d.get('model_integrity')=='VERIFIED_LOADED',capture_start_utc=start,capture_end_utc=end,
        data_bearing_flows=count(d.get('data_bearing_flows')),scored_flows=count(d.get('scored_flows')),quarantined_tuples=count(d.get('quarantined_tuples')),drops=count(d.get('drops')))
    if status!='BANK_EXPERIMENT_SCORED':return result
    if not result['model_loaded'] or not end or not scored or not 0<=now-stamp(end)<=90 or not 0<=stamp(scored)-stamp(end)<=90 or stamp(scored)>now+5 or result['drops']!=0:return empty
    values=d.get('scores'); n=result['scored_flows']; m=result['data_bearing_flows']
    if not isinstance(values,list) or not n or n!=len(values) or n!=m or n>500:return empty
    for r in values:
        if not isinstance(r,dict) or r.get('label') not in ('BENIGN','DDoS') or num(r.get('score'),1) is None:return empty
    result.update(scores=[{'label':r['label'],'score':float(r['score'])} for r in values],batch_inference_ms=num(d.get('batch_inference_ms')),scored_utc=scored)
    return result

def bank_rf_history(runtime, now):
    path=runtime/'rf_bank_live_experiment/scores.sqlite3'
    try:
        with closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True,timeout=1)) as db:
            result=[]
            for payload, in db.execute('SELECT payload FROM batches WHERE length(payload)<=65536 ORDER BY created DESC LIMIT 20'):
                try:
                    d=json.loads(payload)
                    if d['scope']!=REPORTS['rf_bank'][1] or d['status']!='BANK_EXPERIMENT_SCORED':continue
                    at=stamp(d['scored_utc'])
                    if not 0<at<=now:continue
                    batch=bank_rf_projection(d,at)
                    if batch['scores']:result.append(batch)
                except (KeyError,ValueError,TypeError,OverflowError,AttributeError,OSError):continue
            return result
    except (sqlite3.Error,OSError,ValueError):return None


# RESILIX_V81_SYNC_REVIEW_V1
def v81_audit_context(a, v, review):
    provenance=review.get('snapshot_provenance')
    latest_audit=safe_stamp(a.get('generated_utc'))
    if provenance:
        # Use the exact audit proven by review_signal for React evidence.
        a=v['snapshot_evidence']['audit']
    audit=safe_stamp(a.get('generated_utc'))
    consumed=safe_stamp(v.get('audit_generated_utc'))
    windows=rows(a.get('windows'),30)
    result=[]
    for name in ('suricata','tstat','wazuh','aminer'):
        cap=obj(obj(a.get('sources')).get(name))
        native=[count(obj(obj(obj(w).get('sources')).get(name)).get('native_count')) for w in windows]
        indexed=[count(obj(obj(obj(w).get('sources')).get(name)).get('sqlite_count')) for w in windows]
        result.append({'source':name,
            'container_running':obj(cap.get('container')).get('running') is True if cap else None,
            'read_usable':cap.get('read_usable') is True if cap else None,
            'stable_overlap':obj(cap.get('continuity')).get('state')=='OBSERVED_OVERLAP_STABLE' if cap else None,
            'native_count':sum(native) if windows and None not in native else None,
            'sqlite_count':sum(indexed) if windows and None not in indexed else None})
    return {'aligned':bool(provenance),'audit_utc':audit,'score_audit_utc':consumed,
            'latest_audit_utc':latest_audit,'snapshot_provenance':provenance,
            'scorer_utc':safe_stamp(v.get('generated_utc')),
            'upstream_utc':safe_stamp(a.get('upstream_generated_utc')),
            'cutoff_utc':safe_stamp(a.get('cutoff_utc')),
            'window_count':len(windows) if a else None,
            'observed_12_features':sum(obj(w).get('observed_feature_count')==12 for w in windows) if a else None,
            'authorized_zero_count':count(a.get('authorized_zero_count')),
            'sources':result,'coverage':'UNVERIFIED_PARTIAL','operational':False}

V81_REPORT_KEYS = ('pipeline', 'features', 'coverage', 'v81')


def report_revision(runtime, key):
    try:
        info = (runtime/REPORTS[key][0]/'latest.json').stat()
        return info.st_ino, info.st_size, info.st_mtime_ns
    except OSError:
        return None


def read_v81_reports(runtime, now):
    for _ in range(2):
        before = {k:report_revision(runtime,k) for k in V81_REPORT_KEYS}
        captured = {k:read_report(runtime,k,now) for k in V81_REPORT_KEYS}
        changed = [k for k in V81_REPORT_KEYS if report_revision(runtime,k) != before[k]]
        if not changed:
            return captured
    for key in changed:
        captured[key][0].update(availability='INVALID_OR_UNAVAILABLE',
                                reported_reason='publication concurrente pendant la lecture')
        captured[key] = captured[key][0], {}
    return captured


def snapshot(runtime=RUNTIME, now=None):
    now=time.time() if now is None else now
    health={}; reports={}
    for key, (meta, report) in read_v81_reports(runtime, now).items():
        health[key], reports[key] = meta, report
    for key in REPORTS:
        if key not in health:
            health[key],reports[key]=read_report(runtime,key,now)
    # The standalone extractor (rf_network_features) is no longer launched by soc_manager: the RF
    # bank experiment embeds its own capture (rf_bank_capture_v2). Its old report is not a fault
    # while the replacement is fresh. No second concurrent capture is started.
    if health['rf_capture']['availability'] in ('STALE','MISSING') and health['rf_bank']['availability']=='FRESH':
        health['rf_capture'].update(availability='SUPERSEDED',superseded_by='rf_bank')
    p=reports['pipeline']; f=reports['features']; a=reports['coverage']; v=reports['v81']; rf=reports['rf']; c=reports['rf_capture']; validation=reports['rf_validation']; smoke=reports['rf_smoke']
    windows=[]; totals=defaultdict(int); quality=defaultdict(int)
    for w in rows(p.get('windows'),30):
        if not isinstance(w,dict):continue
        start=num(w.get('start'), 253402300799)
        if start is None:continue
        try: t=utc(start)
        except (OverflowError,OSError,ValueError):continue
        src=counts(w.get('observed_source_counts'),SOURCES)
        if None in src.values():continue
        windows.append({'start_utc':t,**src})
        for k,n in src.items():totals[k]+=n
        for k in ('CAPTURE_QUALITY','CUMULATIVE_COUNTERS','NATIVE_FLOW_PARTIAL','TRAINING','UNQUALIFIED_SIGNAL'):
            n=count(obj(w.get('quality_counts')).get(k))
            if n is not None:quality[k]+=n
    events=[]
    kinds={'http_access','application','stats','ids_observation','flow_observation','manager_observation','analysis_observation'}
    for r in rows(p.get('recent_observations'),100):
        if not isinstance(r,dict) or r.get('source') not in SOURCES or not isinstance(r.get('kind'),str) or r.get('kind') not in kinds:continue
        t=num(r.get('event_time'),253402300799)
        if t is None:continue
        try: event={'utc':utc(t),'source':r['source'],'kind':r['kind']}
        except (ValueError,OverflowError,OSError):continue
        fields=obj(r.get('fields')); event['http_status']=count(fields.get('status')) if r['source']=='nginx' else None
        event['health_check']=(fields.get('path')=='/health') if r['source']=='nginx' else None
        # No raw payload, URL, IP, request ID, rule descriptions or secret-bearing values.
        events.append(event)
    source=[]
    for s in SOURCES:
        cap=obj(obj(a.get('sources')).get(s)); cont=obj(cap.get('continuity')); container=obj(cap.get('container'))
        source.append({'source':s,'records_in_windows':totals[s] if windows else None,'last_event_utc':safe_stamp(obj(p.get('latest_event_by_source')).get(s)),
                       'container_running':container.get('running') if type(container.get('running')) is bool else None,
                       'read_usable':cap.get('read_usable') if type(cap.get('read_usable')) is bool else None,
                       'stable_overlap':cont.get('state')=='OBSERVED_OVERLAP_STABLE' if cont else None})
    synth=[]
    for r in rows(smoke.get('scores'),10):
        if not isinstance(r,dict) or r.get('scope')!=RF_SCOPE or r.get('origin')!='SYNTHETIC_FIXTURE_NOT_BANK_TRAFFIC' or r.get('model_sha256')!=RF_SHA or r.get('live_scoring_ready') is not False:continue
        val=num(r.get('conditional_rf_score'),1)
        if val is not None and r.get('predicted_label') in ('BENIGN','DDoS'):
            synth.append({'label':r['predicted_label'],'score':val,'inference_ms':num(r.get('inference_ms')),'scored_utc':safe_stamp(r.get('scored_utc'))})
    review=review_signal(runtime,reports,health,now)
    recent_ids={item['input_sha256'] for item in review['timeline'] if item['recent']}
    current=[x for r in rows(v.get('scores'),30) if isinstance(r,dict)
             and isinstance(r.get('input_sha256'),str) and r['input_sha256'] in recent_ids and (x:=v81_score(r)) is not None]
    return {'schema_version':1,'scope':'LOCAL_BANK_SOC_READ_ONLY','generated_utc':utc(now),'live_scoring_ready':False,'rf_ready':False,'v81_ready':False,'coverage':'UNVERIFIED_PARTIAL',
            'supervision':read_status(runtime,now),'health':health,'pipeline':{'window_count':count(p.get('window_count')),'windows':windows,'total_inserted':counter(obj(p.get('counters')).get('total_inserted')),'quality':dict(quality),'sources':source,'events':events},
            'rf_experimental_archive':bank_rf_history(runtime,now),
            'v81_review':review,
            'v81_audit_context':v81_audit_context(a,v,review),
            'features':{'window_count':count(f.get('window_count')),'fully_observed_windows':count(obj(f.get('v81')).get('fully_observed_windows')),'summary_mismatches':count(f.get('window_summary_mismatches'))},
            'coverage_audit':{'counts':counts(a.get('source_window_states'),('OBSERVED_RECORDS_RECONCILED','ZERO_IN_RECONCILED_SNAPSHOT','AWAITING_STABLE_OVERLAP','SOURCE_READ_UNRELIABLE')),'authorized_zero_count':count(a.get('authorized_zero_count'))},
            'v81':{'scorer_status':health['v81']['reported_state'],
                   'window_states':{k:count(n) for k,n in obj(v.get('window_states')).items()},
                   'reasons':{k:count(n) for k,n in obj(v.get('reasons')).items()},
                   'new_scores':count(v.get('new_scores')),
                   'current_scores':current,'history':history(runtime),'history_score_count':count(v.get('history_score_count')),'eligible_active_windows':count(v.get('eligible_active_windows')),'reference_available':v.get('training_comparison_status')=='DESCRIPTIVE_ONLY' if v else None},
            'rf':{'bank_experiment':bank_rf_projection(reports['rf_bank'],now),'model_loaded':rf.get('model_integrity')=='VERIFIED_LOADED' if rf else None,'candidate_feature_count':count(c.get('candidate_feature_count')),'complete_candidate_flows':count(c.get('complete_candidate_flows')),'validation_counts':counts(validation.get('counts'),('NO_TCP_PAYLOAD','DATA_BEARING','INVALID')),'smoke_scores':synth,'matched_features':count(smoke.get('matched_features')),'different_features':count(smoke.get('different_features')),'missing_original_features':1 if smoke.get('missing_original_features')==['Fwd Header Length.1'] else None}}

bearer=HTTPBearer(auto_error=False)
def register_live_soc(app, runtime=RUNTIME):
    def authorized(request:Request,credentials=Depends(bearer)):
        token=getattr(request.app.state,'token','')
        if not token or credentials is None or not hmac.compare_digest(credentials.credentials.encode(),token.encode()):raise HTTPException(401,'Missing or invalid service token',headers={'WWW-Authenticate':'Bearer'})
    @app.get('/api/v1/live/overview',dependencies=[Depends(authorized)],tags=['Live lab read-only'])
    def overview():return snapshot(runtime)
    return app
