"""Read-only reconciliation of local lab native logs and ZIP03 SQLite. No inference."""
import argparse
from collections import Counter, defaultdict
from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import subprocess
import time

from demo_lab.scripts.collection_guard import single_writer
from demo_lab.sensors import forward_native_splunk as native, live_pipeline as lp, feature_engineering as fe

STATE = native.RUNTIME / 'coverage_audit'
SOURCES = native.SOURCES
MAX_RECORDS = 50000
MAX_GAP = 120


def inspect_sensor(source):
    name = 'resilix-bank-sensors-' + source + '-1'
    fmt = '{{.Id}}|{{.State.StartedAt}}|{{.RestartCount}}|{{.State.Running}}'
    raw, _ = native.docker_text('inspect', '--format', fmt, name)
    ident, started, restarts, running = raw.strip().split('|')
    if len(ident) != 64 or running not in ('true', 'false'):
        raise ValueError('unexpected container state')
    return {'generation': hashlib.sha256((ident+'|'+started+'|'+restarts).encode()).hexdigest(),
            'started_utc': started, 'restarts': int(restarts), 'running': running == 'true'}


def signature(row):
    obj = {k:v for k,v in row.items() if k != 'index_time'}
    return hashlib.sha256(lp.canonical(obj).encode()).hexdigest()


def native_rows(source, lo, hi):
    issues = Counter(); rows = {}; all_count = 0
    for item in native.snapshot(native.RUNTIME, source, issues):
        all_count += 1
        if all_count > MAX_RECORDS:
            raise ValueError('native record cap')
        t = item['time']
        if not lo <= t < hi:
            continue
        row = lp.normalize({'sourcetype':item['sourcetype'], '_raw':lp.canonical(item['event']),
                            'event_epoch':t, 'index_epoch':t})
        if row['source'] != source:
            raise ValueError('unexpected native source')
        key = row['observation_id']
        if key in rows:
            issues['duplicate_native_identity'] += 1
        rows[key] = {'time':row['event_time'], 'digest':signature(row)}
    return rows, dict(issues), all_count


def compare(old, new):
    """Compare only the common event-time interval; no claim about unseen events."""
    if not old or not old.get('usable') or not new['usable']:
        return {'state':'NO_BASELINE', 'disappeared':None, 'changed':None, 'new_in_overlap':None}
    if old['generation'] != new['generation']:
        return {'state':'GENERATION_CHANGED', 'disappeared':None, 'changed':None, 'new_in_overlap':None}
    lo = max(old['lo'], new['lo']); hi = min(old['hi'], new['hi'])
    gap = new['read_started'] - old['read_finished']
    if lo >= hi or not 0 <= gap <= MAX_GAP:
        return {'state':'POLL_GAP', 'disappeared':None, 'changed':None, 'new_in_overlap':None}
    a = {k:v['digest'] for k,v in old['records'].items() if lo <= v['time'] < hi}
    b = {k:v['digest'] for k,v in new['records'].items() if lo <= v['time'] < hi}
    missing = len(a.keys()-b.keys()); changed = sum(a[k]!=b[k] for k in a.keys()&b.keys())
    added = len(b.keys()-a.keys())
    return {'state':'DISCONTINUITY' if missing or changed else 'LATE_ADDITIONS' if added else 'OBSERVED_OVERLAP_STABLE',
            'disappeared':missing, 'changed':changed, 'new_in_overlap':added, 'overlap_start':lo, 'overlap_end':hi}


def reconcile_window(a, b, raw, stored, usable, continuity):
    r = {k:v['digest'] for k,v in raw.items() if a <= v['time'] < b}
    s = {k:v['digest'] for k,v in stored.items() if a <= v['time'] < b}
    missing = len(r.keys()-s.keys()); extra = len(s.keys()-r.keys())
    conflicts = sum(r[k]!=s[k] for k in r.keys()&s.keys())
    if not usable: state = 'SOURCE_READ_UNRELIABLE'
    elif missing or extra or conflicts: state = 'SNAPSHOT_MISMATCH'
    elif continuity['state'] != 'OBSERVED_OVERLAP_STABLE' or not continuity['overlap_start'] <= a < b <= continuity['overlap_end']: state = 'AWAITING_STABLE_OVERLAP'
    elif not r: state = 'ZERO_IN_RECONCILED_SNAPSHOT'
    else: state = 'OBSERVED_RECORDS_RECONCILED'
    return {'state':state, 'native_count':len(r) if usable else None, 'sqlite_count':len(s),
            'not_in_sqlite':missing if usable else None, 'not_in_native_snapshot':extra if usable else None,
            'payload_conflicts':conflicts if usable else None,
            'coverage_verified':False, 'zero_authorized_for_model':False}


def collect(previous, snapshot_path=fe.INPUT, db_path=fe.DB, clock=time.time):
    now = clock(); snap, generated, cutoff = fe.read_snapshot(snapshot_path, now)
    lo = cutoff - 900
    # Take independent bounded snapshots before reading SQLite. Any concurrent differences stay visible.
    report = {}; continuity_state = {}; raw_by_source = {}
    for source in SOURCES:
        start = clock(); health = None; records = {}; issues = {}; count = None; usable = False
        try:
            health = inspect_sensor(source)
            records, issues, count = native_rows(source, lo, cutoff)
            after = inspect_sensor(source)
            if health != after: issues['container_changed_during_read'] = 1
            if not health['running'] or not after['running']: issues['container_not_running'] = 1
            usable = not issues
        except (OSError, RuntimeError, ValueError, KeyError, TypeError, AttributeError, OverflowError, subprocess.SubprocessError) as exc:
            issues['read_error_'+type(exc).__name__] = 1
        entry = {'lo':lo,'hi':cutoff,'read_started':start,'read_finished':clock(),
                 'generation':health['generation'] if health else None,'usable':usable,'records':records}
        continuity = compare(previous.get(source), entry)
        continuity_state[source] = entry; raw_by_source[source] = records
        report[source] = {'container':health,'read_usable':usable,'parsed_records_all_times':count,
                          'read_issues':issues,'continuity':continuity}
    rows = fe.read_rows(db_path, lo, cutoff)
    by_source = defaultdict(dict); buckets = defaultdict(list)
    for row in rows:
        buckets[int(row['event_time']//30)*30].append(row)
        by_source[row['source']][row['observation_id']] = {'time':row['event_time'],'digest':signature(row)}
    published = {w['start']:w for w in snap['windows']}
    mismatches = 0; windows = []; hist = Counter()
    for a in range(lo,cutoff,30):
        observed = lp.summarize(buckets[a]); pub = published.get(a)
        keys = ('observed_source_counts','observed_kinds','quality_counts','candidate_observed_features','feature_records_used','feature_issues')
        match = all(observed[k]==pub[k] for k in keys) if pub else not buckets[a]
        mismatches += not match
        checks = {s:reconcile_window(a,a+30,raw_by_source[s],by_source[s],report[s]['read_usable'],report[s]['continuity']) for s in SOURCES}
        values = observed['candidate_observed_features']; count = sum(v is not None for v in values.values()); hist[count]+=1
        windows.append({'start':a,'end':a+30,'upstream_summary_match':match,'sources':checks,
                        'observed_features':values,'observed_feature_count':count,'feature_issues':observed['feature_issues'],
                        'status':'DIAGNOSTIC_ONLY','v81_model_input':None,'live_scoring_ready':False})
    # A running container and equality of finite snapshots do not establish event production completeness.
    finished=clock()
    if not -5 <= finished-generated <= fe.MAX_AGE:
        raise ValueError('upstream snapshot became stale during audit')
    states = Counter(x['state'] for w in windows for x in w['sources'].values())
    return {'schema_version':1,'scope':'LOCAL_BANK_COVERAGE_DIAGNOSTIC_ONLY','state':'RUNNING',
            'generated_utc':lp.utc(finished),'upstream_generated_utc':snap['generated_utc'], 'cutoff_utc':snap['cutoff_utc'],
            'coverage':'UNVERIFIED_PARTIAL','live_scoring_ready':False,'rf_ready':False,'v81_ready':False,
            'model_ready_windows':0,'authorized_zero_count':0,'window_count':len(windows),
            'window_summary_mismatches':mismatches,'observed_feature_histogram':dict(sorted(hist.items())),
            'source_window_states':dict(states),'sources':report,'windows':windows,
            'blockers':['sensor_event_production_not_proven_complete','bounded_native_logs_and_rotation',
                        'flow_end_and_alert_delivery_watermarks_not_certified','training_equivalence_not_validated'],
            'limitations':['Reconciles only records returned by the existing parsers. Equal snapshots do not establish complete sensor production or delivery.',
                           'Zero in a reconciled snapshot is not an authorized model zero. No modification to upstream data or V8.1 input.',
                           'Poll overlap checks detect visible loss or late additions only; no extrapolation to an unseen interval.',
                           'Native records may be incomplete, delayed, filtered or rotated. No scores or SOC decisions.']}, continuity_state


def main():
    ap=argparse.ArgumentParser(description=__doc__); ap.add_argument('--once',action='store_true'); ap.add_argument('--interval',type=int,default=30); a=ap.parse_args()
    if not 15 <= a.interval <= 60: ap.error('interval 15..60')
    STATE.mkdir(parents=True,exist_ok=True)
    try:
        with single_writer(STATE/'coverage_audit.lock'):
            previous={}  # a new process must establish a new baseline; never bridge a restart silently
            while True:
                try: out,previous=collect(previous)
                except (OSError,RuntimeError,ValueError,KeyError,TypeError,AttributeError,OverflowError,sqlite3.Error) as exc:
                    previous={}; out={'schema_version':1,'scope':'LOCAL_BANK_COVERAGE_DIAGNOSTIC_ONLY','state':'BLOCKED','generated_utc':lp.utc(time.time()),'coverage':'UNVERIFIED_PARTIAL','live_scoring_ready':False,'model_ready_windows':0,'authorized_zero_count':0,'error_type':type(exc).__name__,'reason':str(exc) if isinstance(exc,ValueError) and len(str(exc))<150 else 'local input unavailable'}
                lp.atomic_json(STATE/'latest.json',out)
                print(json.dumps({k:out.get(k) for k in ('state','coverage','window_count','window_summary_mismatches','source_window_states','observed_feature_histogram','model_ready_windows','authorized_zero_count','reason')},sort_keys=True),flush=True)
                if a.once: return int(out['state']!='RUNNING')
                time.sleep(a.interval)
    except KeyboardInterrupt: print('Stopped. Coverage report freshness must be checked.'); return 0
    except (RuntimeError,OSError) as exc: print('BLOCKED:',type(exc).__name__); return 1


if __name__=='__main__': raise SystemExit(main())
