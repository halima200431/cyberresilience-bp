"""Read-only reconciliation of local lab native logs and ZIP03 SQLite. No inference."""
import argparse
from datetime import datetime, timezone
import re
from collections import Counter, defaultdict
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
RUN_START_TOLERANCE = 120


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


def active_tstat_run(runtime, started_utc):
    """Associate a run directory to the inspected container start, not file mtime."""
    value = re.sub(r'(\.\d{6})\d+(?=Z$)', r'\1', started_utc)
    dt = datetime.fromisoformat(value.replace('Z','+00:00'))
    if dt.tzinfo is None: raise ValueError('missing container timezone')
    start = dt.timestamp()
    root = runtime / 'tstat'
    dirs = {}
    for path in root.iterdir():
        if not path.is_dir():
            continue
        if not re.fullmatch(r'run-\d{8}T\d{6}Z', path.name):
            raise ValueError('unrecognized Tstat directory')
        if path.is_symlink():
            raise ValueError('Tstat directory symlink')
        t = datetime.strptime(path.name, 'run-%Y%m%dT%H%M%SZ').replace(tzinfo=timezone.utc).timestamp()
        dirs[path] = t
    candidates = [p for p,t in dirs.items() if -1 <= t-start <= RUN_START_TOLERANCE]
    if len(candidates) != 1 or any(t > dirs[candidates[0]] for t in dirs.values()):
        raise ValueError('ambiguous or missing active Tstat run')
    return candidates[0], dirs[candidates[0]], dirs


def tstat_snapshot(runtime, health, lo, hi, issues, diagnostic):
    active, started, dirs = active_tstat_run(runtime, health['started_utc'])
    diagnostic.update(active_run=active.name, run_association='CONTAINER_START_TIMESTAMP_MATCH',
                      archived_runs=sorted(p.name for p in dirs if p != active),
                      archived_read_issues={}, archived_parsed_records=0, active_files=0,
                      archived_files=0)
    if lo < started:
        issues['window_horizon_precedes_active_run'] += 1
    archive_issues = Counter(); total = 0
    root = runtime / 'tstat'
    for basename, kind in native.NATIVE.items():
        paths = sorted(root.rglob(basename))
        if not any(active in p.parents for p in paths):
            issues['missing_'+basename] += 1
        for path in paths:
            parent_run = next((p for p in dirs if p in path.parents), None)
            if parent_run is None or path.is_symlink():
                issues['unclassified_tstat_file'] += 1; continue
            is_active = parent_run == active
            target = issues if is_active else archive_issues
            diagnostic['active_files' if is_active else 'archived_files'] += 1
            try:
                total += path.stat().st_size
                if total > native.MAX_TOTAL: raise ValueError('total Tstat file limit')
                text = native.read_file(path)
                for item in native.tstat_lines(text, kind, target):
                    if is_active:
                        if item['time'] < started:
                            issues['active_record_before_run'] += 1
                        yield item
                    else:
                        diagnostic['archived_parsed_records'] += 1
                        if diagnostic['archived_parsed_records'] > MAX_RECORDS:
                            raise RuntimeError('archived record cap')
                        if lo <= item['time'] < hi:
                            issues['archive_record_in_audit_horizon'] += 1
            except (OSError, ValueError, UnicodeError) as exc:
                # A cap is global: never silently skip an unbounded read.
                if total > native.MAX_TOTAL: raise
                target['file_read_error_'+type(exc).__name__] += 1
    diagnostic['archived_read_issues'] = dict(archive_issues)


def native_rows(source, lo, hi, health, runtime=None):
    runtime = native.RUNTIME if runtime is None else runtime
    issues = Counter(); rows = {}; identities = {}; all_count = 0
    diagnostic = {'identical_duplicates_collapsed':0, 'conflicting_duplicates':0}
    if source == 'suricata':
        # A maintenance rotation discards no archive, but changes the live
        # observation horizon. Never qualify a window crossing this boundary.
        marker = runtime / 'suricata' / 'rotation_boundary.json'
        if marker.exists():
            boundary = json.loads(marker.read_text(encoding='utf-8'))['resume_epoch']
            if type(boundary) not in (int, float) or not 0 < boundary < 4102444800:
                raise ValueError('invalid rotation boundary')
            diagnostic['rotation_resume_epoch'] = boundary
            if lo < boundary:
                issues['window_horizon_precedes_suricata_rotation'] += 1
        stream = native.snapshot(runtime, source, issues)
    elif source == 'tstat':
        stream = tstat_snapshot(
            runtime, health, lo, hi, issues, diagnostic
        )
    elif source == 'aminer':
        since = datetime.fromtimestamp(
            lo - 300, timezone.utc
        ).isoformat()

        text, bounded = native.docker_text(
            'logs', '--since', since,
            'resilix-bank-sensors-aminer-1'
        )

        diagnostic.update(
            snapshot_mode='TEMPORAL',
            snapshot_since_utc=since,
            snapshot_lines=len(text.splitlines()),
            snapshot_bounded=bounded
        )

        if bounded:
            issues['bounded_snapshot_possible_gap'] += 1

        stream = native.aminer_records(text, issues)
    else:
        stream = native.snapshot(runtime, source, issues)
    for item in stream:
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
        event_digest = native.digest(native.canonical(item))
        if key in rows:
            if identities[key] != event_digest:
                issues['conflicting_native_identity'] += 1
                diagnostic['conflicting_duplicates'] += 1
            elif source in ('suricata', 'aminer'):
                diagnostic['identical_duplicates_collapsed'] += 1
            else:
                issues['duplicate_native_identity'] += 1
            continue
        identities[key] = event_digest
        rows[key] = {'time':row['event_time'], 'digest':signature(row)}
    return rows, dict(issues), all_count, diagnostic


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


def delivery_evidence(windows, source):
    """Only quantify comparable records. Silence does not establish delivery."""
    samples=[w['sources'][source] for w in windows]
    comparable=[x for x in samples if x['native_count'] is not None]
    n=sum(x['native_count'] for x in comparable)
    matched=sum(x['native_count']-x['not_in_sqlite']-x['payload_conflicts'] for x in comparable)
    return dict(readable_windows=len(comparable),native_records=n if comparable else None,
                matched_records=matched if comparable else None,matched_fraction=matched/n if n else None,
                sqlite_only=sum(x['not_in_native_snapshot'] for x in comparable) if comparable else None,
                stable_windows=sum(x['state'] in ('ZERO_IN_RECONCILED_SNAPSHOT','OBSERVED_RECORDS_RECONCILED') for x in samples),
                observed_windows=sum(x['state']=='OBSERVED_RECORDS_RECONCILED' for x in samples),
                production_complete=None)


def collect(previous, snapshot_path=fe.INPUT, db_path=fe.DB, clock=time.time):
    now = clock(); snap, generated, cutoff = fe.read_snapshot(snapshot_path, now)
    lo = cutoff - 900
    # Take independent bounded snapshots before reading SQLite. Any concurrent differences stay visible.
    report = {}; continuity_state = {}; raw_by_source = {}
    for source in SOURCES:
        start = clock(); health = None; records = {}; issues = {}; count = None; usable = False; diagnostic = {}
        try:
            health = inspect_sensor(source)
            records, issues, count, diagnostic = native_rows(source, lo, cutoff, health)
            after = inspect_sensor(source)
            if health != after: issues['container_changed_during_read'] = 1
            if not health['running'] or not after['running']: issues['container_not_running'] = 1
            usable = not issues
        except (OSError, RuntimeError, ValueError, KeyError, TypeError, AttributeError, OverflowError, subprocess.SubprocessError) as exc:
            issues['read_error_'+type(exc).__name__] = 1
        entry = {'lo':lo,'hi':cutoff,'read_started':start,'read_finished':clock(),
                 'generation':(health['generation'] + '|' + diagnostic.get('active_run','')) if health else None,'usable':usable,'records':records}
        continuity = compare(previous.get(source), entry)
        continuity_state[source] = entry; raw_by_source[source] = records
        report[source] = {'container':health,'read_usable':usable,'parsed_records_all_times':count,
                          'read_issues':issues,'read_diagnostics':diagnostic,'continuity':continuity}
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
    for source in SOURCES:
        report[source]['delivery']=delivery_evidence(windows,source)
    counters=fe.stat_deltas(sorted(rows,key=lambda r:r['event_time']))
    return {'schema_version':1,'audit_revision':'04B.2','scope':'LOCAL_BANK_COVERAGE_DIAGNOSTIC_ONLY','state':'RUNNING',
            'generated_utc':lp.utc(finished),'upstream_generated_utc':snap['generated_utc'], 'cutoff_utc':snap['cutoff_utc'], 'holdback_seconds':snap['holdback_seconds'],
            'coverage':'UNVERIFIED_PARTIAL','live_scoring_ready':False,'rf_ready':False,'v81_ready':False,
            'model_ready_windows':0,'authorized_zero_count':0,'window_count':len(windows),
            'window_summary_mismatches':mismatches,'observed_feature_histogram':dict(sorted(hist.items())),
            'source_window_states':dict(states),'sources':report,'windows':windows,
            'suricata_sampled_counters':counters,
            'blockers':['sensor_event_production_not_proven_complete','bounded_native_logs_and_rotation',
                        'flow_end_and_alert_delivery_watermarks_not_certified','training_equivalence_not_validated'],
            'limitations':['Reconciles only records returned by the existing parsers. Equal snapshots do not establish complete sensor production or delivery.',
                           'Zero in a reconciled snapshot is not an authorized model zero. No modification to upstream data or V8.1 input.',
                           'Poll overlap checks detect visible loss or late additions only; no extrapolation to an unseen interval.',
                           'Native records may be incomplete, delayed, filtered or rotated. No scores or SOC decisions.',
                           'Tstat active run is associated by container start time; archive errors are reported separately and the horizon must follow the active run. This is not proof of exhaustive production.',
                           'Suricata and AMiner identical identities are collapsed only in the audit; original logs and upstream delivery remain unchanged. AMiner uses a bounded temporal snapshot with a 300-second margin; production completeness remains unverified.']}, continuity_state


def main():
    ap=argparse.ArgumentParser(description=__doc__); ap.add_argument('--once',action='store_true'); ap.add_argument('--interval',type=int,default=30); a=ap.parse_args()
    if not 15 <= a.interval <= 60: ap.error('interval 15..60')
    STATE.mkdir(parents=True,exist_ok=True)
    try:
        with single_writer(STATE/'coverage_audit.lock'):
            previous={}  # a new process must establish a new baseline; never bridge a restart silently
            while True:
                try:
                    tick=time.perf_counter()
                    out,previous=collect(previous)
                    out['reconciliation_ms']=(time.perf_counter()-tick)*1000
                except (OSError,RuntimeError,ValueError,KeyError,TypeError,AttributeError,OverflowError,sqlite3.Error) as exc:
                    previous={}; out={'schema_version':1,'audit_revision':'04B.2','scope':'LOCAL_BANK_COVERAGE_DIAGNOSTIC_ONLY','state':'BLOCKED','generated_utc':lp.utc(time.time()),'coverage':'UNVERIFIED_PARTIAL','live_scoring_ready':False,'model_ready_windows':0,'authorized_zero_count':0,'error_type':type(exc).__name__,'reason':str(exc) if isinstance(exc,ValueError) and len(str(exc))<150 else 'local input unavailable'}
                lp.atomic_json(STATE/'latest.json',out)
                print(json.dumps({**{k:out.get(k) for k in ('state','coverage','window_count','window_summary_mismatches','source_window_states','observed_feature_histogram','model_ready_windows','authorized_zero_count','reason')},'read_diagnostics':{k:{'usable':v['read_usable'],'issues':v['read_issues'],**v['read_diagnostics']} for k,v in out.get('sources',{}).items()}},sort_keys=True),flush=True)
                if a.once: return int(out['state']!='RUNNING')
                # Wake on a new closed grid. A second independent read is still
                # mandatory before the new segment belongs to the stable overlap.
                deadline=time.monotonic()+a.interval
                while time.monotonic()<deadline:
                    time.sleep(.5)
                    try:
                        if out.get('state')=='RUNNING' and json.loads(fe.INPUT.read_bytes())['cutoff_utc']!=out['cutoff_utc']:
                            break
                    except (OSError,KeyError,ValueError,TypeError):
                        break
    except KeyboardInterrupt: print('Stopped. Coverage report freshness must be checked.'); return 0
    except (RuntimeError,OSError) as exc: print('BLOCKED:',type(exc).__name__); return 1


if __name__=='__main__': raise SystemExit(main())
