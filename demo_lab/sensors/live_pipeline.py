"""Read-only local bank telemetry pipeline. Diagnostic windows, never model inputs or alerts."""
import argparse
import base64
from collections import Counter, defaultdict
from datetime import datetime, timezone
from getpass import getpass
import hashlib
import hmac
import http.client
import json
import math
import os
from pathlib import Path
import re
import sqlite3
import ssl
from statistics import median
import subprocess
import time
from urllib.parse import urlencode

from demo_lab.scripts.collection_guard import single_writer
from splunk.setup_local import container_pin
from ai.proactive_v81.proactive import FEATURES, Bucket, alert_event

ROOT = Path(__file__).resolve().parents[2]
STATE = ROOT / 'demo_lab/sensors/runtime/live_pipeline'
PREFIX = 'resilix:bank:'
SOURCES = {'http_access':'nginx', 'application':'application', **{'sensor:'+s:s for s in ('suricata','tstat','wazuh','aminer')}}
FIELDS = {
 'nginx': ('method','path','status','duration_s','response_bytes','request_id'),
 'application': ('event','route','reason_code','request_id'),
 'suricata': ('signature','signature_id','severity','quality','kernel_packets','kernel_drops','kernel_ifdrops','decoder_pkts','decoder_bytes','decoder_invalid','decoder_tcp','decoder_udp','time_basis'),
 'tstat': ('flow_kind','src_ip','dest_ip','dest_port','quality','time_basis'),
 'wazuh': ('rule_description','rule_level','rule_id','quality','time_basis','relayed_suricata'),
 'aminer': ('analysis_component','training_mode','log_lines_count','quality','time_basis'),
}
KINDS = {'nginx':{'http_access'},'application':{'application'},'suricata':{'stats','ids_observation'},'tstat':{'flow_observation'},'wazuh':{'manager_observation'},'aminer':{'analysis_observation'}}
LIMIT=5000
MAX_CYCLE_ROWS=50000
MAX_CYCLE_BYTES=64*1024*1024
MAX_SEARCH_CALLS=127


class PartitionedRows(list):
    pass

OVERLAP=120
HOLD=60
WIDTH=30
HORIZON=900

class PipelineError(RuntimeError): pass

def utc(t): return datetime.fromtimestamp(t,timezone.utc).isoformat()
def canonical(obj): return json.dumps(obj,sort_keys=True,separators=(',',':'),allow_nan=False,ensure_ascii=True)
def number(v):
    if isinstance(v,bool): raise ValueError('boolean time')
    x=float(v)
    if not math.isfinite(x): raise ValueError('nonfinite')
    return x

def clean_scalar(v):
    if v is None or type(v) is bool: return v
    if type(v) in (int,float) and math.isfinite(v): return v
    if isinstance(v,str) and len(v)<=256 and all(ord(c)>=32 for c in v): return v
    raise ValueError('invalid scalar')

def normalize(row):
    st=row['sourcetype']; source=SOURCES[st.removeprefix(PREFIX)]
    if not st.startswith(PREFIX): raise ValueError('unexpected source')
    raw=row['_raw']
    if not isinstance(raw,str) or len(raw)>65536: raise ValueError('raw size')
    event=json.loads(raw)
    if not isinstance(event,dict) or event.get('simulation') is not True: raise ValueError('not lab')
    kind=event['kind']; oid=event['observation_id']
    if kind not in KINDS[source] or not re.fullmatch(r'(?:bank|native)-[0-9a-f]{64}',oid): raise ValueError('bad id/kind')
    if source in ('nginx','application'):
        if event.get('component') != ('nginx' if source=='nginx' else 'resilix_bank') or not oid.startswith('bank-'): raise ValueError('bad component')
    elif event.get('source_sensor')!=source or not oid.startswith('native-'): raise ValueError('bad sensor')
    t=number(row['event_epoch']); ing=number(row['index_epoch'])
    orig=datetime.fromisoformat(event['timestamp'].replace('Z','+00:00'))
    if orig.tzinfo is None: raise ValueError('timezone')
    et=number(event.get('timestamp_unix_s',orig.timestamp()))
    if abs(et-orig.timestamp())>2 or abs(t-et)>2 or not 946684800<=t<4102444800 or not 946684800<=ing<4102444800: raise ValueError('timestamp mismatch')
    fields={k:clean_scalar(event[k]) for k in FIELDS[source] if k in event}
    # The training feature code only needs equality of endpoints, not their cleartext.
    for k in ('src_ip','dest_ip'):
        if k in fields:
            fields[k]=hashlib.sha256(str(fields[k]).encode()).hexdigest()
    # No arbitrary URL, query string, or credentials retained; paths are normalized by 02A.
    for k in ('path','route'):
        if k in fields and isinstance(fields[k],str) and ('?' in fields[k] or '#' in fields[k] or not fields[k].startswith('/')): fields.pop(k)
    return {'observation_id':oid,'source':source,'kind':kind,'event_time':et,'index_time':ing,'fields':fields}

def open_store(path):
    db=sqlite3.connect(path,timeout=10)
    db.execute('PRAGMA journal_mode=WAL')
    db.execute('CREATE TABLE IF NOT EXISTS observations (id TEXT PRIMARY KEY, event_time REAL NOT NULL, index_time REAL NOT NULL, data TEXT NOT NULL, digest TEXT NOT NULL)')
    db.execute('CREATE INDEX IF NOT EXISTS obs_time ON observations(event_time)')
    db.execute('CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)')
    db.commit(); return db

def cursor(db, default):
    row=db.execute("SELECT value FROM meta WHERE key='cursor'").fetchone()
    return int(row[0]) if row else default

def ingest(db, rows, end, *, inserted_index_times=None):
    """Transaction: invalid data and collisions are counted, not silently passed as coverage."""
    allowed = MAX_CYCLE_ROWS if isinstance(rows, PartitionedRows) else LIMIT
    if len(rows)>allowed:
        raise PipelineError('Search cap reached; checkpoint unchanged')
    counts=Counter()
    pending_times=[] if inserted_index_times is not None else None
    with db:
        for row in rows:
            try: obj=normalize(row)
            except (ValueError,TypeError,KeyError,AttributeError,OverflowError): counts['invalid']+=1; continue
            oid=obj['observation_id']; payload=dict(obj); payload.pop('index_time')
            digest=hashlib.sha256(canonical(payload).encode()).hexdigest()
            old=db.execute('SELECT digest FROM observations WHERE id=?',(oid,)).fetchone()
            if old:
                counts['duplicates' if old[0]==digest else 'id_conflicts']+=1; continue
            db.execute('INSERT INTO observations VALUES (?,?,?,?,?)',(oid,obj['event_time'],obj['index_time'],canonical(obj),digest)); counts['inserted']+=1
            if pending_times is not None:
                pending_times.append(obj['index_time'])
        # All diagnostic outputs remain partial; persistent counters retain ingestion anomalies.
        for k,v in counts.items():
            db.execute('INSERT INTO meta VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=CAST(value AS INTEGER)+CAST(excluded.value AS INTEGER)',('total_'+k,str(v)))
        db.execute("INSERT INTO meta VALUES ('cursor',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",(str(end),))
    if pending_times is not None:
        inserted_index_times.extend(pending_times)
    return dict(counts)

def latency_stats(samples):
    """Seconds, nearest-rank P95. Non-comparable clock differences are excluded."""
    valid=[]
    invalid=0
    for value in samples:
        if math.isfinite(value) and value>=0:
            valid.append(value)
        else:
            invalid+=1
    valid.sort()
    return dict(samples=len(valid),invalid=invalid,
                median=round(median(valid),3) if valid else None,
                p95=round(valid[math.ceil(.95*len(valid))-1],3) if valid else None,
                maximum=round(valid[-1],3) if valid else None)


def summarize(rows):
    source_counts=Counter(x['source'] for x in rows)
    kinds=Counter(x['kind'] for x in rows)
    quality=Counter(str(x['fields'].get('quality','WEB_OBSERVATION')) for x in rows)
    b=Bucket(); used=Counter(); issues=Counter()
    for x in rows:
        f=x['fields']; s=x['source']; t=x['event_time']
        try:
            if s=='tstat':
                if f.get('flow_kind') not in ('tcp_complete.csv','tcp_nocomplete.csv','udp_complete.csv') or f.get('time_basis')!='flow_end': raise ValueError()
                p=f['dest_port']; a=f['src_ip']; d=f['dest_ip']
                if type(p) is not int or not 0<=p<=65535: raise ValueError()
                b.flow((t,a,d,p,f['flow_kind'])); used['tstat']+=1
            elif s=='wazuh':
                if f.get('time_basis')!='original_log_time': issues['wazuh_manager_time_only']+=1; continue
                # Existing training contract counts Suricata through Wazuh, not EVE twice.
                b.alert(alert_event({'data':{'timestamp':t},'rule':{'description':f['rule_description'],'level':f['rule_level']}},'wazuh')); used['wazuh']+=1
            elif s=='aminer':
                if f.get('training_mode') is not False or f.get('time_basis')!='aminer_detection_timestamp': issues['aminer_training_or_unknown']+=1; continue
                b.alert(alert_event({'LogData':{'DetectionTimestamp':t},'AnalysisComponent':{'AnalysisComponentName':f['analysis_component']}},'aminer')); used['aminer']+=1
        except (ValueError,KeyError,TypeError,OverflowError): issues['feature_input_invalid']+=1
    features=b.features()
    # These are counts of observed inputs, NOT estimates of missing inputs or model-ready features.
    for k in ('flows','incomplete_tcp','udp','max_client_targets','max_client_ports'):
        if not used['tstat']: features[k]=None
    for k in ('suricata','high_alerts','scan_alerts','auth_failures','web_alerts'):
        if not used['wazuh']: features[k]=None
    if not used['aminer']: features['aminer']=None
    # total alerts needs both sources for even a partial combined count
    if not used['wazuh'] or not used['aminer']: features['alerts']=None
    return {'observed_source_counts':{s:source_counts.get(s,0) for s in FIELDS},'observed_kinds':dict(kinds),'quality_counts':dict(quality),'candidate_observed_features':{k:features[k] for k in FEATURES},'feature_records_used':dict(used),'feature_issues':dict(issues),'coverage':'UNVERIFIED_PARTIAL','live_scoring_ready':False,'status':'DIAGNOSTIC_ONLY'}

def snapshot_digest(rows):
    return hashlib.sha256(canonical(rows).encode()).hexdigest()


def snapshot(db, now, report, state='RUNNING', holdback=HOLD):
    if holdback not in (30,60): raise ValueError('invalid holdback')
    cutoff=int((now-holdback)//WIDTH)*WIDTH; start=cutoff-HORIZON
    # Capture the row boundary and data in a single SQLite statement.
    records=db.execute('SELECT rowid,data FROM observations WHERE event_time>=? AND event_time<? ORDER BY event_time,id',(start,now)).fetchall()
    rows=[json.loads(r[1]) for r in records]
    boundary=max((r[0] for r in records),default=0)
    closed=[x for x in rows if x['event_time']<cutoff]
    generation={'rowid_max':boundary,'sha256':snapshot_digest(closed)}
    buckets=defaultdict(list)
    for x in rows:
        if x['event_time']<cutoff: buckets[int(x['event_time']//WIDTH)*WIDTH].append(x)
    windows=[dict(start=t,end=t+WIDTH,observation_digest=snapshot_digest(v),**summarize(v)) for t,v in sorted(buckets.items())]
    latest={s:None for s in FIELDS}
    for x in rows: latest[x['source']]=utc(x['event_time'])
    return {'schema_version':1,'scope':'LOCAL_BANK_DIAGNOSTIC_ONLY','state':state,'generated_utc':utc(now),'coverage':'UNVERIFIED_PARTIAL','live_scoring_ready':False,'rf_ready':False,'v81_ready':False,'observation_generation':generation,'cursor_index_epoch':cursor(db,0),'window_seconds':WIDTH,'holdback_seconds':holdback,'window_count':len(windows),'cutoff_utc':utc(cutoff),'latest_event_by_source':latest,'cycle':report,'counters':dict(db.execute("SELECT key,value FROM meta WHERE key LIKE 'total_%'")),'windows':windows,'recent_observations':rows[-100:],'limitations':['No model inference or publication to API/HEC.','Source activity is not certified coverage; zero observed events is not proof of absence.','Observed feature counts are partial, not model inputs; technical IDS relay retained as in training contract.','Windows are revisable for late observations; no empty windows synthesized.','RF 78-feature input unavailable from the existing collector.','Splunk search and collector coverage are bounded; no guarantee of lossless delivery.']}

def read_json_report(path):
    """Bounded read with a short retry for Windows atomic replacement races."""
    for attempt in range(3):
        try:
            with Path(path).open('rb') as handle:
                raw=handle.read(8*1024*1024+1)
            break
        except PermissionError as exc:
            if os.name != 'nt' or getattr(exc,'winerror',None) not in (None, 5, 32, 33) or attempt == 2:
                raise
            time.sleep(.01*(attempt+1))
    if len(raw)>8*1024*1024:
        raise ValueError('report too large')
    return json.loads(raw)


def atomic_json(path, data):
    import time
    import tempfile
    from pathlib import Path

    path = Path(path)

    payload = json.dumps(
        data,
        ensure_ascii=False,
        indent=2,
        allow_nan=False
    )

    tmp = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=path.stem + "_",
            suffix=".tmp",
            delete=False
        ) as handle:
            tmp = Path(handle.name)
            handle.write(payload)

        for attempt in range(8):
            try:
                tmp.replace(path)
                return

            except PermissionError as exc:
                if (
                    getattr(exc, "winerror", None)
                    not in (5, 32, 33)
                    or attempt == 7
                ):
                    raise

                time.sleep(
                    min(0.05 * (2 ** attempt), 0.5)
                )

    finally:
        if tmp is not None:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
def query(lo,hi):
    assert type(lo) is int and type(hi) is int and lo<hi
    clause=' OR '.join('sourcetype="'+PREFIX+s+'"' for s in SOURCES)
    return f'search index=resilix_web ({clause}) earliest=1 latest=now _index_earliest={lo} _index_latest={hi} | eval event_epoch=_time, index_epoch=_indextime | where index_epoch >= {lo} AND index_epoch < {hi} | fields sourcetype event_epoch index_epoch _raw | head {LIMIT+1}'

def search(pin, auth, lo, hi):
    if type(lo) is not int or type(hi) is not int or lo >= hi:
        raise PipelineError('Invalid search interval')

    collected = PartitionedRows()
    calls = 0
    total_bytes = 0

    def fetch(start, end):
        nonlocal calls, total_bytes

        calls += 1

        if calls > MAX_SEARCH_CALLS:
            raise PipelineError(
                'Search subdivision limit; checkpoint unchanged'
            )

        try:
            page = search_local(pin, auth, query(start, end))

        except PipelineError as exc:

            if str(exc) not in (
                'Search cap reached; checkpoint unchanged',
                'response size limit'
            ):
                raise

            if end - start <= 1:
                raise PipelineError(
                    'Single-second search saturated; checkpoint unchanged'
                ) from exc

            mid = start + (end - start) // 2

            print(
                f'SEARCH_SPLIT: [{start}, {end}) '
                f'-> [{start}, {mid}) + [{mid}, {end})',
                flush=True
            )

            fetch(start, mid)
            fetch(mid, end)
            return

        if len(page) > LIMIT:
            raise PipelineError('Unexpected search page size')

        if len(collected) + len(page) > MAX_CYCLE_ROWS:
            raise PipelineError(
                'Aggregate row limit; checkpoint unchanged'
            )

        total_bytes += len(
            json.dumps(page, ensure_ascii=True).encode('utf-8')
        )

        if total_bytes > MAX_CYCLE_BYTES:
            raise PipelineError(
                'Aggregate size limit; checkpoint unchanged'
            )

        collected.extend(page)

    fetch(lo, hi)

    if calls > 1:
        print(
            f'SEARCH_RECOVERED: rows={len(collected)} '
            f'calls={calls}',
            flush=True
        )

    return collected

def search_local(pin,auth,spl):
    # Dedicated loopback TLS connection, certificate compared with selected local Docker container before sending credentials.
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
    c=http.client.HTTPSConnection('127.0.0.1',8089,context=ctx,timeout=60)
    try:
        c.connect()
        if not hmac.compare_digest(hashlib.sha256(c.sock.getpeercert(binary_form=True)).hexdigest(),pin): raise PipelineError('TLS pin mismatch; no credentials sent')
        c.auto_open=0
        body=urlencode({'search':spl,'exec_mode':'oneshot','output_mode':'json','count':LIMIT+1,'max_count':LIMIT+1}).encode()
        c.request('POST','/services/search/jobs',body=body,headers={'Authorization':auth,'Content-Type':'application/x-www-form-urlencoded','Accept':'application/json'})
        r=c.getresponse()
        if r.status!=200: raise PipelineError(f'Splunk REST HTTP {r.status}')
        raw=r.read(16*1024*1024+1)
        if len(raw)>16*1024*1024: raise PipelineError('response size limit')
        data=json.loads(raw)
        if not isinstance(data,dict) or data.get('preview') not in (False,None) or not isinstance(data.get('results'),list): raise PipelineError('unexpected search response')
        for m in data.get('messages', []):
            if not isinstance(m, dict):
                raise PipelineError('Unexpected Splunk message')
            level = str(m.get('type', '')).upper()
            message = str(m.get('text', ''))
            if level in ('WARN', 'WARNING'):
                if (
                    message.startswith('Configuration initialization for /opt/splunk/etc took longer than expected')
                    and 'when dispatching a search' in message
                ):
                    print('SPLUNK_WARNING: slow configuration initialization', flush=True)
                    continue
            if level in ('ERROR', 'WARN', 'WARNING', 'FATAL'):
                raise PipelineError('Splunk search warning/error; inspect local search')
        if len(data['results'])>LIMIT: raise PipelineError('Search cap reached; checkpoint unchanged')
        return data['results']
    finally: c.close()

def retryable_search_error(exc):
    if isinstance(exc,PipelineError):
        return str(exc) in {'Splunk REST HTTP 429','Splunk REST HTTP 502',
                            'Splunk REST HTTP 503','Splunk REST HTTP 504',
                            'Splunk search warning/error; inspect local search'}
    return isinstance(exc,(OSError,http.client.HTTPException))


def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('--interval',type=int,default=15); p.add_argument('--once',action='store_true'); p.add_argument('--holdback',type=int,choices=(30,60),default=60); a=p.parse_args()
    if not 10<=a.interval<=120: p.error('interval 10..120 seconds')
    STATE.mkdir(parents=True,exist_ok=True)
    try:
        with single_writer(STATE/'pipeline.lock'):
            # Trust only the known local Splunk container; never take a pin from an untrusted host connection.
            pin=container_pin('resilix-splunk',8089)
            user=input('Splunk local read-only user [admin]: ').strip() or 'admin'
            password=getpass('Splunk password (not HEC token): ')
            if not password or ':' in user: raise PipelineError('invalid credentials')
            auth='Basic '+base64.b64encode((user+':'+password).encode()).decode(); del password
            db=open_store(STATE/'observations.sqlite3')
            next_recent=0
            failures=0
            try:
                while True:
                    cycle_tick=time.monotonic(); now=time.time(); cur=cursor(db,int(now)-HORIZON)
                    # Widen only sparse historical slices. Preserve overlap and all read caps.
                    step=1800 if now-cur>3600 and not failures else 300
                    end=min(cur+step,int(now)-5)
                    if cur>int(now)-5 or now-cur>86400: raise PipelineError('checkpoint outside recovery range; preserve state for review')
                    try:
                        # Refresh the bank horizon before each recovery slice. Preserve
                        # the durable cursor until the chronological slice succeeds.
                        recent={}
                        index_times=[]
                        if end<int(now)-5 and now>=next_recent:
                            recent=ingest(db,search(pin,auth,int(now)-305,int(now)-5),cur,inserted_index_times=index_times)
                            next_recent=now+a.interval
                        tick=time.perf_counter()
                        try:
                            rows=search(pin,auth,cur-OVERLAP,end)
                        except PipelineError as error:
                            if step==300 or not any(x in str(error).lower() for x in ('cap','limit','partition')):
                                raise
                            end=cur+300
                            rows=search(pin,auth,cur-OVERLAP,end)
                        read=time.perf_counter()
                        report=ingest(db,rows,end,inserted_index_times=index_times)
                        report.update(search_ms=(read-tick)*1000,ingest_ms=(time.perf_counter()-read)*1000,
                                      recovery_recent=recent,backlog_s=int(now)-5-end)
                        # No automatic deletion of observations. Bound disk growth and stop explicitly.
                        prepared=time.time()
                        report['index_to_pipeline_prepare_seconds']=latency_stats(prepared-t for t in index_times)
                        snap_tick=time.perf_counter()
                        snap=snapshot(db,prepared,report,holdback=a.holdback)
                        report['snapshot_build_ms']=(time.perf_counter()-snap_tick)*1000
                        atomic_json(STATE/'latest.json',snap)
                        failures=0
                        print(canonical({'status':'DIAGNOSTIC_ONLY','read':len(rows),**report,'windows':snap['window_count'],'sources':snap['latest_event_by_source'],'live_scoring_ready':False}),flush=True)
                        if sum(f.stat().st_size for f in STATE.glob('observations.sqlite3*'))>256*1024*1024: raise PipelineError('local store exceeds 256 MiB; archive with operator')
                    except (PipelineError,OSError,ValueError,http.client.HTTPException) as exc:
                        failures+=1
                        info={'error_type':type(exc).__name__,'consecutive_failures':failures,
                              'reason':str(exc) if type(exc) is PipelineError else 'transport or parsing error'}
                        atomic_json(STATE/'latest.json',snapshot(db,time.time(),info,'BLOCKED',holdback=a.holdback))
                        if a.once or not retryable_search_error(exc):raise
                        time.sleep(min(60,a.interval*failures))
                        continue
                    if a.once: break
                    time.sleep(max(1,a.interval-(time.monotonic()-cycle_tick)) if end>=int(now)-5 else 1)
            finally: db.close()
    except KeyboardInterrupt:
        print('Stopped; SQLite retained. Snapshot timestamp must be checked by consumers.'); return 0
    except (PipelineError,OSError,ValueError,RuntimeError,subprocess.SubprocessError,http.client.HTTPException) as exc:
        print('BLOCKED:',str(exc) if isinstance(exc,PipelineError) else type(exc).__name__,flush=True); return 1
    return 0

if __name__=='__main__': raise SystemExit(main())
