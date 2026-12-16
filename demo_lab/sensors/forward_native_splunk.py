"""Local RESILIX BANK telemetry only. Bounded polling; no scoring or response."""
import argparse
from collections import Counter
from datetime import datetime, timezone
from getpass import getpass
from functools import lru_cache
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import subprocess
import time
from urllib.parse import urlsplit

from ai.proactive_v81.proactive import epoch, flow_schema, flow_event
from demo_lab.scripts.collection_guard import Receipts, single_writer
from splunk.publish_v81 import send_envelopes, SplunkError

ROOT = Path(__file__).resolve().parents[2]
RUNTIME = ROOT / 'demo_lab' / 'sensors' / 'runtime'
NATIVE = {'log_tcp_complete': 'tcp_complete.csv',
          'log_tcp_nocomplete': 'tcp_nocomplete.csv',
          'log_udp_complete': 'udp_complete.csv'}
SOURCES = ('suricata', 'tstat', 'wazuh', 'aminer')
# Limits deliberately fail/report rather than claim full coverage.
MAX_FILE = 64 * 1024 * 1024
MAX_TOTAL = 128 * 1024 * 1024
MAX_DOCKER_LINES = 5000
AMINER_MAX_DOCKER_LINES = 50000
MAX_EVENT = 1024 * 1024


def canonical(x):
    return json.dumps(x, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False)


def digest(x):
    return hashlib.sha256(x.encode('utf-8')).hexdigest()


def text_field(value, maximum=200):
    # Rule names/metadata only. Never forward raw log data, packet, URL, or payload.
    if not isinstance(value, str) or not value or len(value) > maximum or any(ord(c)<32 for c in value):
        raise ValueError('invalid metadata')
    return value


def number(value):
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
        raise ValueError('invalid counter')
    return value


def endpoint(value):
    return str(ipaddress.ip_address(value))


def pack(source, kind, t, fields, identity):
    t = epoch(t)
    event = {'source_sensor': source, 'kind': kind, 'simulation': True,
             'coverage': 'UNVERIFIED_PARTIAL', 'live_scoring_ready': False,
             'timestamp': datetime.fromtimestamp(t, timezone.utc).isoformat(),
             'timestamp_unix_s': t, **fields}
    event['observation_id'] = 'native-' + digest(canonical([source, kind, identity]))
    st = 'resilix:bank:sensor:' + source
    return dict(index='resilix_web', source=st, sourcetype=st, time=t, event=event)


def quality(desc):
    return ('CAPTURE_QUALITY' if re.search(r'checksum|truncat', desc, re.I)
            else 'UNQUALIFIED_SIGNAL')


def suricata(obj):
    kind = obj['event_type']
    if kind not in ('stats', 'alert'):
        return None
    t = epoch(obj['timestamp'])
    if kind == 'stats':
        stats = obj['stats']; cap = stats.get('capture', {}); dec = stats.get('decoder', {})
        fields = {'quality': 'CUMULATIVE_COUNTERS', 'time_basis': 'sensor_timestamp'}
        for key in ('kernel_packets','kernel_drops','kernel_ifdrops'):
            if key in cap: fields[key] = number(cap[key])
        for key in ('pkts','bytes','invalid','tcp','udp'):
            if key in dec: fields['decoder_'+key] = number(dec[key])
        return pack('suricata', 'stats', t, fields, [t, digest(canonical(obj))])
    a = obj['alert']; desc = text_field(a['signature'])
    fields = {'signature': desc, 'quality': quality(desc), 'time_basis':'sensor_timestamp'}
    for key in ('signature_id','severity'):
        if key in a: fields[key] = number(a[key])
    for key in ('src_ip','dest_ip'):
        if key in obj: fields[key] = endpoint(obj[key])
    for key in ('src_port','dest_port','flow_id'):
        if key in obj: fields[key] = number(obj[key])
    return pack('suricata','ids_observation',t,fields,[t,digest(canonical(obj))])


def wazuh(obj):
    rule = obj['rule']; desc = text_field(rule['description']); data = obj.get('data') or {}
    original = obj.get('@timestamp') or data.get('timestamp')
    # Manager timestamp is valid for display only, never substitute as original traffic time.
    t = epoch(original if original is not None else obj['timestamp'])
    relay = desc.lower().startswith('suricata:')
    fields = {'rule_description': desc, 'quality': quality(desc),
              'time_basis': 'original_log_time' if original is not None else 'manager_time_only',
              'relayed_suricata': relay}
    if 'level' in rule: fields['rule_level'] = number(rule['level'])
    if 'id' in rule and re.fullmatch(r'\d{1,12}', str(rule['id'])): fields['rule_id'] = str(rule['id'])
    return pack('wazuh','manager_observation',t,fields,[t,digest(canonical(obj))])


def aminer(obj):
    comp = obj['AnalysisComponent']; log = obj['LogData']; training = comp.get('TrainingMode')
    t = log['DetectionTimestamp']; t = epoch(t[-1] if isinstance(t,list) else t)
    name = text_field(comp['AnalysisComponentName'], 100)
    if not re.fullmatch(r'[A-Za-z0-9_. -]{1,100}', name): raise ValueError('invalid component')
    fields = {'analysis_component': name, 'training_mode': training if type(training) is bool else None,
              'time_basis':'aminer_detection_timestamp',
              'quality':'TRAINING' if training is True else 'UNQUALIFIED_SIGNAL' if training is False else 'UNKNOWN_MODE'}
    if 'LogLinesCount' in log: fields['log_lines_count'] = number(log['LogLinesCount'])
    return pack('aminer','analysis_observation',t,fields,[t,digest(canonical(obj))])


@lru_cache(maxsize=128)
def cached_flow_schema(header, kind):
    # flow_event reads the schema without mutating it.
    return flow_schema(header, kind)


def tstat(line, header, kind):
    row = line.split()
    if len(row) != len(header): raise ValueError('wrong column count')
    t, src, dst, port, _ = flow_event(dict(zip(header,row)),cached_flow_schema(tuple(header),kind),kind)
    return pack('tstat','flow_observation',t,{'flow_kind':kind,'src_ip':endpoint(src),
        'dest_ip':endpoint(dst),'dest_port':port,'quality':'NATIVE_FLOW_PARTIAL',
        'time_basis':'flow_end'},[kind,row])


def complete_lines(text):
    # Ignore an incomplete record at the end of an actively written file.
    return (line for line in text.splitlines(keepends=True) if line.endswith('\n'))


def json_lines(text, parser, issues):
    for line in complete_lines(text):
        if not line.strip(): continue
        try:
            if len(line) > MAX_EVENT: raise ValueError('record limit')
            item = parser(json.loads(line))
            if item: yield item
        except (ValueError, KeyError, TypeError, AttributeError, IndexError, OverflowError):
            issues['invalid_record'] += 1
    if text and not text.endswith('\n'): issues['partial_line'] += 1


def aminer_records(text, issues):
    dec = json.JSONDecoder(); pos = 0
    pattern = re.compile(r'(?m)^\{')
    while pos < len(text):
        # Preserve the legacy slice-start match without copying the remaining log.
        if text[pos] != '{':
            m = pattern.search(text, pos)
            if m is None: break
            pos = m.start()
        try: obj,end = dec.raw_decode(text,pos)
        except ValueError:
            issues['unparsed_json'] += 1; pos += 1; continue
        if end-pos > MAX_EVENT: issues['oversized_record'] += 1; pos=end; continue
        pos=end
        try: yield aminer(obj)
        except (ValueError,KeyError,TypeError,AttributeError,IndexError,OverflowError): issues['invalid_record'] += 1


def tstat_lines(text, kind, issues):
    header = None
    for line in complete_lines(text):
        line = line.strip()
        if not line: continue
        if line.startswith('#'):
            if re.search(r'c_ip:\d+',line): header=line.split()
            continue
        try:
            if len(line)>MAX_EVENT or header is None: raise ValueError('missing header or row limit')
            yield tstat(line,header,kind)
        except (ValueError,KeyError,TypeError,AttributeError,IndexError,OverflowError): issues['invalid_or_missing_header'] += 1
    if not header: issues['no_header'] += 1
    if text and not text.endswith('\n'): issues['partial_line'] += 1


def read_file(path):
    with path.open('rb') as f: data=f.read(MAX_FILE+1)
    if len(data)>MAX_FILE: raise ValueError('file limit; archive with operator before continuing')
    return data.decode('utf-8-sig', errors='strict')


def docker_text(*args):
    # Do not expose root .env secrets to the child. Docker local engine only.
    env = {k:v for k,v in os.environ.items() if not k.startswith(('SPLUNK_','API_TOKEN','N8N_','REVIEWER_'))}
    p = subprocess.run(['docker',*args],capture_output=True,timeout=20,env=env)
    if p.returncode: raise RuntimeError('native source unavailable')
    data = p.stdout + (b'\n'+p.stderr if args[0]=='logs' and p.stderr else b'')
    if len(data)>MAX_FILE: raise ValueError('docker output limit')
    text=data.decode('utf-8-sig',errors='strict')
    if (args[0] == 'logs'
            and args[-1] == 'resilix-bank-sensors-aminer-1'
            and '--since' in args
            and '--tail' not in args):
        return text, False
    return text, len(text.splitlines()) >= (AMINER_MAX_DOCKER_LINES if args[-1] == 'resilix-bank-sensors-aminer-1' else MAX_DOCKER_LINES)


def suricata_file(path, issues):
    """Bounded streaming of a fixed-length snapshot; no cursor or data mutation."""
    with path.open('rb') as f:
        size = os.fstat(f.fileno()).st_size
        if size > MAX_FILE:
            raise ValueError('file limit; archive with operator before continuing')
        remaining = size
        first = True
        while remaining:
            raw = f.readline(min(remaining, MAX_EVENT+4))
            if not raw:
                raise ValueError('suricata file truncated during snapshot')
            remaining -= len(raw)
            if not raw.endswith(b'\n'):
                if remaining:
                    issues['oversized_record'] += 1
                    # Do not parse fragments as independent records.
                    while remaining and not raw.endswith(b'\n'):
                        raw = f.readline(min(remaining, MAX_EVENT+4))
                        if not raw: raise ValueError('suricata file truncated during snapshot')
                        remaining -= len(raw)
                else:
                    issues['partial_line'] += 1
                first = False
                continue
            text = raw.decode('utf-8-sig' if first else 'utf-8', errors='strict')
            first = False
            yield from json_lines(text, suricata, issues)
        if os.fstat(f.fileno()).st_size < size:
            raise ValueError('suricata file truncated during snapshot')



def wazuh_snapshot(issues):
    """Bounded, read-only Wazuh file snapshot."""

    script = """
set -eu
p=/var/ossec/logs/alerts/alerts.json

before=$(stat -c '%d:%i %s' "$p")
set -- $before
identity=$1
size=$2

[ "$size" -le 67108864 ] || exit 42

printf '%s\\n' "$size"
head -c "$size" "$p"

after=$(stat -c '%d:%i %s' "$p")
set -- $after

[ "$1" = "$identity" ] || exit 43
[ "$2" -ge "$size" ] || exit 43
"""

    env = {
        k: v for k, v in os.environ.items()
        if not k.startswith(
            ('SPLUNK_', 'API_TOKEN', 'N8N_', 'REVIEWER_')
        )
    }

    result = subprocess.run(
        [
            'docker', 'exec',
            'resilix-bank-sensors-wazuh-1',
            'sh', '-c', script
        ],
        capture_output=True,
        timeout=20,
        env=env
    )

    if result.returncode == 42:
        raise ValueError('Wazuh file size limit')

    if result.returncode == 43:
        raise ValueError('Wazuh rotation during snapshot')

    if result.returncode or result.stderr:
        raise RuntimeError('Wazuh snapshot unavailable')

    header, separator, data = result.stdout.partition(b'\n')

    if not separator:
        raise ValueError('Missing Wazuh snapshot header')

    size = int(header)

    if size != len(data) or size > MAX_FILE:
        raise ValueError('Incomplete Wazuh snapshot')

    text = data.decode('utf-8-sig', errors='strict')

    yield from json_lines(text, wazuh, issues)


def snapshot(runtime, source, issues, *, aminer_since=None):
    if source=='suricata':
        yield from suricata_file(runtime/'suricata'/'eve.json',issues)
    elif source=='tstat':
        total=0
        for basename,kind in NATIVE.items():
            paths=sorted((runtime/'tstat').rglob(basename))
            if not paths: issues['missing_'+basename]+=1
            for path in paths:
                total+=path.stat().st_size
                if total>MAX_TOTAL: raise ValueError('total Tstat file limit')
                yield from tstat_lines(read_file(path),kind,issues)
    elif source=='wazuh':
        yield from wazuh_snapshot(issues)
    elif source=='aminer':
        if aminer_since is not None:
            start = datetime.fromtimestamp(
                max(0, aminer_since - 300), timezone.utc
            ).isoformat()
            text,bounded=docker_text(
                'logs','--since',start,
                'resilix-bank-sensors-aminer-1'
            )
        else:
            text,bounded=docker_text(
                'logs','--tail',str(AMINER_MAX_DOCKER_LINES),
                'resilix-bank-sensors-aminer-1'
            )
        if bounded: issues['bounded_snapshot_possible_gap']+=1
        yield from aminer_records(text,issues)


def check_local_hec():
    url=urlsplit(os.getenv('SPLUNK_HEC_URL',''))
    if (url.scheme!='https' or url.hostname not in ('127.0.0.1','localhost') or url.port!=8088
        or url.path!='/services/collector/event' or url.username or url.password or url.query or url.fragment):
        raise ValueError('expected local HTTPS HEC on port 8088')
    if not (os.getenv('SPLUNK_HEC_CERT_SHA256') or os.getenv('SPLUNK_CA_BUNDLE')):
        raise ValueError('existing HEC certificate pin or trusted CA required')


def run_cycle(runtime, since, receipts=None, send=None):
    report={}
    until=time.time()+2
    for source in SOURCES:
        issues=Counter(); counts=Counter(); batch=[]
        delays=[]; sends=[]
        source_tick=time.perf_counter()
        read_s=0.0; receipt_s=0.0
        file_pressure=None
        if source=='suricata':
            try:
                size=(runtime/'suricata'/'eve.json').stat().st_size
                file_pressure={'bytes':size,'limit_bytes':MAX_FILE,
                               'ratio':size/MAX_FILE,'near_limit':size>=0.9*MAX_FILE}
            except OSError:
                pass
        def flush():
            if not batch: return
            tick=time.perf_counter()
            send(batch)
            sends.append((time.perf_counter()-tick)*1000)
            nonlocal receipt_s
            receipt_tick=time.perf_counter()
            for item in batch: receipts.accepted(item['event']['observation_id'])
            receipt_s+=time.perf_counter()-receipt_tick
            counts['hec_accepted']+=len(batch); batch.clear()
        records=iter(snapshot(runtime,source,issues,aminer_since=since))
        while True:
            read_tick=time.perf_counter()
            try: item=next(records)
            except StopIteration: break
            except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as exc:
                issues['source_read_error_'+type(exc).__name__]+=1; break
            finally: read_s+=time.perf_counter()-read_tick
            counts['parsed']+=1
            if not since<=item['time']<=until:
                counts['outside_period']+=1; continue
            counts['in_period']+=1
            if receipts is None: continue
            receipt_tick=time.perf_counter()
            fresh=receipts.begin(item['event']['observation_id'])
            receipt_s+=time.perf_counter()-receipt_tick
            if not fresh: counts['duplicate_skipped']+=1; continue
            delays.append(time.time()-item['time'])
            batch.append(item)
            if len(batch)>=100: flush()
        if receipts is not None: flush()
        report[source]={'counts':dict(counts),'issues':dict(issues),'coverage':'UNVERIFIED_PARTIAL'}
        report[source]['cycle_metrics']={
            'wall_ms':round((time.perf_counter()-source_tick)*1000,3),
            'read_parse_ms':round(read_s*1000,3),
            'receipt_ms':round(receipt_s*1000,3),
            'hec_wall_ms':round(sum(sends),3)}
        if file_pressure is not None:
            report[source]['file_pressure']=file_pressure
        if delays:
            import statistics
            report[source]['timing']={'event_to_queue_median_s':statistics.median(delays),
                                      'hec_call_median_ms':statistics.median(sends),'batches':len(sends)}
    return report


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--dry-run',action='store_true')
    ap.add_argument('--lookback-minutes',type=int,default=0)
    ap.add_argument('--interval',type=int,default=30)
    ap.add_argument('--iterations',type=int,default=0,help='0 = until Ctrl+C')
    a=ap.parse_args()
    if not 0<=a.lookback_minutes<=15 or not 10<=a.interval<=300 or not 0<=a.iterations<=10000:
        ap.error('lookback 0..15, interval 10..300, iterations 0..10000')
    if a.dry_run and a.iterations not in (0,1): ap.error('dry run is a single snapshot')
    since=time.time()-a.lookback_minutes*60
    if a.dry_run:
        print(json.dumps(run_cycle(RUNTIME,since),indent=2)); return 0
    from dotenv import load_dotenv
    load_dotenv(ROOT/'.env',override=True)
    check_local_hec()
    RUNTIME.mkdir(parents=True,exist_ok=True)
    with single_writer(RUNTIME/'native_splunk.lock'), Receipts(RUNTIME/'native_splunk.sqlite3') as receipts:
        if receipts.unresolved(): raise RuntimeError('pending HEC receipts: verify Splunk manually; no retry')
        token=getpass('Dedicated resilix_web HEC token: ').strip()
        if not token: raise ValueError('token required')
        os.environ['SPLUNK_HEC_TOKEN']=token
        print('Native sensor collector: partial lab telemetry only, no scoring. Ctrl+C to stop.',flush=True)
        i=0
        while not a.iterations or i<a.iterations:
            cycle_tick=time.monotonic()
            report=run_cycle(RUNTIME,since,receipts,send_envelopes); i+=1
            from demo_lab.sensors.live_pipeline import atomic_json
            atomic_json(RUNTIME/'native_timing.json',dict(generated_utc=datetime.now(timezone.utc).isoformat(),sources=report))
            print(json.dumps({'cycle':i,'generated_utc':datetime.now(timezone.utc).isoformat(),'sources':report}),flush=True)
            if a.iterations and i>=a.iterations: break
            # Target start-to-start cadence; no catch-up bursts after overruns.
            time.sleep(max(1.0, a.interval-(time.monotonic()-cycle_tick)))
    return 0

if __name__=='__main__':
    try: raise SystemExit(main())
    except KeyboardInterrupt: print('Stopped; inspect pending receipts before restart.')
    except (SplunkError,RuntimeError,OSError,ValueError) as e:
        print('BLOCKED:',type(e).__name__,str(e) if not isinstance(e,SplunkError) else 'HEC delivery uncertain; verify indexation, no automatic retry.')
        raise SystemExit(1)
