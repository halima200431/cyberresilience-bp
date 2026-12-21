"""Local RESILIX BANK telemetry only. Bounded polling; no scoring or response."""
import argparse
from collections import Counter
from datetime import datetime, timezone
from getpass import getpass
from functools import lru_cache, partial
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
    rule = obj['rule']
    data = obj.get('data') or {}

    if (
        'description' not in rule
        and str(rule.get('id')) == '11'
        and 'stats' in rule.get('groups', [])
    ):
        desc = 'Wazuh statistical observation'
    else:
        desc = text_field(rule['description'])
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


def tstat_lines(text, kind, issues, state=None):
    header = state.get("header") if state is not None else None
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
    if state is not None: state['header'] = header
    if not header: issues['no_header'] += 1
    if text and not text.endswith('\n'): issues['partial_line'] += 1


def tstat_boundary(stream, offset):
    stream.seek(0)
    head = hashlib.sha256(stream.read(min(256, offset))).hexdigest()
    stream.seek(max(0, offset - 256))
    tail = hashlib.sha256(stream.read(min(256, offset))).hexdigest()
    return [head, tail]


def tstat_incremental(root, issues, prior, current):
    total = 0
    previous_paths = {entry['path']: key for key, entry in prior.items()}
    for basename, kind in NATIVE.items():
        paths = sorted(root.rglob(basename))
        if not paths:
            issues['missing_'+basename] += 1
        for path in paths:
            relative = path.relative_to(root).as_posix()
            with path.open('rb') as stream:
                info = os.fstat(stream.fileno())
                if not info.st_ino:
                    raise ValueError('Tstat file identity unavailable')
                key = f'{kind}:{info.st_dev}:{info.st_ino}'
                if key in current:
                    continue
                old = prior.get(key)
                size = info.st_size
                stamp = info.st_mtime_ns
                offset = 0
                state = {'path': relative, 'size': size, 'stamp': stamp}
                if old:
                    # Same-size edits are rescanned, including edits between the anchors.
                    if (size >= old['size']
                            and (size != old['size'] or stamp == old['stamp'])
                            and tstat_boundary(stream, old['offset']) == old['boundary']):
                        offset = old['offset']
                        state['header'] = old['header']
                    else:
                        issues['tstat_generation_reset'] += 1
                elif relative in previous_paths:
                    issues['tstat_generation_reset'] += 1

                if old and size == old['size'] and stamp == old['stamp'] and 'header' in state:
                    current[key] = dict(old, path=relative)
                    issues.update(old['issues'])
                    continue
                span = size - offset
                total += span
                if span > MAX_FILE or total > MAX_TOTAL:
                    raise ValueError('Tstat unread file limit')
                before = tstat_boundary(stream, size)
                stream.seek(offset)
                raw = stream.read(span)
                if len(raw) != span or tstat_boundary(stream, size) != before:
                    raise ValueError('Tstat file changed during snapshot')
                complete = raw.rfind(b'\n') + 1
                # Validate the full snapshot tail as the diagnostic reader does.
                text = raw.decode('utf-8-sig' if offset == 0 else 'utf-8', errors='strict')
                diagnostics = Counter()
                if old and 'header' in state:
                    diagnostics['invalid_or_missing_header'] = old['issues'].get('invalid_or_missing_header', 0)
                end = offset + complete
                state.update(offset=end, boundary=tstat_boundary(stream, end))
                if tstat_boundary(stream, size) != before:
                    raise ValueError('Tstat file changed during snapshot')
                yield from tstat_lines(text, kind, diagnostics, state)
                state['issues'] = {name: count for name, count in diagnostics.items() if count}
                current[key] = state
                issues.update(state['issues'])
    missing = set(prior) - set(current)
    if missing:
        issues['tstat_previous_file_unavailable'] += len(missing)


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
    """Read-only full snapshot for diagnostics."""
    with path.open('rb') as stream:
        yield from suricata_stream(stream, issues, 0)


def suricata_anchor(stream, offset):
    stream.seek(max(0, offset - 256))
    return hashlib.sha256(stream.read(min(256, offset))).hexdigest()


def suricata_stream(stream, issues, offset, checkpoint=None):
    size = os.fstat(stream.fileno()).st_size
    if size - offset > MAX_TOTAL:
        raise ValueError('total Suricata snapshot limit; archive with operator')
    stream.seek(offset)
    end = offset
    while stream.tell() < size:
        start = stream.tell()
        raw = stream.readline(min(size - start, MAX_EVENT + 4))
        if not raw:
            raise ValueError('suricata file truncated during snapshot')
        oversized = not raw.endswith(b'\n') and stream.tell() < size
        if oversized:
            while stream.tell() < size and not raw.endswith(b'\n'):
                raw = stream.readline(min(size - stream.tell(), MAX_EVENT + 4))
                if not raw:
                    raise ValueError('suricata file truncated during snapshot')
        if not raw.endswith(b'\n'):
            issues['partial_line'] += 1
            break
        end = stream.tell()
        if oversized:
            issues['oversized_record'] += 1
            continue
        text = raw.decode('utf-8-sig' if start == 0 else 'utf-8', errors='strict')
        yield from json_lines(text, suricata, issues)
    if os.fstat(stream.fileno()).st_size < size:
        raise ValueError('suricata file truncated during snapshot')
    if checkpoint is not None:
        checkpoint.update(offset=end, anchor=suricata_anchor(stream, end))


def suricata_identity(stream):
    info = os.fstat(stream.fileno())
    if not info.st_ino:
        raise ValueError('Suricata file identity unavailable')
    return [info.st_dev, info.st_ino]


def suricata_resume(stream, cursor):
    offset = cursor['offset']
    return (os.fstat(stream.fileno()).st_size >= offset
            and suricata_anchor(stream, offset) == cursor['anchor'])


def suricata_incremental(path, issues, cursor, checkpoint):
    with path.open('rb') as active:
        identity = suricata_identity(active)
        offset = 0
        if 'identity' in cursor:
            if cursor['identity'] == identity and suricata_resume(active, cursor):
                offset = cursor['offset']
            else:
                for rotated in sorted(path.parent.glob(path.name + '.*')):
                    if not rotated.is_file() or rotated.suffix in {'.gz', '.zip', '.xz', '.zst', '.bz2'}:
                        continue
                    with rotated.open('rb') as previous:
                        same_file = suricata_identity(previous) == cursor['identity']
                        same_prefix = cursor['offset'] > 0 and suricata_resume(previous, cursor)
                        if (same_file or same_prefix) and suricata_resume(previous, cursor):
                            yield from suricata_stream(previous, issues, cursor['offset'])
                            break
                else:
                    issues['suricata_previous_tail_unavailable'] += 1
        checkpoint['identity'] = identity
        yield from suricata_stream(active, issues, offset, checkpoint)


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


# Executed read-only inside the manager. Paths and time-zone handling stay local
# to the manager, where the dated Wazuh archive names are generated.
WAZUH_DELTA_SCRIPT = r"""
import datetime as dt
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import sys

root = Path(sys.argv[1])
prior = json.load(sys.stdin)
limit = int(sys.argv[2])
cutoff = dt.datetime.fromtimestamp(prior['since']).date() - dt.timedelta(days=1)
today = dt.date.today().isoformat()
months = 'Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec'.split()
pending = prior.get('pending', {})
previous = prior.get('active')
archives = {}
diagnostics = {}
parts = []
used = 0
matched = set()


def note(name):
    diagnostics[name] = diagnostics.get(name, 0) + 1


def identity(info):
    return [info.st_dev, info.st_ino]


def boundary(stream, end):
    stream.seek(0)
    first = stream.read(min(256, end))
    stream.seek(max(0, end - 256))
    return hashlib.sha256(first + stream.read(min(256, end))).hexdigest()


def resume(stream, size, entry):
    return size >= entry['offset'] and boundary(stream, entry['offset']) == entry['anchor']


def read_part(stream, old, info, day, compressed=False):
    global used
    offset = 0
    size = info.st_size
    if old and not compressed and identity(info) == old['identity'] and resume(stream, size, old):
        offset = old['offset']
    length = limit - used + 1 if compressed else size - offset
    if length > limit - used and not compressed:
        raise SystemExit(42)
    check = None if compressed else boundary(stream, size)
    stream.seek(offset)
    raw = stream.read(length)
    if len(raw) > limit - used:
        used = limit
        raise SystemExit(42)
    used += len(raw)
    if not compressed and len(raw) != length:
        raise ValueError('incomplete snapshot')
    complete = raw.rfind(b'\n') + 1
    if complete != len(raw):
        note('partial_line')
    end = offset + complete
    if compressed:
        anchor = hashlib.sha256(raw[:min(256, end)] + raw[max(0, end - 256):end]).hexdigest()
    else:
        anchor = boundary(stream, end)
    if not compressed and check != boundary(stream, size):
        raise ValueError('file rewritten during snapshot')
    for key, entry in (pending.items() if day else ()):
        position = entry['offset']
        if abs((dt.date.fromisoformat(day) - dt.date.fromisoformat(entry['day'])).days) > 1 or not position or position > end:
            continue
        if compressed:
            digest = hashlib.sha256(raw[:min(256, position)] +
                                    raw[max(0, position - 256):position]).hexdigest()
            same_prefix = digest == entry['anchor']
        else:
            same_prefix = resume(stream, end, entry)
        if same_prefix:
            matched.add(key)
            if compressed:
                offset = max(offset, position)
    data = raw[offset if compressed else 0:complete]
    if offset == 0 and data.startswith(b'\xef\xbb\xbf'):
        data = data[3:]
    parts.append(data)
    return dict(identity=identity(info), offset=end, anchor=anchor, day=day)


active_path = root / 'alerts.json'
with active_path.open('rb') as stream:
    info = os.fstat(stream.fileno())
    if previous and (identity(info) != previous['identity']
                     or info.st_size < previous['size']
                     or (info.st_size == previous['size'] and info.st_mtime_ns != previous['stamp'])
                     or not resume(stream, info.st_size, previous)):
        note('wazuh_generation_reset')
        if previous['offset']:
            key = ':'.join(map(str, [*previous['identity'], previous['offset'], previous['anchor']]))
            pending[key] = previous
        previous = None
    active = dict(read_part(stream, previous, info, None), day=today,
                  size=info.st_size, stamp=info.st_mtime_ns)
    if identity(active_path.stat()) != identity(info):
        raise ValueError('rotation during snapshot')
    if not info.st_size:
        note('wazuh_active_empty')

for path in sorted(root.glob('[0-9][0-9][0-9][0-9]/*/ossec-alerts-*.json*')):
    name = re.fullmatch(r'ossec-alerts-(\d{2})\.json(\.gz)?', path.name)
    if not name or path.parent.name not in months:
        continue
    day = dt.date(int(path.parent.parent.name), months.index(path.parent.name) + 1, int(name[1]))
    date = day.isoformat()
    if day < cutoff:
        continue
    key = path.relative_to(root).as_posix()
    old = prior.get('archives', {}).get(key)
    parts_before = len(parts)
    matched_before = matched.copy()
    diagnostics_before = diagnostics.copy()
    try:
        with path.open('rb') as raw:
            info = os.fstat(raw.fileno())
            if identity(info) == active['identity']:
                continue
            stamp = [*identity(info), info.st_size, info.st_mtime_ns]
            checked = sorted(key for key, entry in pending.items()
                             if abs((day - dt.date.fromisoformat(entry['day'])).days) <= 1)
            if old and old['stamp'] == stamp and set(checked) <= set(old['checked']):
                archives[key] = old
                if old['partial']:
                    note('partial_line')
                continue
            partial_before = diagnostics.get('partial_line', 0)
            if name[2]:
                with gzip.GzipFile(fileobj=raw) as stream:
                    entry = read_part(stream, None, info, date, compressed=True)
            else:
                candidate = old or next((entry for entry in pending.values()
                                         if entry['identity'] == identity(info)), None)
                if old and info.st_size == old['stamp'][2] and stamp != old['stamp']:
                    candidate = None
                entry = read_part(raw, candidate, info, date)
            after = os.fstat(raw.fileno())
            if identity(path.stat()) != identity(info) or after.st_size < info.st_size:
                raise ValueError('archive changed during snapshot')
            if name[2] and [*identity(after), after.st_size, after.st_mtime_ns] != stamp:
                raise ValueError('compressed archive changed during snapshot')
            archives[key] = dict(entry, stamp=stamp, checked=checked, partial=diagnostics.get('partial_line', 0) > partial_before)
    except (OSError, EOFError, ValueError, SystemExit) as exc:
        # Keep the active payload and the last successful position of this archive.
        del parts[parts_before:]
        matched = matched_before
        diagnostics = diagnostics_before
        if old:
            archives[key] = old
        if isinstance(exc, SystemExit):
            note('wazuh_archive_unread_limit')
        else:
            note('wazuh_archive_read_error')

pending = {date: entry for date, entry in pending.items() if date not in matched}
if pending:
    diagnostics['wazuh_previous_tail_unavailable'] = len(pending)
meta = dict(active=active, archives=archives, pending=pending)
out = sys.stdout.buffer
out.write(json.dumps([meta, diagnostics, [len(part) for part in parts]]).encode() + b'\n')
for part in parts:
    out.write(part)
"""


def wazuh_incremental(issues, cursor, checkpoint):
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(('SPLUNK_', 'API_TOKEN', 'N8N_', 'REVIEWER_'))}
    result = subprocess.run(
        ['docker', 'exec', '-i', 'resilix-bank-sensors-wazuh-1',
         'python3', '-I', '-c', WAZUH_DELTA_SCRIPT, '/var/ossec/logs/alerts',
         str(MAX_FILE)],
        input=json.dumps(cursor).encode(), capture_output=True, timeout=20, env=env)
    if result.returncode == 42:
        issues['wazuh_unread_limit'] += 1
        raise ValueError('Wazuh incremental snapshot limit')
    if result.returncode or result.stderr:
        raise RuntimeError('Wazuh incremental snapshot unavailable')
    header, separator, data = result.stdout.partition(b'\n')
    if not separator or len(data) > MAX_FILE:
        raise ValueError('Invalid Wazuh incremental snapshot')
    state, diagnostics, lengths = json.loads(header)
    if sum(lengths) != len(data):
        raise ValueError('Incomplete Wazuh incremental snapshot')
    issues.update(diagnostics)
    start = 0
    for length in lengths:
        end = start + length
        yield from json_lines(data[start:end].decode('utf-8', errors='strict'), wazuh, issues)
        start = end
    checkpoint.update(state)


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


AMINER_CONTAINER = 'resilix-bank-sensors-aminer-1'
AMINER_BOOTSTRAP = 300  # Preserve the existing initial lookback.
AMINER_REPLAY = 30     # Recover timestamp ties and adjacent multiline records.
AMINER_STEP = 300      # Bound catch-up independently of collector uptime.
AMINER_STAMP = re.compile(r'^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z ')


def aminer_docker_lines(lines):
    """Remove only Docker's per-line prefix, leaving the AMiner payload intact."""
    for line in lines:
        if not line.strip():
            continue
        stamp = AMINER_STAMP.match(line)
        if not stamp:
            raise ValueError('Missing AMiner Docker timestamp')
        seconds, fraction = stamp.groups()
        timestamp = seconds + '.' + (fraction or '').ljust(9, '0') + 'Z'
        yield timestamp, line[stamp.end():] + '\n'


def aminer_incremental(issues, cursor, checkpoint, now):
    metadata, _ = docker_text('inspect', '--format', '{{.Id}} {{.State.StartedAt}}',
                              AMINER_CONTAINER)
    generation = metadata.split()
    if len(generation) != 2 or not re.fullmatch(r'[a-f0-9]{64}', generation[0]):
        raise ValueError('Invalid AMiner container identity')

    through = cursor.get('through', max(0, int(cursor['since']) - AMINER_BOOTSTRAP))
    if now <= through:
        if now < through:
            issues['aminer_clock_regressed'] += 1
        return
    start = max(0, through - AMINER_REPLAY) if 'through' in cursor else through
    step = AMINER_STEP if 'through' in cursor else AMINER_STEP + AMINER_BOOTSTRAP
    end = min(now, through + step)
    if end <= start:
        issues['aminer_clock_regressed'] += 1
        return

    # Omitting Docker --tail keeps historical catch-up date-based even when
    # newer entries outnumber the per-read limit.
    while True:
        try:
            text, _ = docker_text('logs', '--timestamps', '--since', str(start),
                                  '--until', str(end), generation[0])
        except ValueError as exc:
            if str(exc) != 'docker output limit':
                raise
        else:
            lines = text.split('\n')
            if not lines[-1]:
                lines.pop()
            if len(lines) < AMINER_MAX_DOCKER_LINES:
                break
        issues['aminer_read_limit'] += 1
        reduced = (max(start, through) + end) // 2
        if reduced >= end or reduced <= start:
            issues['bounded_snapshot_possible_gap'] += 1
            return
        end = reduced

    previous_anchor = cursor.get('anchor')
    gap = cursor.get('possible_gap', False)
    if 'generation' in cursor and generation != cursor['generation']:
        issues['aminer_container_restarted_or_replaced'] += 1
        # A new container ID cannot supply the previous container's log.
        if generation[0] != cursor['generation'][0]:
            gap = True

    found = False
    last_stamp = ''
    last_payload = ''
    bodies = []
    for stamp, payload in aminer_docker_lines(lines):
        bodies.append(payload)
        if stamp >= last_stamp:
            last_stamp, last_payload = stamp, payload
        if previous_anchor and stamp == previous_anchor[0] and digest(payload) == previous_anchor[1]:
            found = True

    if previous_anchor:
        anchor_second = int(datetime.fromisoformat(previous_anchor[0][:19] + '+00:00').timestamp())
        if start <= anchor_second < end and not found:
            issues['aminer_log_anchor_missing'] += 1
            gap = True
    if gap:
        issues['aminer_history_gap_possible'] += 1
    yield from aminer_records(''.join(bodies), issues)
    anchor = [last_stamp, digest(last_payload)] if last_stamp else None
    if previous_anchor and (anchor is None or previous_anchor[0] > anchor[0]):
        anchor = previous_anchor
    checkpoint.update(through=max(through, end), generation=generation, anchor=anchor,
                      possible_gap=gap)


def check_local_hec():
    url=urlsplit(os.getenv('SPLUNK_HEC_URL',''))
    if (url.scheme!='https' or url.hostname not in ('127.0.0.1','localhost') or url.port!=8088
        or url.path!='/services/collector/event' or url.username or url.password or url.query or url.fragment):
        raise ValueError('expected local HTTPS HEC on port 8088')
    if not (os.getenv('SPLUNK_HEC_CERT_SHA256') or os.getenv('SPLUNK_CA_BUNDLE')):
        raise ValueError('existing HEC certificate pin or trusted CA required')


def run_cycle(runtime, since, receipts=None, send=None):
    if receipts is not None and receipts.unresolved():
        raise RuntimeError('pending HEC receipts: verify Splunk manually; no retry')
    report={}
    until=time.time()+2
    for source in SOURCES:
        issues=Counter(); counts=Counter(); batch=[]
        delays=[]; sends=[]
        batch_ids=set()
        hec_phases=Counter()
        source_tick=time.perf_counter()
        read_s=0.0; receipt_s=0.0
        file_pressure=None
        if source=='suricata':
            try:
                size=(runtime/'suricata'/'eve.json').stat().st_size
                file_pressure={'bytes':size,'limit_bytes':MAX_TOTAL,'segment_bytes':MAX_FILE,
                               'ratio':size/MAX_TOTAL,'near_limit':size>=0.9*MAX_TOTAL}
            except OSError:
                pass
        def flush():
            if not batch: return
            nonlocal receipt_s
            event_ids = [item['event']['observation_id'] for item in batch]
            receipt_tick = time.perf_counter()
            receipts.begin_batch(event_ids)
            receipt_s += time.perf_counter() - receipt_tick

            tick = time.perf_counter()
            result = send(batch)
            sends.append((time.perf_counter()-tick)*1000)
            if isinstance(result, dict) and 'phases_ms' in result:
                hec_phases.update(result['phases_ms'])

            receipt_tick = time.perf_counter()
            receipts.accept_batch(event_ids)
            receipt_s += time.perf_counter() - receipt_tick
            counts['hec_accepted'] += len(batch)
            batch.clear()
            batch_ids.clear()
        aminer_checkpoint = None
        wazuh_checkpoint = None
        tstat_checkpoint = None
        checkpoint = None
        deferred = False
        source_since = since
        if source == 'suricata' and receipts is not None:
            cursor = receipts.suricata_cursor()
            if cursor is None:
                cursor = {'since': since}
                receipts.save_suricata_cursor(cursor)
            elif since < cursor['since']:
                cursor = {'since': since}
            source_since = cursor['since']
            checkpoint = {'since': source_since}
            records = suricata_incremental(runtime/'suricata'/'eve.json', issues,
                                           cursor, checkpoint)
        elif source == 'tstat' and receipts is not None:
            tick = time.perf_counter()
            tstat_cursor = receipts.tstat_cursor()
            if tstat_cursor is None or since < tstat_cursor['since']:
                tstat_cursor = {'since': since, 'files': {}}
                receipts.save_tstat_cursor(tstat_cursor)
            source_since = tstat_cursor['since']
            tstat_checkpoint = {'since': source_since, 'files': {}}
            records = tstat_incremental(runtime/'tstat', issues, tstat_cursor['files'],
                                        tstat_checkpoint['files'])
            receipt_s += time.perf_counter() - tick
        elif source == 'wazuh' and receipts is not None:
            tick = time.perf_counter()
            wazuh_cursor = receipts.wazuh_cursor()
            if wazuh_cursor is None or since < wazuh_cursor['since']:
                wazuh_cursor = {'since': since}
                receipts.save_wazuh_cursor(wazuh_cursor)
            source_since = wazuh_cursor['since']
            wazuh_checkpoint = {'since': source_since}
            records = wazuh_incremental(issues, wazuh_cursor, wazuh_checkpoint)
            receipt_s += time.perf_counter() - tick
        elif source == 'aminer' and receipts is not None:
            tick = time.perf_counter()
            aminer_cursor = receipts.aminer_cursor()
            if aminer_cursor is None or since < aminer_cursor['since']:
                aminer_cursor = {'since': since,
                                 'possible_gap': bool(aminer_cursor and aminer_cursor.get('possible_gap'))}
                receipts.save_aminer_cursor(aminer_cursor)
            source_since = aminer_cursor['since']
            aminer_checkpoint = {'since': source_since}
            records = aminer_incremental(issues, aminer_cursor, aminer_checkpoint, int(time.time()))
            receipt_s += time.perf_counter() - tick
        else:
            records = iter(snapshot(runtime,source,issues,aminer_since=since))
        read_complete = False
        while True:
            read_tick=time.perf_counter()
            try: item=next(records)
            except StopIteration:
                read_complete = True
                break
            except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as exc:
                issues['source_read_error_'+type(exc).__name__]+=1; break
            finally: read_s+=time.perf_counter()-read_tick
            counts['parsed']+=1
            if checkpoint is not None and item['time'] > until:
                deferred = True
                issues['suricata_future_deferred'] += 1
            if tstat_checkpoint is not None and item['time'] > until:
                deferred = True
                issues['tstat_future_deferred'] += 1
            if wazuh_checkpoint is not None and item['time'] > until:
                deferred = True
                issues['wazuh_future_deferred'] += 1
            if aminer_checkpoint is not None and item['time'] > until:
                deferred = True
                issues['aminer_future_deferred'] += 1
            if not source_since<=item['time']<=until:
                counts['outside_period']+=1; continue
            counts['in_period']+=1
            if receipts is None: continue
            receipt_tick=time.perf_counter()
            event_id = item['event']['observation_id']
            fresh = event_id not in batch_ids and not receipts.has_delivery(event_id)
            receipt_s+=time.perf_counter()-receipt_tick
            if not fresh: counts['duplicate_skipped']+=1; continue
            delays.append(time.time()-item['time'])
            batch.append(item)
            batch_ids.add(event_id)
            if len(batch)>=100: flush()
        if receipts is not None: flush()
        if checkpoint is not None and read_complete and not deferred and checkpoint != cursor:
            receipt_tick = time.perf_counter()
            receipts.save_suricata_cursor(checkpoint)
            receipt_s += time.perf_counter() - receipt_tick
        if (tstat_checkpoint is not None and read_complete and not deferred
                and tstat_checkpoint != tstat_cursor):
            receipt_tick = time.perf_counter()
            receipts.save_tstat_cursor(tstat_checkpoint)
            receipt_s += time.perf_counter() - receipt_tick
        if (wazuh_checkpoint is not None and read_complete and not deferred
                and wazuh_checkpoint != wazuh_cursor):
            receipt_tick = time.perf_counter()
            receipts.save_wazuh_cursor(wazuh_checkpoint)
            receipt_s += time.perf_counter() - receipt_tick
        if (aminer_checkpoint is not None
                and 'through' in aminer_checkpoint and read_complete and not deferred
                and aminer_checkpoint != aminer_cursor):
            receipt_tick = time.perf_counter()
            receipts.save_aminer_cursor(aminer_checkpoint)
            receipt_s += time.perf_counter() - receipt_tick
        report[source]={'counts':dict(counts),'issues':dict(issues),'coverage':'UNVERIFIED_PARTIAL'}
        report[source]['cycle_metrics']={
            'wall_ms':round((time.perf_counter()-source_tick)*1000,3),
            'read_parse_ms':round(read_s*1000,3),
            'receipt_ms':round(receipt_s*1000,3),
            'hec_wall_ms':round(sum(sends),3)}
        if hec_phases:
            report[source]['hec_phases_ms'] = {phase: round(ms, 3) for phase, ms in hec_phases.items()}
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
        send = partial(send_envelopes, report_timing=True, prefer_ipv4_loopback=True)
        while not a.iterations or i<a.iterations:
            cycle_tick=time.monotonic()
            report=run_cycle(RUNTIME,since,receipts,send); i+=1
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
