"""Read-only reconciliation of local lab native logs and ZIP03 SQLite. No inference."""
import argparse
from datetime import datetime, timezone
import re
from collections import Counter, defaultdict
import hashlib
import io
import json
import math
import os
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
ARCHIVE_SCAN_SECONDS = 5
TSTAT_PATH_LIMIT = 4096
ARCHIVE_INDEX_BYTES = 8 * 1024 * 1024
ARCHIVE_INDEX_VERSION = 'tstat-native-flow-v1'

if os.name == 'nt':
    import ctypes
    import msvcrt

    class FileBasicInfo(ctypes.Structure):
        _fields_ = [('times', ctypes.c_int64 * 4), ('attributes', ctypes.c_uint32)]

    file_information = ctypes.WinDLL('kernel32', use_last_error=True).GetFileInformationByHandleEx
    file_information.argtypes = (ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32)
    file_information.restype = ctypes.c_int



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


class TstatRunAmbiguous(ValueError):
    pass


def active_tstat_run(runtime, started_utc):
    """Associate a run directory to the inspected container start, not file mtime."""
    value = re.sub(r'(\.\d{6})\d+(?=Z$)', r'\1', started_utc)
    dt = datetime.fromisoformat(value.replace('Z','+00:00'))
    if dt.tzinfo is None: raise ValueError('missing container timezone')
    start = dt.timestamp()
    root = runtime / 'tstat'
    dirs = {}
    for index, path in enumerate(root.iterdir()):
        if index >= TSTAT_PATH_LIMIT:
            raise ValueError('Tstat generation inventory limit')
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
        raise TstatRunAmbiguous('ambiguous or missing active Tstat run')
    return candidates[0], dirs[candidates[0]], dirs


def archive_stamp(stream):
    info = os.fstat(stream.fileno())
    if not info.st_ino:
        raise ValueError('Tstat archive identity unavailable')
    change = info.st_ctime_ns
    if os.name == 'nt':
        # Windows stat() exposes creation time in st_ctime; NTFS ChangeTime
        # also changes on in-place writes that restore the modification time.
        basic = FileBasicInfo()
        if not file_information(msvcrt.get_osfhandle(stream.fileno()), 0,
                                ctypes.byref(basic), ctypes.sizeof(basic)):
            raise ctypes.WinError(ctypes.get_last_error())
        change = basic.times[3]
        if not change:
            raise ValueError('Tstat archive change time unavailable')
    return [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, change]


def tstat_inventory(root, dirs, issues):
    def onerror(error):
        raise error

    paths = defaultdict(list)
    visited = 0
    for folder, subdirs, files in os.walk(root, onerror=onerror):
        directory = Path(folder)
        visited += len(subdirs) + len(files)
        if visited > TSTAT_PATH_LIMIT:
            raise ValueError('Tstat file inventory limit')
        for name in subdirs:
            if (directory/name).is_symlink():
                issues['unclassified_tstat_file'] += 1
        for name in set(files) & native.NATIVE.keys():
            path = directory/name
            relative = path.relative_to(root)
            run = root/relative.parts[0]
            if run not in dirs or path.is_symlink() or not path.is_file():
                issues['unclassified_tstat_file'] += 1
                continue
            paths[run].append(path)
    return paths


def valid_archive_entry(entry):
    stamp, offset = entry['stamp'], entry['offset']
    header = entry['header']
    return (isinstance(stamp,list) and len(stamp)==5 and all(type(x) is int for x in stamp)
            and type(offset) is int and 0<=offset<=stamp[2]
            and (header is None or isinstance(header,list) and all(isinstance(x,str) for x in header))
            and type(entry['complete']) is bool and (not entry['complete'] or offset==stamp[2])
            and isinstance(entry['notes'],dict)
            and all(type(n) is int and n>0 for n in entry['notes'].values())
            and isinstance(entry['bins'],dict) and len(entry['bins'])<=MAX_RECORDS
            and all(isinstance(v,list) and len(v)==3 and type(v[2]) is int and v[2]>0
                    and all(type(t) in (int,float) and math.isfinite(t) for t in v[:2])
                    and int(v[0]//30)*30==int(v[1]//30)*30==int(k) and v[0]<=v[1]
                    for k,v in entry['bins'].items()))


def load_archive_index(path, provenance, diagnostic):
    try:
        with path.open('rb') as stream:
            raw = stream.read(ARCHIVE_INDEX_BYTES+1)
        if len(raw)>ARCHIVE_INDEX_BYTES:
            raise ValueError('archive index limit')
        envelope=json.loads(raw)
        payload=envelope['payload']
        entries=payload['entries']
        if (payload['provenance']!=provenance or envelope['sha256']!=lp.snapshot_digest(payload)
                or not isinstance(entries,dict) or len(entries)>TSTAT_PATH_LIMIT
                or not all(valid_archive_entry(entry) for entry in entries.values())):
            raise ValueError('invalid archive index')
        diagnostic['archive_index_state']='LOADED'
        return entries
    except FileNotFoundError:
        diagnostic['archive_index_state']='MISSING'
    except (OSError, ValueError, TypeError, KeyError, OverflowError):
        diagnostic['archive_index_state']='INVALID'
    return {}


def scan_archive(stream, kind, entry, budget, deadline, diagnostic):
    stream.seek(entry['offset'])
    size=entry['stamp'][2]
    while entry['offset']<size and budget['lines'] and time.monotonic()<deadline:
        available=min(size-entry['offset'],budget['bytes'],native.MAX_FILE-budget['file_bytes'])
        if available<=0:
            break
        raw=stream.readline(min(available,native.MAX_EVENT+4))
        budget['bytes']-=len(raw)
        budget['file_bytes']+=len(raw)
        if not raw:
            raise ValueError('archive truncated while reading')
        if not raw.endswith(b'\n'):
            if entry['offset']+len(raw)==size:
                entry['offset']=size
                entry['notes']['partial_line']=1
            elif len(raw)>=native.MAX_EVENT+4:
                raise ValueError('oversized archive line')
            break
        state={'header':entry['header']}
        line_issues=Counter()
        text=raw.decode('utf-8-sig' if entry['offset']==0 else 'utf-8',errors='strict')
        for item in native.tstat_lines(text,kind,line_issues,state):
            diagnostic['archived_parsed_records']+=1
            t=item['time']
            slot=str(int(t//30)*30)
            if slot not in entry['bins'] and len(entry['bins'])>=MAX_RECORDS:
                raise ValueError('archive timestamp index limit')
            lower,upper,count=entry['bins'].get(slot,[t,t,0])
            entry['bins'][slot]=[min(lower,t),max(upper,t),count+1]
        entry['header']=state['header']
        if line_issues['invalid_or_missing_header']:
            notes=entry['notes']
            notes['invalid_or_missing_header']=notes.get('invalid_or_missing_header',0)+1
        entry['offset']+=len(raw)
        budget['lines']-=1
    entry['complete']=entry['offset']==size
    if entry['complete'] and entry['header'] is None:
        entry['notes']['no_header']=1


def archive_overlap(entry, lo, hi, issues):
    bins=entry['bins']
    slots=range(int(lo//30)*30,math.ceil(hi/30)*30,30)
    values=(bins[str(slot)] for slot in slots if str(slot) in bins) if len(slots)<len(bins) else bins.values()
    for lower,upper,count in values:
        if upper<lo or lower>=hi:
            continue
        if lo<=lower<=upper<hi:
            issues['archive_record_in_audit_horizon']+=count
        elif lo<=lower<hi or lo<=upper<hi:
            issues['archive_record_in_audit_horizon']+=1
        else:
            issues['archive_horizon_membership_unverified']+=1


def tstat_archives(runtime, paths, lo, hi, issues, diagnostic, remaining):
    root=runtime/'tstat'
    provenance=[ARCHIVE_INDEX_VERSION,str(root.resolve())]
    index_path=runtime/'coverage_audit'/'tstat_archive_index.json'
    entries=load_archive_index(index_path,provenance,diagnostic)
    current={}
    changed=False
    notes=Counter()
    budget={'bytes':remaining,'lines':MAX_RECORDS,'file_bytes':0}
    deadline=time.monotonic()+ARCHIVE_SCAN_SECONDS
    for path in paths:
        key=path.relative_to(root).as_posix()
        old=entries.pop(key,None)
        diagnostic['archives_examined']+=1
        entry=old
        try:
            with path.open('rb') as stream:
                stamp=archive_stamp(stream)
                if not old or old['stamp']!=stamp:
                    if old:
                        diagnostic['archives_modified']+=1
                    entry={'stamp':stamp,'offset':0,'complete':False,'header':None,'notes':{},'bins':{}}
                    changed=True
                if entry['complete']:
                    diagnostic['archive_metadata_reused']+=1
                elif stamp[2]==0 or (budget['bytes'] and budget['lines'] and time.monotonic()<deadline):
                    diagnostic['archives_reread']+=1
                    budget['file_bytes']=0
                    if entry is old:
                        entry=dict(old,bins=dict(old['bins']),notes=dict(old['notes']))
                    scan_archive(stream,native.NATIVE[path.name],entry,budget,deadline,diagnostic)
                    changed=True
                if archive_stamp(stream)!=stamp:
                    raise ValueError('archive changed while reading')
            with path.open('rb') as named:
                if archive_stamp(named)!=stamp or path.is_symlink():
                    raise ValueError('archive replaced while reading')
        except (OSError,ValueError,OverflowError) as exc:
            issues['archive_read_error_'+type(exc).__name__]+=1
            issues['archive_unverified']+=1
            if old:
                current[key]=old
            continue
        current[key]=entry
        notes.update(entry['notes'])
        archive_overlap(entry,lo,hi,issues)
        if not entry['complete']:
            issues['archive_scan_limit']+=1
            issues['archive_unverified']+=1
        elif entry['notes'].get('invalid_or_missing_header'):
            # An unparsable complete row may belong to this horizon. A trailing
            # incomplete line stays a diagnostic, as in the original archive parser.
            issues['archive_unverified']+=1
    for key, entry in entries.items():
        changed=True
        if not entry['complete'] or any(values[1]>=lo for values in entry['bins'].values()):
            current[key]=entry
            issues['archive_missing']+=1
            issues['archive_unverified']+=1
    diagnostic['archived_read_issues']=dict(notes)
    if changed:
        payload={'provenance':provenance,'entries':current}
        envelope={'payload':payload,'sha256':lp.snapshot_digest(payload)}
        try:
            if len(json.dumps(envelope,ensure_ascii=False,indent=2).encode('utf-8'))>ARCHIVE_INDEX_BYTES:
                issues['archive_index_limit']+=1
                return
            index_path.parent.mkdir(parents=True,exist_ok=True)
            lp.atomic_json(index_path,envelope)
        except (OSError,ValueError):
            issues['archive_index_write_error']+=1


def tstat_snapshot(runtime, health, lo, hi, issues, diagnostic):
    tick=time.perf_counter()
    diagnostic.update(archived_read_issues={},archived_parsed_records=0,active_parsed_records=0,
                      active_files=0,archived_files=0,archives_examined=0,archives_reread=0,
                      archive_metadata_reused=0,archives_modified=0,
                      archive_read_ms=0,active_read_ms=0)
    try:
        try:
            active, started, dirs=active_tstat_run(runtime, health['started_utc'])
        except TstatRunAmbiguous:
            issues['tstat_active_generation_ambiguous_or_missing']+=1
            return
        except ValueError:
            issues['tstat_active_generation_unclassified']+=1
            return
        except OSError:
            issues['tstat_generation_read_error']+=1
            return
        diagnostic.update(active_run=active.name,run_association='CONTAINER_START_TIMESTAMP_MATCH',
                          archived_runs=sorted(p.name for p in dirs if p!=active))
        if lo<started:
            issues['window_horizon_precedes_active_run']+=1
        try:
            inventory=tstat_inventory(runtime/'tstat',dirs,issues)
        except (OSError,ValueError) as exc:
            issues['tstat_inventory_error_'+type(exc).__name__]+=1
            return
        active_files=sorted(inventory.pop(active,[]))
        archives=sorted(path for files in inventory.values() for path in files)
        diagnostic.update(active_files=len(active_files),archived_files=len(archives))
        for name in native.NATIVE.keys()-{path.name for path in active_files}:
            issues['missing_'+name]+=1
        remaining=native.MAX_TOTAL
        phase=time.perf_counter()
        for path in active_files:
            try:
                with path.open('rb') as stream:
                    info=os.fstat(stream.fileno())
                    size=info.st_size
                    if size>min(native.MAX_FILE,remaining):
                        issues['active_read_limit']+=1
                        continue
                    remaining-=size
                    raw=stream.read(size)
                    after=path.stat()
                    if (len(raw)!=size or after.st_size<size or
                            (after.st_dev,after.st_ino)!=(info.st_dev,info.st_ino)):
                        raise ValueError('active Tstat file changed during read')
                text=raw.decode('utf-8-sig',errors='strict')
                for item in native.tstat_lines(text,native.NATIVE[path.name],issues):
                    if diagnostic['active_parsed_records']>=MAX_RECORDS:
                        issues['active_record_limit']+=1
                        break
                    diagnostic['active_parsed_records']+=1
                    if item['time']<started:
                        issues['active_record_before_run']+=1
                    yield item
                if issues.get('active_record_limit'):
                    break
            except (OSError,ValueError) as exc:
                issues['active_read_error_'+type(exc).__name__]+=1
        diagnostic['active_read_ms']=round((time.perf_counter()-phase)*1000,3)
        phase=time.perf_counter()
        tstat_archives(runtime,archives,lo,hi,issues,diagnostic,remaining)
        diagnostic['archive_read_ms']=round((time.perf_counter()-phase)*1000,3)
        try:
            final_inventory=tstat_inventory(runtime/'tstat',dirs,Counter())
            if {p for files in final_inventory.values() for p in files}!=set(active_files+archives):
                issues['tstat_inventory_changed_during_audit']+=1
        except (OSError,ValueError):
            issues['tstat_inventory_changed_during_audit']+=1
    finally:
        diagnostic['tstat_audit_ms']=round((time.perf_counter()-tick)*1000,3)


def hash_prefix(stream, offset):
    stream.seek(0)
    digest=hashlib.sha256()
    remaining=offset
    while remaining:
        chunk=stream.read(min(remaining,1024*1024))
        if not chunk:
            raise OSError('native file truncated during verification')
        digest.update(chunk)
        remaining-=len(chunk)
    return digest


def snapshot_delta(stream, size, prior):
    """Hash the complete old prefix, including bytes outside the current horizon."""
    offset=prior.get('offset',0)
    digest=hash_prefix(stream,offset) if 0<offset<=size else hashlib.sha256()
    reuse=0<offset<=size and digest.hexdigest()==prior.get('sha256')
    if not reuse:
        offset=0
        stream.seek(0)
        digest=hashlib.sha256()
    data=stream.read(size-offset)
    if len(data)!=size-offset:
        raise OSError('native file truncated during snapshot')
    end=data.rfind(b'\n')+1
    digest.update(data[:end])
    return data[:end],dict(offset=offset+end,sha256=digest.hexdigest()),reuse,end<len(data)


def parse_cached(data, checkpoint, reuse, partial, parser, old, issues, diagnostic, lo=None):
    cached=old['items'] if reuse else []
    errors=Counter(old['errors'] if reuse else {})
    tick=time.perf_counter()
    encoding='utf-8' if reuse else 'utf-8-sig'
    fresh=[]
    for item in native.json_lines(data.decode(encoding,errors='strict'),parser,errors):
        fresh.append(item)
        if len(cached)+len(fresh)>MAX_RECORDS:
            raise ValueError('native record cap')
    diagnostic['decode_parse_ms']+=round((time.perf_counter()-tick)*1000,3)
    diagnostic['newly_parsed_records']+=len(fresh)
    diagnostic['retained_records_reused']+=len(cached)
    issues.update(errors)
    if partial:
        issues['partial_line']+=1
    items=cached+fresh if fresh else cached
    if lo is not None:
        items=[item for item in items if item['time']>=lo]
    return dict(checkpoint,items=items,errors=dict(errors),lo=lo,partial=partial)


def suricata_audit_snapshot(path, previous, state, issues, diagnostic):
    tick=time.perf_counter()
    with path.open('rb') as stream:
        stamp=archive_stamp(stream)
        if stamp[2]>native.MAX_TOTAL:
            raise ValueError('Suricata audit file limit')
        old=previous if previous.get('identity')==stamp[:2] else {}
        data,checkpoint,reuse,partial=snapshot_delta(stream,stamp[2],old)
        after=archive_stamp(stream)
        if after!=stamp and (after[:2]!=stamp[:2] or after[2]<=stamp[2]
                or hash_prefix(stream,checkpoint['offset']).hexdigest()!=checkpoint['sha256']):
            raise OSError('Suricata file changed during audit snapshot')
    with path.open('rb') as stream:
        named=archive_stamp(stream)
        if named!=after and (named[:2]!=after[:2] or named[2]<=after[2]
                or hash_prefix(stream,checkpoint['offset']).hexdigest()!=checkpoint['sha256']):
            raise OSError('Suricata file replaced during audit snapshot')
    diagnostic['native_read_ms']=round((time.perf_counter()-tick)*1000,3)
    diagnostic['files_reused']+=int(reuse)
    diagnostic['files_reparsed']+=int(not reuse)
    diagnostic['payload_bytes']=len(data)
    if any(len(line)>native.MAX_EVENT+4 for line in io.BytesIO(data)):
        raise ValueError('Suricata audit record limit')
    state.update(parse_cached(data,checkpoint,reuse,partial,native.suricata,old,issues,diagnostic),
                 identity=stamp[:2])
    yield from state['items']


WAZUH_AUDIT_SCRIPT=r"""
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import sys

root=Path(sys.argv[1])
prior=json.load(sys.stdin)
limit=int(sys.argv[2])
frames=[]
budget=limit

def fingerprint(stream):
    info=os.fstat(stream.fileno())
    return [info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns]

def read(path, old, compressed=False, optional=False):
    global budget
    key=path.relative_to(root).as_posix()
    with path.open('rb') as stream:
        stamp=fingerprint(stream)
        if path.is_symlink():
            raise OSError('native path symlink')
        if optional and stamp[:2]==active_identity:
            frames.append(dict(key=key,alias=True,length=0))
            return
        if optional and old.get('stamp')==stamp:
            with path.open('rb') as named:
                if fingerprint(named)!=stamp:
                    raise OSError('archive replaced')
            frames.append(dict(key=key,stamp=stamp,cached=True,length=0))
            return
        size=stamp[2]
        offset=old.get('offset',0) if not optional and old.get('identity')==stamp[:2] else 0
        digest=hashlib.sha256()
        reuse=False
        if 0<offset<=size:
            remaining=offset
            while remaining:
                raw=stream.read(min(remaining,1024*1024))
                if not raw:
                    raise OSError('truncated')
                digest.update(raw)
                remaining-=len(raw)
            reuse=digest.hexdigest()==old.get('sha256')
        if not reuse:
            offset=0
            stream.seek(0)
            digest=hashlib.sha256()
        if size>limit and not compressed or (not compressed and size-offset>budget):
            frames.append(dict(key=key,unverified=True,length=0))
            return
        if compressed and not budget:
            frames.append(dict(key=key,unverified=True,length=0))
            return
        if compressed:
            with gzip.GzipFile(fileobj=stream) as zipped:
                raw=zipped.read(budget+1)
        else:
            raw=stream.read(size-offset)
            if len(raw)!=size-offset:
                raise OSError('truncated')
        if len(raw)>budget:
            budget=0
            frames.append(dict(key=key,unverified=True,length=0))
            return
        budget-=len(raw)
        end=raw.rfind(b'\n')+1
        data=raw[:end]
        digest.update(data)
        check=digest.hexdigest()
        with path.open('rb') as named:
            current=fingerprint(named)
            if path.is_symlink() or current!=stamp:
                if (optional or current[:2]!=stamp[:2] or current[2]<=size or path.is_symlink()):
                    raise OSError('file changed')
                remaining=offset+end
                confirmed=hashlib.sha256()
                while remaining:
                    block=named.read(min(remaining,1024*1024))
                    if not block:
                        raise OSError('truncated')
                    confirmed.update(block)
                    remaining-=len(block)
                if confirmed.hexdigest()!=check:
                    raise OSError('active prefix changed')
            elif fingerprint(stream)!=stamp:
                raise OSError('file changed')
        frames.append(dict(key=key,stamp=stamp,length=end,reuse=reuse,partial=end<len(raw),
                           offset=offset+end,sha256=check,data=data))

active=root/'alerts.json'
with active.open('rb') as stream:
    active_identity=fingerprint(stream)[:2]
read(active,prior.get('alerts.json',{}))
paths=[]
for path in root.glob('[0-9][0-9][0-9][0-9]/*/ossec-alerts-*.json*'):
    if re.fullmatch(r'ossec-alerts-\d{2}\.json(?:\.gz)?',path.name):
        paths.append(path)
        if len(paths)>4096:
            raise ValueError('archive inventory limit')
for path in sorted(paths):
    key=path.relative_to(root).as_posix()
    try:
        read(path,prior.get(key,{}),path.suffix=='.gz',optional=True)
    except (OSError,EOFError,ValueError):
        frames.append(dict(key=key,unverified=True,length=0))
out=sys.stdout.buffer
payload=[frame.pop('data',b'') for frame in frames]
out.write(json.dumps(frames).encode()+b'\n')
for part in payload:
    out.write(part)
"""


def wazuh_audit_payload(previous, lo):
    metadata={}
    for key, entry in previous.items():
        if key=='alerts.json':
            metadata[key]={name:entry[name] for name in ('identity','offset','sha256')}
        elif entry['lo']<=lo:
            metadata[key]={'stamp':entry['stamp']}
    env={k:v for k,v in os.environ.items() if not k.startswith(
        ('SPLUNK_','API_TOKEN','N8N_','REVIEWER_'))}
    p=subprocess.run(['docker','exec','-i','resilix-bank-sensors-wazuh-1','python3','-I',
                      '-c',WAZUH_AUDIT_SCRIPT,'/var/ossec/logs/alerts',str(native.MAX_FILE)],
                     input=json.dumps(metadata).encode(),capture_output=True,timeout=20,env=env)
    if p.returncode or p.stderr:
        raise OSError('Wazuh independent snapshot unavailable')
    return p.stdout


def wazuh_audit_snapshot(previous, state, issues, diagnostic, lo):
    tick=time.perf_counter()
    raw=wazuh_audit_payload(previous,lo)
    head,separator,data=raw.partition(b'\n')
    if not separator or len(head)>8*1024*1024 or len(data)>native.MAX_FILE:
        raise ValueError('invalid Wazuh audit payload')
    frames=json.loads(head)
    if not isinstance(frames,list) or not 1<=len(frames)<=4097 or frames[0]['key']!='alerts.json':
        raise ValueError('invalid Wazuh audit inventory')
    diagnostic['native_read_ms']=round((time.perf_counter()-tick)*1000,3)
    diagnostic['payload_bytes']=len(data)
    offset=0
    seen=set()
    retained=0
    usable_files=[]
    for frame in frames:
        key=frame['key']
        length=frame['length']
        if key in seen or type(length) is not int or not 0<=length<=len(data)-offset:
            raise ValueError('invalid Wazuh audit frame')
        seen.add(key)
        old=previous.get(key,{})
        if frame.get('alias'):
            if key=='alerts.json' or length:
                raise ValueError('invalid Wazuh audit alias')
            continue
        if frame.get('unverified'):
            if length:
                raise ValueError('unverified Wazuh audit frame contains data')
            issues['wazuh_file_unverified']+=1
            if old:
                state[key]=old
            continue
        archive=key!='alerts.json'
        if frame.get('cached'):
            if not archive or old.get('stamp')!=frame['stamp'] or old['lo']>lo or length:
                raise ValueError('invalid Wazuh audit cache proof')
            entry=dict(old)
            if lo>old['lo']:
                entry.update(lo=lo,items=[item for item in old['items'] if item['time']>=lo])
            issues.update(entry['errors'])
            if entry['partial']:
                issues['partial_line']+=1
            diagnostic['files_reused']+=1
            diagnostic['retained_records_reused']+=len(entry['items'])
        else:
            reuse=frame['reuse']
            if reuse and (archive or not old or old['identity']!=frame['stamp'][:2]):
                raise ValueError('invalid Wazuh audit prefix proof')
            checkpoint={name:frame[name] for name in ('offset','sha256','stamp')}
            entry=parse_cached(data[offset:offset+length],checkpoint,reuse,frame['partial'],
                               native.wazuh,old,issues,diagnostic,lo if archive else None)
            entry['identity']=frame['stamp'][:2]
            diagnostic['files_reused']+=int(reuse)
            diagnostic['files_reparsed']+=int(not reuse)
        offset+=length
        retained+=len(entry['items'])
        if retained>MAX_RECORDS:
            raise ValueError('Wazuh retained observation cap')
        state[key]=entry
        usable_files.append(entry)
        yield from entry['items']
    if offset!=len(data):
        raise ValueError('unconsumed Wazuh audit payload')
    visible=None
    for key,old in previous.items():
        if key in seen or not any(item['time']>=lo for item in old['items']):
            continue
        if visible is None:
            visible={native.digest(native.canonical(item)) for entry in usable_files
                     for item in entry['items'] if item['time']>=lo}
        # A JSON archive can be replaced by gzip during daily rotation.
        if any(native.digest(native.canonical(item)) not in visible
               for item in old['items'] if item['time']>=lo):
            issues['wazuh_archive_missing']+=1
            state[key]=old


def native_rows(source, lo, hi, health, runtime=None, previous_cache=None, next_cache=None):
    runtime = native.RUNTIME if runtime is None else runtime
    issues = Counter(); rows = {}; identities = {}; all_count = 0
    diagnostic = {'identical_duplicates_collapsed':0, 'conflicting_duplicates':0}
    if next_cache is not None and source in ('suricata','wazuh'):
        diagnostic.update(native_read_ms=0,decode_parse_ms=0,newly_parsed_records=0,
                          retained_records_reused=0,files_reused=0,files_reparsed=0)
        if not isinstance(previous_cache,dict):
            previous_cache={}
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
        stream = (native.snapshot(runtime,source,issues) if next_cache is None else
                  suricata_audit_snapshot(runtime/'suricata'/'eve.json',previous_cache,next_cache,issues,diagnostic))
    elif source == 'wazuh' and next_cache is not None:
        stream=wazuh_audit_snapshot(previous_cache,next_cache,issues,diagnostic,lo)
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


def window_evidence(by_source):
    """Index each observation once, preserving the existing window checks."""
    windows=defaultdict(lambda: defaultdict(dict))
    for source, records in by_source.items():
        for key, record in records.items():
            start=int(record['time']//30)*30
            windows[start][source][key]=record
    return windows


def await_pipeline_grid(path, cutoff, revision, interval):
    """Poll file metadata; decode only after a publication, or at audit time."""
    if cutoff is None:
        time.sleep(interval)
        return
    deadline=time.monotonic()+interval
    while (remaining:=deadline-time.monotonic())>0:
        current=fe.revision(path)
        if current!=revision:
            revision=current
            try:
                if lp.read_json_report(path)['cutoff_utc']!=cutoff:
                    return
            except (OSError,KeyError,ValueError,TypeError):
                return
        time.sleep(min(.5,remaining))


def collect(previous, snapshot_path=fe.INPUT, db_path=fe.DB, clock=time.time):
    now=clock(); tick=time.perf_counter()
    snap, generated, cutoff=fe.read_snapshot(snapshot_path,now)
    pipeline_read_ms=(time.perf_counter()-tick)*1000
    lo = cutoff - 900
    # Take independent bounded snapshots before reading SQLite. Any concurrent differences stay visible.
    report = {}; continuity_state = {}; raw_by_source = {}
    for source in SOURCES:
        attempts = []
        source_tick=time.perf_counter()
        initial_generation = None
        for attempt in range(2):
            start = clock(); health = None; records = {}; issues = {}; count = None; usable = False; diagnostic = {}
            snapshot_cache={}
            try:
                health = inspect_sensor(source)
                if source in ('suricata','wazuh'):
                    prior=previous.get(source,{})
                    before_cache=prior.get('audit_cache') if prior.get('generation')==health['generation']+'|' else None
                    records,issues,count,diagnostic=native_rows(source,lo,cutoff,health,None,before_cache,snapshot_cache)
                else:
                    records,issues,count,diagnostic=native_rows(source,lo,cutoff,health)
                after = inspect_sensor(source)
                if health != after:
                    issues['container_changed_during_read'] = 1
                    snapshot_cache={}
                if not health['running'] or not after['running']: issues['container_not_running'] = 1
                usable = not issues
            except (OSError, RuntimeError, ValueError, KeyError, TypeError, AttributeError, OverflowError, subprocess.SubprocessError) as exc:
                snapshot_cache={}
                issues['read_error_'+type(exc).__name__] = 1
            generation = health['generation'] if health else None
            attempts.append({'issues':dict(issues),'generation':generation})
            if attempt == 0:
                initial_generation = generation
            elif generation != initial_generation:
                issues['generation_changed_between_attempts'] = 1
                usable = False
            if usable:
                break
            # Retry only a partial trailing record or transient I/O error.
            if attempt or not issues or not set(issues).issubset({
                'partial_line', 'read_error_TimeoutExpired',
                'read_error_PermissionError', 'read_error_OSError',
                'file_read_error_PermissionError', 'file_read_error_OSError'
            }) or not health or not health['running']:
                break
            time.sleep(0.25)
        diagnostic['wall_ms']=(time.perf_counter()-source_tick)*1000
        diagnostic['read_attempts'] = attempts
        diagnostic['previous_read_usable'] = (previous.get(source) or {}).get('usable')
        entry = {'lo':lo,'hi':cutoff,'read_started':start,'read_finished':clock(),
                 'generation':(health['generation'] + '|' + diagnostic.get('active_run','')) if health else None,'usable':usable,'records':records,'audit_cache':snapshot_cache}
        continuity = compare(previous.get(source), entry)
        continuity_state[source] = entry; raw_by_source[source] = records
        report[source] = {'container':health,'read_usable':usable,'parsed_records_all_times':count,
                          'read_issues':issues,'read_diagnostics':diagnostic,'continuity':continuity}
    tick=time.perf_counter()
    rows=fe.read_rows(db_path,lo,cutoff,snap['observation_generation'])
    sqlite_ms=(time.perf_counter()-tick)*1000
    tick=time.perf_counter()
    by_source = defaultdict(dict); buckets = defaultdict(list)
    for row in rows:
        buckets[int(row['event_time']//30)*30].append(row)
        by_source[row['source']][row['observation_id']] = {'time':row['event_time'],'digest':signature(row)}
    native_windows=window_evidence(raw_by_source)
    sqlite_windows=window_evidence(by_source)
    published = {w['start']:w for w in snap['windows']}
    mismatches = 0; windows = []; hist = Counter()
    for a in range(lo,cutoff,30):
        observed = lp.summarize(buckets[a]); pub = published.get(a)
        keys = ('observed_source_counts','observed_kinds','quality_counts','candidate_observed_features','feature_records_used','feature_issues')
        match = all(observed[k]==pub[k] for k in keys) if pub else not buckets[a]
        mismatches += not match
        checks = {s:reconcile_window(a,a+30,native_windows[a][s],sqlite_windows[a][s],report[s]['read_usable'],report[s]['continuity']) for s in SOURCES}
        values = observed['candidate_observed_features']; count = sum(v is not None for v in values.values()); hist[count]+=1
        windows.append({'start':a,'end':a+30,'upstream_summary_match':match,'observation_digest':lp.snapshot_digest(buckets[a]),'sources':checks,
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
            'generated_utc':lp.utc(finished),'observation_generation':snap['observation_generation'],'upstream_generated_utc':snap['generated_utc'], 'cutoff_utc':snap['cutoff_utc'], 'holdback_seconds':snap['holdback_seconds'],
            'coverage':'UNVERIFIED_PARTIAL','live_scoring_ready':False,'rf_ready':False,'v81_ready':False,
            'model_ready_windows':0,'authorized_zero_count':0,'window_count':len(windows),
            'window_summary_mismatches':mismatches,'observed_feature_histogram':dict(sorted(hist.items())),
            'source_window_states':dict(states),'sources':report,'windows':windows,
            'suricata_sampled_counters':counters,
            'audit_timing_ms':{'pipeline_read':pipeline_read_ms,'sqlite_snapshot':sqlite_ms,
                               'reconcile_and_summarize':(time.perf_counter()-tick)*1000},
            'pipeline_prepare_to_audit_start_seconds':round(now-generated,3),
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
            wait_ms=None
            while True:
                revision=fe.revision(fe.INPUT)
                try:
                    tick=time.perf_counter()
                    out,previous=collect(previous)
                    out['reconciliation_ms']=(time.perf_counter()-tick)*1000
                    out['previous_poll_wait_ms']=wait_ms
                except (OSError,RuntimeError,ValueError,KeyError,TypeError,AttributeError,OverflowError,sqlite3.Error) as exc:
                    previous={}; out={'schema_version':1,'audit_revision':'04B.2','scope':'LOCAL_BANK_COVERAGE_DIAGNOSTIC_ONLY','state':'BLOCKED','generated_utc':lp.utc(time.time()),'coverage':'UNVERIFIED_PARTIAL','live_scoring_ready':False,'model_ready_windows':0,'authorized_zero_count':0,'error_type':type(exc).__name__,'reason':str(exc) if isinstance(exc,ValueError) and len(str(exc))<150 else 'local input unavailable'}
                lp.atomic_json(STATE/'latest.json',out)
                print(json.dumps({**{k:out.get(k) for k in ('state','coverage','window_count','window_summary_mismatches','source_window_states','observed_feature_histogram','model_ready_windows','authorized_zero_count','reason')},'read_diagnostics':{k:{'usable':v['read_usable'],'issues':v['read_issues'],**v['read_diagnostics']} for k,v in out.get('sources',{}).items()}},sort_keys=True),flush=True)
                if a.once: return int(out['state']!='RUNNING')
                tick=time.perf_counter()
                await_pipeline_grid(fe.INPUT,out.get('cutoff_utc'),revision,a.interval)
                wait_ms=(time.perf_counter()-tick)*1000
    except KeyboardInterrupt: print('Stopped. Coverage report freshness must be checked.'); return 0
    except (RuntimeError,OSError) as exc: print('BLOCKED:',type(exc).__name__); return 1


if __name__=='__main__': raise SystemExit(main())
