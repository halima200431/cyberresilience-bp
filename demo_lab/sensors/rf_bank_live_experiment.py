"""Passive, bounded RF experiment on the fictive bank's Windows IPv4 loopback.
No packet files, no external capture, no model changes, no alert publication.
The 04C.2 feature definitions are NOT historical CICIDS2017 equivalence.
"""
import argparse
from contextlib import closing, contextmanager
import ctypes as C
import json
import math
import os
from pathlib import Path
import sqlite3
import struct
import subprocess
import time
import uuid

from demo_lab.scripts.collection_guard import single_writer
from demo_lab.sensors import rf_live as rf, live_pipeline as pipe
from demo_lab.sensors import rf_bank_capture_v2 as meter
from demo_lab.sensors.rf_network_features_v2 import verified_binding

STATE=rf.ROOT/'demo_lab/sensors/runtime/rf_bank_live_experiment'
SCOPE='RF_LOCAL_BANK_LOOPBACK_EXPERIMENT_ONLY'
ORIGIN='OBSERVED_LOCAL_BANK_TCP_METADATA'
LOOP=b'\x7f\x00\x00\x01'
FILTER=b'ip and tcp and src host 127.0.0.1 and dst host 127.0.0.1 and port 8080'
DEVICE=b'\\Device\\NPF_Loopback'
SNAPLEN=124  # enough for maximum IPv4/TCP headers and 4 byte loopback header
MAX_HISTORY=10000

class Header(C.Structure):
    _fields_=[('sec',C.c_int32),('usec',C.c_int32),('caplen',C.c_uint32),('length',C.c_uint32)]
class Bpf(C.Structure):
    _fields_=[('length',C.c_uint),('instructions',C.c_void_p)]

def binding():
    b=verified_binding()
    raw=subprocess.check_output(['docker','inspect','--format','{{json .NetworkSettings.Ports}}',b['BANK_NGINX_ID']],timeout=10)
    ports=json.loads(raw)
    if ports.get('8080/tcp')!=[{'HostIp':'127.0.0.1','HostPort':'8080'}]:
        raise ValueError('BANK_PORT_MAPPING_NOT_VERIFIED')
    return b

def decode_loop(frame,wire_len,link,ts):
    if link not in (0,108):raise ValueError('UNSUPPORTED_LOOPBACK_LINK')
    if len(frame)<24 or len(frame)>wire_len:raise ValueError('SHORT_LOOPBACK_IP')
    if int.from_bytes(frame[:4],'little' if link==0 else 'big')!=2:return None
    ip=frame[4:]
    if ip[12:16]!=LOOP or ip[16:20]!=LOOP or ip[9]!=6:return None
    ihl=(ip[0]&15)*4
    total,frag=struct.unpack_from('!H',ip,2)[0],struct.unpack_from('!H',ip,6)[0]
    if ip[0]>>4!=4 or not 20<=ihl<=60 or len(ip)<ihl+20 or frag&0x3fff:raise ValueError('INVALID_LOOPBACK_IP')
    tcp=ip[ihl:]; sport,dport,seq,ack=struct.unpack_from('!HHII',tcp)
    if (sport==8080)==(dport==8080):return None
    fwd=dport==8080; client=(LOOP,sport if fwd else dport)
    thl=(tcp[12]>>4)*4
    if not 20<=thl<=60 or len(tcp)<thl or total<ihl+thl or total+4>wire_len:raise ValueError('INVALID_LOOPBACK_TCP')
    # Same conservative segmentation guard as 04C.2. No reconstructed segments.
    if total>1500:raise meter.OversizeTarget(client,ts)
    return meter.Packet(ts,client,fwd,total-ihl-thl,thl,tcp[13],struct.unpack_from('!H',tcp,14)[0],seq,ack)

@contextmanager
def npcap():
    if os.name!='nt':raise ValueError('WINDOWS_NPCAP_REQUIRED')
    folder=Path(os.environ.get('SystemRoot',r'C:\Windows'))/'System32/Npcap'
    if not (folder/'wpcap.dll').is_file():raise ValueError('NPCAP_NOT_INSTALLED')
    with os.add_dll_directory(str(folder)):
        dll=C.CDLL(str(folder/'wpcap.dll'))
        void=C.c_void_p; integer=C.c_int; char=C.c_char_p
        def sig(n,ret,args):
            fn=getattr(dll,n);fn.restype=ret;fn.argtypes=args
        sig('pcap_open_live',void,[char,integer,integer,integer,char]);sig('pcap_close',None,[void])
        sig('pcap_datalink',integer,[void]);sig('pcap_compile',integer,[void,C.POINTER(Bpf),char,integer,C.c_uint32]);sig('pcap_setfilter',integer,[void,C.POINTER(Bpf)]);sig('pcap_freecode',None,[C.POINTER(Bpf)])
        sig('pcap_setnonblock',integer,[void,integer,char]);sig('pcap_next_ex',integer,[void,C.POINTER(C.POINTER(Header)),C.POINTER(C.POINTER(C.c_ubyte))]);sig('pcap_stats',integer,[void,C.c_void_p])
        err=C.create_string_buffer(256)
        h=dll.pcap_open_live(DEVICE,SNAPLEN,0,100,err)
        if not h:raise ValueError('NPCAP_LOOPBACK_OPEN_FAILED')
        try:
            link=dll.pcap_datalink(h)
            if link not in (0,108):raise ValueError('NPCAP_LOOPBACK_LINK_UNSUPPORTED')
            bpf=Bpf()
            if dll.pcap_compile(h,C.byref(bpf),FILTER,1,0xffffffff)!=0:raise ValueError('NPCAP_FILTER_COMPILE_FAILED')
            try:
                if dll.pcap_setfilter(h,C.byref(bpf))!=0:raise ValueError('NPCAP_FILTER_FAILED')
            finally:dll.pcap_freecode(C.byref(bpf))
            if dll.pcap_setnonblock(h,1,err)!=0:raise ValueError('NPCAP_NONBLOCK_FAILED')
            yield dll,h,link
        finally:dll.pcap_close(h)

def capture(duration=30):
    if duration!=30:raise ValueError('FIXED_CAPTURE_INTERVAL')
    before=binding(); m=meter.Meter(); started=time.time(); frames=0; drops=None
    with npcap() as (dll,h,link):
        deadline=time.monotonic()+duration
        while time.monotonic()<deadline:
            if frames>=meter.MAX_FRAMES:m.issues['frame_limit']+=1;break
            head=C.POINTER(Header)();data=C.POINTER(C.c_ubyte)()
            status=dll.pcap_next_ex(h,C.byref(head),C.byref(data))
            if status==0:time.sleep(.02);continue
            if status!=1 or not head or not data:m.issues['capture_read_failed']+=1;break
            z=head.contents;frames+=1
            if not 0<=z.usec<1000000 or not 0<z.caplen<=min(SNAPLEN,z.length):m.issues['invalid_capture_header']+=1;break
            ts=z.sec*1000000+z.usec
            if not started-2<=ts/1000000<=time.time()+2:m.issues['timestamp_outside_capture']+=1;break
            try:
                p=decode_loop(C.string_at(data,z.caplen),z.length,link,ts)
                if p is not None:m.add(p)
            except meter.OversizeTarget as e:m.quarantine(e)
            except ValueError:m.issues['invalid_packet_header']+=1;break
            if m.issues:break
        stats=(C.c_uint32*16)() # larger than Windows pcap_stat
        if dll.pcap_stats(h,C.byref(stats))!=0:m.issues['capture_stats_unavailable']+=1
        else:
            drops=int(stats[1])+int(stats[2]);
            if drops:m.issues['reported_packet_drops']+=1
    ended=time.time()
    if binding()!=before:raise ValueError('BANK_BINDING_CHANGED')
    out=m.finish();out.update(started_epoch=started,ended_epoch=ended,frames=frames,drops=drops)
    return out

def report_base(status='CAPTURING'):
    return {'schema_version':1,'scope':SCOPE,'origin':ORIGIN,'generated_utc':pipe.utc(time.time()),'status':status,'coverage':'UNVERIFIED_PARTIAL','training_equivalence':'NOT_ESTABLISHED','live_scoring_ready':False,'rf_ready':False,'model_input_authorized':False,'certified_features':0,'model_integrity':'UNVERIFIED','model_sha256':rf.MODEL_SHA,'scores':[],'scored_flows':0,'reason':None}

def score_batch(out,model,names):
    report=report_base('NO_DATA_BEARING_FLOWS');report['model_integrity']='VERIFIED_LOADED'
    if not 0<=out['ended_epoch']-out['started_epoch']<=45:raise ValueError('INVALID_CAPTURE_INTERVAL')
    report['capture_start_utc']=pipe.utc(out['started_epoch']);report['capture_end_utc']=pipe.utc(out['ended_epoch'])
    report['frames']=out['frames'];report['drops']=out['drops'];report['quarantined_tuples']=out['counts'].get('quarantined_tuples',0)
    report['complete_flows']=len(out['rows']);report['unfinished_flows']=out['counts'].get('unfinished_connections',0)
    if out['issues'] or out['drops']!=0:
        report.update(status='CAPTURE_QUALITY_BLOCKED',reason='CAPTURE_INTEGRITY_NOT_ESTABLISHED');return report
    if len(names)!=78 or len(out['rows'])>meter.MAX_ROWS or sum(out['counts'].get(k,0) for k in ('completed_FIN','completed_RST'))!=len(out['rows']):raise ValueError('INVALID_FEATURE_CONTRACT')
    data=[]
    for row in out['rows']:
        if len(row)!=78 or not all(type(x) in (float,int) and math.isfinite(x) and 0<=x<=rf.MAX_FLOAT for x in row):raise ValueError('INVALID_FEATURE_ROW')
        if row[0]!=8080 or row[1]<=0 or row[2]<1 or row[3]<1 or row[34]!=row[55]:raise ValueError('INCONSISTENT_FEATURE_ROW')
        if row[4]+row[5]>0:
            # Keep the original meter output unchanged. E0 training and holdout
            # use integer division in this column, unlike the local meter.
            if names[51]!='Down/Up Ratio' or not float(row[2]).is_integer() or not float(row[3]).is_integer():
                raise ValueError('INVALID_PACKET_RATIO_CONTRACT')
            adjusted=list(row)
            adjusted[51]=int(row[3])//int(row[2])
            data.append(adjusted)
    report['experimental_contract']='E0_BANK_INTEGER_RATIO_V2'
    report['data_bearing_flows']=len(data)
    if not data:return report
    import pandas as pd
    t=time.perf_counter();frame=pd.DataFrame(data,columns=names,dtype='float64')
    pred=model.predict(frame);prob=model.predict_proba(frame)[:,1];ms=(time.perf_counter()-t)*1000
    if len(pred)!=len(data) or len(prob)!=len(data):raise ValueError('INVALID_MODEL_OUTPUT')
    scores=[]
    for label,value in zip(pred,prob):
        if label not in (0,1) or not math.isfinite(float(value)) or not 0<=float(value)<=1:raise ValueError('INVALID_MODEL_OUTPUT')
        scores.append({'label':'DDoS' if label==1 else 'BENIGN','score':float(value)})
    report.update(status='BANK_EXPERIMENT_SCORED',scored_flows=len(scores),scores=scores,batch_inference_ms=ms,scored_utc=pipe.utc(time.time()),batch_id=uuid.uuid4().hex)
    return report

def store(report):
    if report['status']!='BANK_EXPERIMENT_SCORED':return
    with closing(sqlite3.connect(STATE/'scores.sqlite3',timeout=5)) as db:
        with db:
            db.execute('CREATE TABLE IF NOT EXISTS batches (id TEXT PRIMARY KEY, created TEXT NOT NULL, payload TEXT NOT NULL)')
            db.execute('INSERT INTO batches VALUES (?,?,?)',(report['batch_id'],report['scored_utc'],json.dumps(report,allow_nan=False)))
            # Retain historical evidence. Limit reads in consumers, never prune here.

def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--allow-local-bank-experiment',action='store_true');ap.add_argument('--once',action='store_true');a=ap.parse_args()
    if not a.allow_local_bank_experiment:ap.error('Explicit local laboratory authorization required')
    STATE.mkdir(parents=True,exist_ok=True)
    with single_writer(STATE/'experiment.lock'):
        try:
            names=rf.feature_names();model=rf.load_model(rf.ROOT,names)
        except Exception as e:
            r=report_base('BLOCKED_MODEL');r['reason']=type(e).__name__;pipe.atomic_json(STATE/'latest.json',r);print(json.dumps(r),flush=True);return 1
        r=report_base();r['model_integrity']='VERIFIED_LOADED';pipe.atomic_json(STATE/'latest.json',r)
        print('RF E0: passive bank loopback experiment; no automatic alerts.',flush=True)
        try:
            while True:
                try:
                    captured=capture()
                    r=score_batch(captured,model,names)
                    r['capture_diagnostics']=captured['counts']
                    if r.get('scored_utc'):
                        from datetime import datetime
                        r['capture_end_to_score_s']=datetime.fromisoformat(r['scored_utc']).timestamp()-captured['ended_epoch']
                    store(r)
                except Exception as e:
                    r=report_base('BLOCKED_CAPTURE');r['model_integrity']='VERIFIED_LOADED';r['reason']=str(e) if type(e) is ValueError else type(e).__name__
                pipe.atomic_json(STATE/'latest.json',r)
                print(json.dumps({k:v for k,v in r.items() if k!='scores'},allow_nan=False),flush=True)
                if a.once:return int(r['status'].startswith('BLOCKED') or r['status']=='CAPTURE_QUALITY_BLOCKED')
                if r['status'].startswith('BLOCKED'):time.sleep(10)
        except KeyboardInterrupt:
            r=report_base('STOPPED');pipe.atomic_json(STATE/'latest.json',r);return 0
if __name__=='__main__':raise SystemExit(main())
