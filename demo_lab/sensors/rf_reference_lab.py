"""Offline reference comparison for the frozen RF. No sockets, packet transmission,
network configuration, retraining, or publication. Only single-flow Ethernet PCAPs.
"""
import argparse
import csv
import io
import ipaddress
import json
import math
from pathlib import Path
import re
import struct
import time
import sqlite3
from contextlib import closing
from demo_lab.sensors import rf_live as rf, rf_feature_validation as v, rf_bank_capture_v2 as cap, live_pipeline as pipe
from demo_lab.scripts.collection_guard import single_writer

STATE=rf.ROOT/'demo_lab/sensors/runtime/rf_reference_lab'
SCOPE='RF_OFFLINE_MATCHED_REFERENCE_EXPERIMENT_ONLY'
MAX_PCAP=8*1024*1024
MAX_FRAMES=10000


def frames(raw):
    if len(raw)<24: raise ValueError('short PCAP')
    magic=raw[:4]
    formats={b'\xd4\xc3\xb2\xa1':('<',1), b'\xa1\xb2\xc3\xd4':('>',1), b'\x4d\x3c\xb2\xa1':('<',1000), b'\xa1\xb2\x3c\x4d':('>',1000)}
    if magic not in formats: raise ValueError('classic PCAP only (not pcapng)')
    endian,scale=formats[magic]
    major,minor,_,_,snap,link=struct.unpack_from(endian+'HHIIII',raw,4)
    if (major,minor)!=(2,4) or link!=1 or snap<54: raise ValueError('Ethernet PCAP 2.4 required')
    pos=24; count=0; last=-1
    while pos<len(raw):
        if len(raw)-pos<16: raise ValueError('truncated PCAP record')
        sec,sub,n,wire=struct.unpack_from(endian+'IIII',raw,pos); pos+=16; count+=1
        if count>MAX_FRAMES or sub>=1_000_000*scale or n!=wire or n>snap or n<54 or pos+n>len(raw): raise ValueError('invalid or truncated frame')
        ts=sec*1_000_000+sub//scale
        if ts<last: raise ValueError('PCAP timestamp regression')
        last=ts; yield ts,raw[pos:pos+n]; pos+=n
    if not count: raise ValueError('empty PCAP')


def candidate(raw,bank):
    bank=ipaddress.IPv4Address(bank).packed
    meter=cap.Meter(); client=None; n=0
    for ts,frame in frames(raw):
        # Strict single-flow input; reject all unrelated packets or ambiguous boundaries.
        p=cap.decode(frame,len(frame),bank,1500,ts)
        if p is None: raise ValueError('unrelated or unsupported packet in single-flow trace')
        if client is None: client=p.client
        if p.client!=client: raise ValueError('more than one flow tuple')
        n+=1; meter.add(p)
    out=meter.finish()
    if out['issues'] or len(out['rows'])!=1 or out['counts'].get('unfinished_connections') or out['counts'].get('outside_observed_connection') or any(k not in {'target_packets','completed_FIN','completed_RST','unfinished_connections','quarantined_tuples'} for k in out['counts']):
        raise ValueError('one fully observed, unambiguous closed TCP flow required')
    row=[float(x) for x in out['rows'][0]]
    if int(row[2]+row[3])!=n: raise ValueError('packets outside the single completed flow')
    return row,{'Source IP':str(ipaddress.IPv4Address(client[0])),'Source Port':str(client[1]),'Destination IP':str(ipaddress.IPv4Address(bank)),'Destination Port':'8080','Protocol':'6'}


def reference(raw,names,identity):
    reader=csv.reader(io.StringIO(raw.decode('utf-8-sig'),newline=''),strict=True)
    header=next(reader,None)
    if not header or len(header)>150: raise ValueError('invalid reference header')
    # Preserve the original duplicate column separately, as in pandas E0.
    normalized=[]; seen=set()
    for h in header:
        h=h.strip()
        if h in seen:
            if h=='Fwd Header Length' and h+'.1' not in seen: h+='.1'
            else: raise ValueError('ambiguous reference columns')
        normalized.append(h);seen.add(h)
    data=list(reader)
    if len(data)!=1 or len(data[0])!=len(header): raise ValueError('reference must contain exactly one complete flow')
    row=dict(zip(normalized,data[0]))
    for k,value in identity.items():
        actual=row.get(k,'').strip()
        if k in ('Source Port','Destination Port','Protocol'):
            try: matches=float(actual)==int(value)
            except ValueError: matches=False
        else: matches=actual==value
        if not matches: raise ValueError('reference tuple or direction mismatch: '+k)
    if any(k not in row for k in names): raise ValueError('reference missing exact E0 columns; do not synthesize missing features')
    # Reuse the original schema check, not the candidate definitions for reference.
    buf=io.StringIO(newline=''); w=csv.writer(buf);w.writerow(names);w.writerow([row[k] for k in names])
    return v.read_csv(buf.getvalue().encode(),names)[0]


def checksum(data):
    if len(data)%2: data+=b'\0'
    s=sum(struct.unpack('!'+str(len(data)//2)+'H',data))
    while s>>16: s=(s&65535)+(s>>16)
    return (~s)&65535


def synthetic_trace():
    # Entirely fictional offline trace, documentation IPs and inert fixed bytes.
    a=bytes([192,0,2,1]); b=bytes([192,0,2,2]); c=40001
    records=[(True,2,100,0,b''),(False,18,500,101,b''),(True,16,101,501,b''),
             (True,24,101,501,b'lab-fixture'),(False,16,501,112,b''),
             (False,24,501,112,b'lab-response'),(True,16,112,513,b''),
             (True,17,112,513,b''),(False,17,513,113,b''),(True,16,113,514,b'')]
    out=bytearray(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
    for i,(f,flags,seq,ack,payload) in enumerate(records):
        src,dst=(a,b) if f else (b,a); sport,dport=(c,8080) if f else (8080,c)
        tcp=struct.pack('!HHIIBBHHH',sport,dport,seq,ack,80,flags,4096,0,0)+payload
        check=checksum(src+dst+struct.pack('!BBH',0,6,len(tcp))+tcp)
        tcp=tcp[:16]+struct.pack('!H',check)+tcp[18:]
        ip=struct.pack('!BBHHHBBH4s4s',69,0,20+len(tcp),i,0,64,6,0,src,dst)
        ip=ip[:10]+struct.pack('!H',checksum(ip))+ip[12:]
        ethernet=(b'\x02\0\0\0\0\x02\x02\0\0\0\0\x01' if f else b'\x02\0\0\0\0\x01\x02\0\0\0\0\x02')+b'\x08\x00'
        frame=ethernet+ip+tcp; out.extend(struct.pack('<IIII',1700000000,i*10000,len(frame),len(frame)));out.extend(frame)
    return bytes(out)


def capture_summary(path):
    try:
        report=json.loads(rf.bounded_read(path)); counts=report['capture']['counts']; n=counts['target_packets'];q=counts.get('quarantined_target_packets',0)
        if type(n) is not int or type(q) is not int or not 0<=q<=n: raise ValueError('invalid counts')
        return {'generated_utc':report['generated_utc'],'status':report['status'],'target_packets':n,'quarantined_target_packets':q,'quarantine_fraction':q/n if n else None,'qualified_live_capture_point':False}
    except (OSError,ValueError,KeyError,TypeError): return {'status':'NO_USABLE_CAPTURE_REPORT','qualified_live_capture_point':False}


def compare_run(raw,bank,names,refraw=None):
    row,identity=candidate(raw,bank)
    check=v.row_audit(row,names)
    if not check['internal_consistency']: raise ValueError('candidate internal checks failed')
    result={'pcap_sha256':rf.digest(raw),'feature_count':len(row),'data_bearing':check['data_bearing'],'internal_consistency':True,'status':'WAITING_INDEPENDENT_REFERENCE','comparison':None,'candidate':dict(zip(names,row))}
    if refraw is not None:
        ref=reference(refraw,names,identity); comp=v.compare([row],[ref],names)[0]
        result.update(status='REFERENCE_MATCHED' if not comp['mismatching_features'] else 'REFERENCE_DIFFERENCES',comparison=comp,reference_sha256=rf.digest(refraw))
    return result,row


def score(conn,model,names,row,report):
    import pandas as pd
    if report['status']!='REFERENCE_MATCHED' or not report['comparison']['eligible']: return 0
    key=(rf.MODEL_SHA,report['pcap_sha256'],report['reference_sha256'])
    conn.execute('CREATE TABLE IF NOT EXISTS scores (model TEXT, pcap TEXT, reference TEXT, result TEXT, PRIMARY KEY(model,pcap,reference))')
    if conn.execute('SELECT 1 FROM scores WHERE model=? AND pcap=? AND reference=?',key).fetchone(): return 0
    start=time.perf_counter(); x=pd.DataFrame([row],columns=names); label=model.predict(x)[0]; value=float(model.predict_proba(x)[0,1]);ms=(time.perf_counter()-start)*1000
    if label not in (0,1) or not math.isfinite(value) or not 0<=value<=1: raise ValueError('invalid model output')
    result={'scope':SCOPE,'origin':report['origin'],'predicted_label':'DDoS' if label==1 else 'BENIGN','conditional_rf_score':value,'inference_ms':ms,'model_sha256':key[0],'pcap_sha256':key[1],'reference_sha256':key[2],'reference_version':report['reference_version'],'scored_utc':pipe.utc(time.time()),'live_scoring_ready':False}
    with conn: conn.execute('INSERT INTO scores VALUES (?,?,?,?)',(*key,json.dumps(result,allow_nan=False)))
    report['score']=result; return 1


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--pcap',type=Path);p.add_argument('--bank-ip');p.add_argument('--authorized-lab-trace',action='store_true');p.add_argument('--reference',type=Path);p.add_argument('--reference-version');p.add_argument('--reference-pcap-sha');p.add_argument('--allow-reference-experiment',action='store_true');a=p.parse_args()
    if a.pcap and not (a.bank_ip and a.authorized_lab_trace): p.error('explicit isolated lab trace authorization and bank IPv4 required')
    if a.reference and not (a.reference_version and a.reference_pcap_sha): p.error('reference version and source PCAP SHA required')
    if a.allow_reference_experiment and not a.reference:p.error('independent reference required')
    STATE.mkdir(parents=True,exist_ok=True)
    with single_writer(STATE/'rf_reference_lab.lock'):
        report={'scope':SCOPE,'generated_utc':pipe.utc(time.time()),'live_scoring_ready':False,'certified_features':0,'training_equivalence':'NOT_ESTABLISHED','status':'BLOCKED','origin':'AUTHORIZED_OFFLINE_LAB_TRACE' if a.pcap else 'SYNTHETIC_FIXTURE_NOT_BANK_TRAFFIC','new_scores':0,'capture_assessment':capture_summary(rf.ROOT/'demo_lab/sensors/runtime/rf_network_features/latest.json')}
        try:
            names=rf.feature_names();raw=rf.bounded_read(a.pcap,MAX_PCAP) if a.pcap else synthetic_trace()
            if not a.pcap:
                fixture=STATE/'synthetic_single_flow.pcap'
                if fixture.exists() and fixture.read_bytes()!=raw: raise ValueError('existing fixture differs')
                if not fixture.exists(): fixture.write_bytes(raw)
            if a.reference and rf.digest(raw)!=a.reference_pcap_sha.lower():raise ValueError('reference source PCAP hash mismatch')
            refraw=rf.bounded_read(a.reference,2*1024*1024) if a.reference else None
            result,row=compare_run(raw,a.bank_ip if a.pcap else '192.0.2.2',names,refraw);report.update(result)
            report['reference_version']=a.reference_version
            report['reference_provenance']='OPERATOR_ATTESTED_NOT_INDEPENDENTLY_VERIFIED' if a.reference else 'NOT_SUPPLIED'
            if rf.digest(rf.bounded_read(rf.ROOT/'models/random_forest.joblib'))!=rf.MODEL_SHA:raise ValueError('frozen model hash mismatch')
            report['model_integrity']='HASH_VERIFIED'
            if a.allow_reference_experiment and report['status']=='REFERENCE_MATCHED' and report['comparison']['eligible']:
                model=rf.load_model(rf.ROOT,names);report['model_integrity']='VERIFIED_LOADED'
                with closing(sqlite3.connect(STATE/'scores.sqlite3',timeout=10)) as conn:report['new_scores']=score(conn,model,names,row,report)
                report['status']='OFFLINE_REFERENCE_EXPERIMENT'
        except (OSError,ValueError,TypeError,KeyError,OverflowError,RuntimeError,ImportError,Warning,csv.Error,sqlite3.Error) as e:
            report.update(status='BLOCKED',reason=str(e) if type(e) is ValueError else type(e).__name__)
        pipe.atomic_json(STATE/'latest.json',report)
        print(json.dumps({k:val for k,val in report.items() if k!='candidate'},ensure_ascii=False,allow_nan=False));return int(report['status']=='BLOCKED')

if __name__=='__main__':raise SystemExit(main())
