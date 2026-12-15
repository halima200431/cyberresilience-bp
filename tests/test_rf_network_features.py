import csv
import hashlib
import json
import math
import struct
from dataclasses import replace
from pathlib import Path
import pytest
from demo_lab.sensors import rf_bank_capture as c
from demo_lab.sensors import rf_network_features as n
from demo_lab.sensors import rf_live as rf

NAMES=rf.feature_names()

def packet(ts,fwd,flags,seq,ack=0,payload=0,header=20,window=4000):
    return c.Packet(ts,(b'client',43000),fwd,payload,header,flags,window,seq,ack)


def normal():
    return [packet(0,True,c.SYN,10,header=24),packet(100,False,c.SYN|c.ACK,20,11,window=3000),
            packet(200,True,c.ACK,11,21),packet(300,True,c.ACK|c.PSH,11,21,100),
            packet(400,False,c.ACK|c.PSH,21,111,200),packet(500,True,c.FIN|c.ACK,111,221),
            packet(600,False,c.FIN|c.ACK,221,112),packet(700,True,c.ACK,112,222)]


def out(rows):
    return {'schema_version':1,'rows':rows,'counts':{'completed_FIN':len(rows)},'issues':{},'frames_read':8,
            'started_epoch':100.0,'ended_epoch':160.0,'socket_packets':8,'socket_drops':0}


def frame(src=b'\x0a\x00\x00\x02',dst=b'\x0a\x00\x00\x03',sport=43000,dport=8080,payload=100,frag=0,thl=20):
    # Synthetic headers in memory, never transmitted.
    eth=bytes(12)+b'\x08\x00'; ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+thl+payload,0,frag,64,6,0,src,dst)
    tcp=struct.pack('!HHIIBBHHH',sport,dport,11,21,(thl//4)<<4,c.ACK|c.PSH,4000,0,0)+bytes(thl-20)
    return eth+ip+tcp,14+20+thl+payload


def test_all_78_names_and_values():
    v=dict(zip(NAMES,c.candidate_features(normal()),strict=True))
    assert len(v)==78
    assert v['Destination Port']==8080 and v['Flow Duration']==700
    assert v['Total Fwd Packets']==5 and v['Total Backward Packets']==3
    assert v['Total Length of Fwd Packets']==100 and v['Total Length of Bwd Packets']==200
    assert v['Fwd Packet Length Max']==100 and v['Fwd Packet Length Min']==0
    assert v['Fwd Packet Length Mean']==20 and v['Fwd Packet Length Std']==pytest.approx(math.sqrt(2000))
    assert v['Bwd Packet Length Mean']==pytest.approx(200/3)
    assert v['Flow Bytes/s']==pytest.approx(300/0.0007)
    assert v['Flow Packets/s']==pytest.approx(8/0.0007)
    assert v['Flow IAT Mean']==100 and v['Flow IAT Std']==0
    assert v['Fwd IAT Total']==700 and v['Bwd IAT Total']==500
    assert v['Fwd Header Length']==104==v['Fwd Header Length.1']
    assert v['Bwd Header Length']==60
    assert v['FIN Flag Count']==2 and v['SYN Flag Count']==2 and v['ACK Flag Count']==7
    assert v['Fwd PSH Flags']==v['Bwd PSH Flags']==1
    assert v['Down/Up Ratio']==0.6 and v['Average Packet Size']==37.5
    assert v['Init_Win_bytes_forward']==4000 and v['Init_Win_bytes_backward']==3000
    assert v['act_data_pkt_fwd']==1 and v['min_seg_size_forward']==20
    assert v['Active Mean']==700 and v['Idle Mean']==0


def test_meter_accepts_observed_handshake_and_fin_ack():
    m=c.Meter()
    for p in normal(): m.add(p)
    o=m.finish(); assert o['counts']['completed_FIN']==1 and len(o['rows'])==1 and not o['issues']


def test_boundary_connection_not_exported():
    m=c.Meter()
    for p in normal()[1:]: m.add(p)
    assert not m.finish()['rows']


def test_unfinished_connection_not_exported():
    m=c.Meter()
    for p in normal()[:-1]: m.add(p)
    o=m.finish(); assert not o['rows'] and o['counts']['unfinished_connections']==1


def test_missing_handshake_not_exported():
    m=c.Meter()
    for p in normal()[:1]+normal()[2:]: m.add(p)
    assert not m.finish()['rows']


def test_rst_after_handshake():
    m=c.Meter()
    for p in normal()[:3]+[packet(250,False,c.RST|c.ACK,21,11)]:m.add(p)
    assert m.finish()['counts']['completed_RST']==1


def test_rst_before_handshake_not_exported():
    m=c.Meter(); m.add(normal()[0]); m.add(packet(100,False,c.RST|c.ACK,20,11))
    assert not m.finish()['rows']


def test_time_regression_blocks_capture():
    m=c.Meter();m.add(normal()[1]);m.add(normal()[0]);o=m.finish()
    assert o['issues']['timestamp_regression']==1 and not o['rows']


def test_duplicate_syn_is_retransmission():
    m=c.Meter()
    for p in [normal()[0],replace(normal()[0],ts=20)]+normal()[1:]:m.add(p)
    assert m.finish()['rows'][0][2]==6


def test_duration_limit():
    m=c.Meter()
    for p in normal()[:-1]+[replace(normal()[-1],ts=c.MAX_FLOW_US+1)]:m.add(p)
    assert not m.finish()['rows']
    assert m.finish()['counts']['timeout_rejected']==1


def test_zero_duration_rejected():
    with pytest.raises(ValueError):c.candidate_features([replace(p,ts=0) for p in normal()])


def test_bulk_and_idle_subflows():
    ps=normal()[:3]+[packet(300+i*100,True,c.ACK,11+i*100,21,100) for i in range(4)]+[packet(6_000_700,False,c.ACK,21,411,10)]
    row=dict(zip(NAMES,c.candidate_features(ps)))
    assert row['Fwd Avg Bytes/Bulk']==400 and row['Fwd Avg Packets/Bulk']==4
    assert row['Fwd Avg Bulk Rate']==pytest.approx(400/0.0003)
    assert row['Subflow Fwd Packets']==3 and row['Idle Max']==6_000_100


def test_decode_only_header_required():
    f,l=frame();p=c.decode(f,l,b'\x0a\x00\x00\x03',1500,100)
    assert p.forward and p.payload==100 and p.header==20 and p.flags==c.ACK|c.PSH


def test_decode_reverse_direction():
    f,l=frame(src=b'\x0a\x00\x00\x03',dst=b'\x0a\x00\x00\x02',sport=8080,dport=43000,thl=24)
    p=c.decode(f,l,b'\x0a\x00\x00\x03',1500,100);assert not p.forward and p.header==24


def test_decode_unrelated_port_ignored():
    f,l=frame(dport=443);assert c.decode(f,l,b'\x0a\x00\x00\x03',1500,100) is None


def test_decode_unrelated_ip_ignored():
    f,l=frame();assert c.decode(f,l,b'\x0a\x00\x00\x04',1500,100) is None


@pytest.mark.parametrize('kwargs,wire,reason', [({'frag':0x2000},None,'fragmented_bank_tcp'),({},40,'invalid_tcp_length'),({'payload':2000},None,'possible_offload_or_oversize')])
def test_bad_capture_header(kwargs,wire,reason):
    f,l=frame(**kwargs)
    with pytest.raises(ValueError,match=reason):c.decode(f,l if wire is None else wire,b'\x0a\x00\x00\x03',1500,100)


def test_command_scope():
    cmd=n.capture_command({'BANK_NGINX_ID':'a'*64,'BANK_FRONT_IP':'10.0.0.3'},'sha256:'+'b'*64,'resilix-rf-observe-'+'c'*32,60)
    assert '--network=container:'+'a'*64 in cmd and '--pull=never' in cmd and '--read-only' in cmd
    assert '--cap-drop=ALL' in cmd and '--cap-add=NET_RAW' in cmd and '--privileged' not in cmd
    assert '-v' not in cmd and '--network=host' not in cmd


def test_unverified_binding_rejected(monkeypatch,tmp_path):
    monkeypatch.setattr(n.lab,'STATE',tmp_path/'absent')
    monkeypatch.setattr(n.lab,'bank_binding',lambda:{'BANK_NGINX_ID':'a'*64,'BANK_FRONT_IP':'10.0.0.3'})
    with pytest.raises(ValueError,match='binding'):n.verified_binding()


def test_export_candidates_never_certifies(tmp_path):
    r=n.report(tmp_path,NAMES,out([c.candidate_features(normal())]));assert r['status']=='CANDIDATE_FEATURES_EXTRACTED'
    assert r['candidate_feature_count']==78 and r['certified_features']==0 and not r['model_input_authorized'] and not r['live_scoring_ready']
    p=tmp_path/r['export']['file'];assert p.name.endswith('.candidate.csv')
    with p.open() as f: rows=list(csv.reader(f))
    assert rows[0]==NAMES and len(rows[1])==78
    assert hashlib.sha256(p.read_bytes()).hexdigest()==r['export']['sha256']
    assert 'client' not in p.read_text()


@pytest.mark.parametrize('key,value',[('socket_drops',1),('socket_drops',None),('issues',{'possible_offload_or_oversize':1}),('socket_packets',None)])
def test_quality_failure_no_export(tmp_path,key,value):
    o=out([c.candidate_features(normal())]);o[key]=value;r=n.report(tmp_path,NAMES,o)
    assert r['status']=='CAPTURE_QUALITY_BLOCKED' and r['export'] is None and not list(tmp_path.iterdir())


def test_empty_is_not_zero_flow_model_input(tmp_path):
    r=n.report(tmp_path,NAMES,out([]));assert r['status']=='NO_COMPLETE_CANDIDATE_FLOWS' and r['candidate_feature_count']==0


def test_bad_vector_rejected(tmp_path):
    with pytest.raises(ValueError):n.report(tmp_path,NAMES,out([[1]*77]))


def test_storage_limit(tmp_path,monkeypatch):
    monkeypatch.setattr(n,'MAX_EXPORTS',0)
    with pytest.raises(ValueError,match='storage limit'):n.report(tmp_path,NAMES,out([c.candidate_features(normal())]))
