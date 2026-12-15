"""Synthetic metadata only; no networking, no packets transmitted."""
from dataclasses import replace
import csv
import pytest
from demo_lab.sensors import rf_bank_capture_v2 as c
from demo_lab.sensors import rf_bank_capture as old
from demo_lab.sensors import rf_network_features_v2 as n
from demo_lab.sensors import rf_network_features as orig
from test_rf_network_features import normal, frame, NAMES

KEY=(b'client',43000)
OTHER=(b'client2',43001)

def packets(key=KEY,offset=0):
    return [c.Packet(p.ts+offset,key,p.forward,p.payload,p.header,p.flags,p.window,p.seq,p.ack) for p in normal()]

def fill(m,key=KEY,offset=0):
    for p in packets(key,offset): m.add(p)

def result(m):
    out=m.finish()
    out.update(schema_version=1,capture_revision='04C.2',started_epoch=100.0,ended_epoch=160.0,frames_read=100,socket_packets=100,socket_drops=0)
    return out

@pytest.mark.parametrize('reverse',[False,True])
def test_oversize_identified_bidirectionally(reverse):
    a,b=b'\x0a\x00\x00\x02',b'\x0a\x00\x00\x03'
    f,l=frame(src=b if reverse else a,dst=a if reverse else b,sport=8080 if reverse else 43000,dport=43000 if reverse else 8080,payload=2000)
    with pytest.raises(c.OversizeTarget) as e: c.decode(f,l,b,1500,100)
    assert e.value.client==(a,43000) and e.value.ts==100


def test_oversize_unrelated_not_quarantined():
    f,l=frame(dport=443,payload=2000)
    assert c.decode(f,l,b'\x0a\x00\x00\x03',1500,100) is None


def test_malformed_remains_global_not_quarantine():
    f,l=frame(payload=2000)
    with pytest.raises(ValueError) as e: c.decode(f,40,b'\x0a\x00\x00\x03',1500,100)
    assert not isinstance(e.value,c.OversizeTarget)


def test_identical_feature_semantics():
    m=c.Meter(); fill(m)
    assert m.finish()['rows']==[old.candidate_features(normal())]


def test_quarantine_open_flow_preserves_other():
    m=c.Meter()
    for p in packets()[:3]: m.add(p)
    m.quarantine(c.OversizeTarget(KEY,250))
    for p in packets()[3:]: m.add(p)
    fill(m,OTHER,1000)
    o=m.finish(); assert not o['issues'] and len(o['rows'])==1
    assert o['counts']['quarantined_open_connections']==1 and o['counts']['quarantined_tuples']==1
    assert o['counts']['quarantined_target_packets']==5
    assert o['rows']==[old.candidate_features(normal())]


def test_late_quarantine_removes_previously_closed_row():
    m=c.Meter(); fill(m); fill(m,OTHER,1000)
    m.quarantine(c.OversizeTarget(KEY,2000))
    o=m.finish(); assert len(o['rows'])==1
    assert o['counts']['completed_FIN']==1 and o['counts']['quarantined_completed_rows']==1


def test_quarantine_before_opening_and_tuple_reuse():
    m=c.Meter(); m.quarantine(c.OversizeTarget(KEY,0)); fill(m,KEY,1000);fill(m,KEY,2000)
    assert not m.finish()['rows'] and m.counts['quarantined_target_packets']==16


def test_repeated_oversize_counted_not_double_quarantined():
    m=c.Meter();m.quarantine(c.OversizeTarget(KEY,1));m.quarantine(c.OversizeTarget(KEY,2))
    assert m.finish()['counts']['quarantined_tuples']==1 and m.counts['possible_offload_or_oversize']==2


def test_timestamp_regression_still_blocks():
    m=c.Meter();fill(m);m.quarantine(c.OversizeTarget(OTHER,0))
    o=m.finish(); assert not o['rows'] and o['issues']['timestamp_regression']==1


def test_partial_candidate_export_no_certification(tmp_path):
    m=c.Meter();m.quarantine(c.OversizeTarget(KEY,0));fill(m,OTHER,1000)
    r=n.report(tmp_path,NAMES,result(m))
    assert r['status']=='PARTIAL_CANDIDATE_FEATURES_EXTRACTED' and r['quarantined_tuples']==1
    assert r['candidate_feature_count']==78 and r['certified_features']==0
    assert not r['live_scoring_ready'] and not r['model_input_authorized']
    p=tmp_path/r['export']['file']; data=list(csv.reader(p.open()))
    assert data[0]==NAMES and len(data)==2 and len(data[1])==78
    assert 'client' not in p.read_text() and '43001' not in p.read_text()


def test_all_quarantined_no_export(tmp_path):
    m=c.Meter(); fill(m);m.quarantine(c.OversizeTarget(KEY,800))
    r=n.report(tmp_path,NAMES,result(m));assert r['status']=='NO_COMPLETE_CANDIDATE_FLOWS' and r['quarantined_tuples']==1 and r['export'] is None


@pytest.mark.parametrize('change',[{'socket_drops':1},{'issues':{'invalid_tcp_length':1}},{'socket_packets':None}])
def test_global_quality_blocks_even_clean_flow(tmp_path,change):
    m=c.Meter();fill(m);o=result(m);o.update(change)
    r=n.report(tmp_path,NAMES,o);assert r['status']=='CAPTURE_QUALITY_BLOCKED' and r['export'] is None


def test_inconsistent_quarantine_counts_rejected(tmp_path):
    m=c.Meter(); fill(m);o=result(m);o['counts']['quarantined_tuples']=1
    with pytest.raises(ValueError,match='quarantine'):n.report(tmp_path,NAMES,o)


def test_old_capture_schema_rejected(tmp_path):
    m=c.Meter();fill(m);o=result(m);del o['capture_revision']
    with pytest.raises(ValueError,match='schema'):n.report(tmp_path,NAMES,o)


def test_same_lock_and_scope():
    assert n.STATE==orig.STATE and n.SCOPE==orig.SCOPE
    assert n.CAPTURE_SCRIPT.name=='rf_bank_capture_v2.py'
    b={'BANK_NGINX_ID':'a'*64,'BANK_FRONT_IP':'10.0.0.3'}
    args=(b,'sha256:'+'b'*64,'resilix-rf-observe-'+'c'*32,60)
    assert n.capture_command(*args)==orig.capture_command(*args)

@pytest.mark.parametrize('fatal',[False,True])
def test_capture_loop_oversize_continues_but_malformed_stops(monkeypatch,fatal):
    # A fake socket supplies only synthetic headers in memory; no Docker/network.
    import json,struct
    first,first_len=frame(payload=2000)
    second,second_len=frame(payload=5)
    if fatal: first_len=40
    class FakeSocket:
        def __init__(self): self.calls=0
        def __enter__(self): return self
        def __exit__(self,*a): pass
        def bind(self,*a): pass
        def setsockopt(self,*a): pass
        def settimeout(self,*a): pass
        def recvmsg_into(self,buffers,*a):
            data,wire=[(first,first_len),(second,second_len)][self.calls]
            self.calls+=1
            buffers[0][:len(data)]=data
            return wire,[(c.socket.SOL_SOCKET,getattr(c.socket,'SO_TIMESTAMPNS',35),struct.pack('@ll',100+self.calls,0))],0,None
        def getsockopt(self,*a): return struct.pack('=II',self.calls,0)
    sock=FakeSocket()
    monkeypatch.setattr(c.socket,'AF_PACKET',17,raising=False)
    monkeypatch.setattr(c.socket,'MSG_TRUNC',32,raising=False)
    monkeypatch.setattr(c.socket,'MSG_CTRUNC',8,raising=False)
    monkeypatch.setattr(c.socket,'socket',lambda *a:sock)
    monkeypatch.setattr(c.subprocess,'check_output',lambda *a,**k:json.dumps([{'ifname':'eth0','mtu':1500,'addr_info':[{'local':'10.0.0.3'}]}]).encode())
    times=iter([0,1,2,61])
    monkeypatch.setattr(c.time,'monotonic',lambda:next(times))
    o=c.capture('10.0.0.3',60)
    assert sock.calls==(1 if fatal else 2)
    assert bool(o['issues'])==fatal
    if not fatal:
        assert o['counts']['quarantined_tuples']==1 and o['counts']['quarantined_target_packets']==1
    assert not o['rows']
