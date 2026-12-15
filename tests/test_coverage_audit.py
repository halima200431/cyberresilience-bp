from collections import Counter
from pathlib import Path
from demo_lab.sensors import coverage_audit as c
from demo_lab.sensors import live_pipeline as lp
import pytest


def entry(records=None, **kw):
    return dict(lo=0,hi=900,read_started=1000,read_finished=1001,generation='a',usable=True,records=records or {},**kw)


def rec(t=100,d='a'): return {'time':t,'digest':d}


def next_entry(records=None, **kw):
    x=entry(records); x.update(read_started=1030,read_finished=1031); x.update(kw); return x


@pytest.mark.parametrize('old,new,status',[
    (None,next_entry(),'NO_BASELINE'),
    (entry(),next_entry(),'OBSERVED_OVERLAP_STABLE'),
    (entry({'x':rec()}),next_entry(),'DISCONTINUITY'),
    (entry({'x':rec()}),next_entry({'x':rec(d='b')}),'DISCONTINUITY'),
    (entry(),next_entry({'x':rec()}),'LATE_ADDITIONS'),
    (entry(),next_entry(generation='b'),'GENERATION_CHANGED'),
    (entry(),next_entry(read_started=1400),'POLL_GAP'),
    (entry(),next_entry(usable=False),'NO_BASELINE'),
    (entry({'x':rec(10)}),next_entry(lo=30),'OBSERVED_OVERLAP_STABLE'),
])
def test_compare(old,new,status): assert c.compare(old,new)['state']==status


@pytest.mark.parametrize('raw,stored,usable,continuity,expected',[
    ({},{},True,'OBSERVED_OVERLAP_STABLE','ZERO_IN_RECONCILED_SNAPSHOT'),
    ({'x':rec()},{'x':rec()},True,'OBSERVED_OVERLAP_STABLE','OBSERVED_RECORDS_RECONCILED'),
    ({'x':rec()},{},True,'OBSERVED_OVERLAP_STABLE','SNAPSHOT_MISMATCH'),
    ({},{'x':rec()},True,'OBSERVED_OVERLAP_STABLE','SNAPSHOT_MISMATCH'),
    ({'x':rec()},{'x':rec(d='b')},True,'OBSERVED_OVERLAP_STABLE','SNAPSHOT_MISMATCH'),
    ({},{},False,'OBSERVED_OVERLAP_STABLE','SOURCE_READ_UNRELIABLE'),
    ({},{},True,'NO_BASELINE','AWAITING_STABLE_OVERLAP'),
])
def test_reconcile(raw,stored,usable,continuity,expected):
    r=c.reconcile_window(90,120,raw,stored,usable,{'state':continuity,'overlap_start':0,'overlap_end':900})
    assert r['state']==expected and r['zero_authorized_for_model'] is False and r['coverage_verified'] is False


def test_signature_ignores_index_time():
    assert c.signature({'index_time':1,'fields':{}})==c.signature({'index_time':2,'fields':{}})
    assert c.signature({'index_time':1,'fields':{}})!=c.signature({'index_time':1,'fields':{'x':1}})


def test_native_normalization(monkeypatch):
    t=1797286620
    item=c.native.pack('tstat','flow_observation',t,{'flow_kind':'tcp_complete.csv','src_ip':'10.0.0.1','dest_ip':'10.0.0.2','dest_port':80,'quality':'NATIVE_FLOW_PARTIAL','time_basis':'flow_end'},['test'])
    monkeypatch.setattr(c.native,'snapshot',lambda *a:iter([item]))
    rows,issues,count=c.native_rows('tstat',t,t+30)
    normalized=lp.normalize({'sourcetype':item['sourcetype'],'_raw':lp.canonical(item['event']),'event_epoch':t,'index_epoch':t+1})
    assert rows[item['event']['observation_id']]['digest']==c.signature(normalized)
    assert count==1 and not issues


def test_collect_zero_is_diagnostic(tmp_path,monkeypatch):
    t=1797287100; db=tmp_path/'obs.db'; con=lp.open_store(db)
    snap=lp.snapshot(con,t,{}); con.close(); p=tmp_path/'snap.json'; lp.atomic_json(p,snap)
    health={'generation':'a','started_utc':'x','restarts':0,'running':True}
    monkeypatch.setattr(c,'inspect_sensor',lambda s:health)
    monkeypatch.setattr(c,'native_rows',lambda *args:({}, {}, 0))
    r,old=c.collect({},p,db,lambda:t)
    assert r['window_count']==30 and r['authorized_zero_count']==0 and r['window_summary_mismatches']==0
    r,_=c.collect(old,p,db,lambda:t+30)
    assert r['source_window_states']=={'ZERO_IN_RECONCILED_SNAPSHOT':120}
    assert r['model_ready_windows']==0 and all(w['v81_model_input'] is None for w in r['windows'])
    assert all(v is None for v in r['windows'][0]['observed_features'].values())


def test_collect_read_error(tmp_path,monkeypatch):
    t=1797287100; db=tmp_path/'obs.db'; con=lp.open_store(db); snap=lp.snapshot(con,t,{}); con.close(); p=tmp_path/'snap.json'; lp.atomic_json(p,snap)
    monkeypatch.setattr(c,'inspect_sensor',lambda s: {'generation':'a','running':True})
    def fail(*args): raise OSError('unavailable')
    monkeypatch.setattr(c,'native_rows',fail)
    r,_=c.collect({},p,db,lambda:t)
    assert r['source_window_states']=={'SOURCE_READ_UNRELIABLE':120}
    assert r['authorized_zero_count']==0


def test_new_window_not_in_overlap():
    r=c.reconcile_window(900,930,{},{},True,{'state':'OBSERVED_OVERLAP_STABLE','overlap_start':0,'overlap_end':900})
    assert r['state']=='AWAITING_STABLE_OVERLAP'
