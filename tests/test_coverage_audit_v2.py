from collections import Counter
from datetime import datetime, timezone
import copy
import pytest
from demo_lab.sensors import coverage_audit_v2 as c
from demo_lab.sensors import live_pipeline as lp

START='2026-12-14T16:47:21.862718353Z'
RUN='run-20261214T164722Z'
OLD='run-20261214T162601Z'
T=int(datetime(2026,12,14,22,30,tzinfo=timezone.utc).timestamp())
HEADER='#00#c_ip:1 s_ip:2 s_port:3 first:4 last:5\n'

def flow(t): return f'172.23.0.1 172.23.0.2 8080 {(t-1)*1000} {t*1000}\n'

def setup(runtime):
    root=runtime/'tstat'; active=root/RUN/'session.out'; old=root/OLD/'session.out'
    active.mkdir(parents=True); old.mkdir(parents=True)
    for f in c.native.NATIVE:
        (active/f).write_text(HEADER+(flow(T) if f=='log_tcp_complete' else ''))
        (old/f).write_text('')
    return active,old

def test_tstat_archives_separate(tmp_path):
    active,old=setup(tmp_path)
    (old/'log_tcp_complete').write_text(HEADER+flow(T-3600)+'partial')
    before={p:p.read_bytes() for p in tmp_path.rglob('log_*')}
    rows,issues,count,diag=c.native_rows('tstat',T-60,T+30,{'started_utc':START},tmp_path)
    assert len(rows)==count==1 and not issues
    assert diag['active_run']==RUN and diag['archived_read_issues']=={'partial_line':1,'no_header':2}
    assert diag['archived_parsed_records']==1
    assert before=={p:p.read_bytes() for p in before}

@pytest.mark.parametrize('bad',['partial','missing_header','missing_file'])
def test_active_errors_block(tmp_path,bad):
    active,_=setup(tmp_path); p=active/'log_tcp_complete'
    if bad=='partial': p.write_text(HEADER+flow(T)+'partial')
    elif bad=='missing_header': p.write_text(flow(T))
    else: p.unlink()
    _,issues,_,_=c.native_rows('tstat',T-60,T+30,{'started_utc':START},tmp_path)
    assert issues

@pytest.mark.parametrize('extra',['run-20261214T164730Z','run-20261214T180000Z','unknown'])
def test_ambiguous_session_blocks(tmp_path,extra):
    setup(tmp_path); (tmp_path/'tstat'/extra).mkdir()
    with pytest.raises(ValueError): c.active_tstat_run(tmp_path,START)

def test_missing_session(tmp_path):
    setup(tmp_path)
    with pytest.raises(ValueError): c.active_tstat_run(tmp_path,'2026-12-14T22:30:00Z')

def test_archive_record_in_horizon(tmp_path):
    _,old=setup(tmp_path); (old/'log_tcp_complete').write_text(HEADER+flow(T))
    _,issues,_,_=c.native_rows('tstat',T-60,T+30,{'started_utc':START},tmp_path)
    assert issues['archive_record_in_audit_horizon']==1

def test_cross_generation_horizon(tmp_path):
    setup(tmp_path)
    _,issues,_,_=c.native_rows('tstat',T-86400,T+30,{'started_utc':START},tmp_path)
    assert issues['window_horizon_precedes_active_run']==1

def item():
    return c.native.suricata({'event_type':'stats','timestamp':T,'stats':{'decoder':{'pkts':10}}})

def test_suricata_identical(monkeypatch,tmp_path):
    e=item(); monkeypatch.setattr(c.native,'snapshot',lambda *a:iter([e,copy.deepcopy(e)]))
    rows,issues,count,d=c.native_rows('suricata',T-60,T+30,{},tmp_path)
    assert len(rows)==1 and not issues and count==2 and d['identical_duplicates_collapsed']==1

def test_suricata_conflicting(monkeypatch,tmp_path):
    e=item(); other=copy.deepcopy(e); other['event']['decoder_pkts']=11
    monkeypatch.setattr(c.native,'snapshot',lambda *a:iter([e,other]))
    rows,issues,count,d=c.native_rows('suricata',T-60,T+30,{},tmp_path)
    assert len(rows)==1 and issues['conflicting_native_identity']==1 and d['conflicting_duplicates']==1

def test_other_duplicate_not_ignored(monkeypatch,tmp_path):
    e=c.native.wazuh({'timestamp':T,'rule':{'description':'test','level':1}})
    monkeypatch.setattr(c.native,'snapshot',lambda *a:iter([e,e]))
    _,issues,_,_=c.native_rows('wazuh',T-60,T+30,{},tmp_path)
    assert issues['duplicate_native_identity']==1

def test_suricata_invalid_still_blocks(monkeypatch,tmp_path):
    def snap(runtime,source,issues):
        issues['partial_line']+=1; yield item()
    monkeypatch.setattr(c.native,'snapshot',snap)
    _,issues,_,_=c.native_rows('suricata',T-60,T+30,{},tmp_path)
    assert issues['partial_line']==1

def test_collect_still_no_authorized_zero(tmp_path,monkeypatch):
    db=tmp_path/'obs.db'; con=lp.open_store(db); snap=lp.snapshot(con,T,{}); con.close()
    p=tmp_path/'snap.json'; lp.atomic_json(p,snap)
    health={'generation':'a','started_utc':START,'restarts':0,'running':True}
    monkeypatch.setattr(c,'inspect_sensor',lambda s:health)
    monkeypatch.setattr(c,'native_rows',lambda *args:({}, {}, 0, {'identical_duplicates_collapsed':0}))
    r,old=c.collect({},p,db,lambda:T)
    r,_=c.collect(old,p,db,lambda:T+30)
    assert r['source_window_states']=={'ZERO_IN_RECONCILED_SNAPSHOT':120}
    assert r['audit_revision']=='04B.2' and not r['authorized_zero_count'] and not r['model_ready_windows']
    assert all(w['v81_model_input'] is None for w in r['windows'])

def test_delivery_does_not_certify_silence():
    def record(n,missing=0,conflict=0):
        return {'sources':{'wazuh':dict(native_count=n,not_in_sqlite=missing,
                not_in_native_snapshot=0,payload_conflicts=conflict,state='SNAPSHOT_MISMATCH')}}
    measure=lambda *rows:c.delivery_evidence(rows,'wazuh')
    assert measure(record(None))['native_records'] is None
    assert measure(record(0))['matched_fraction'] is None
    assert measure(record(4,1,1))['matched_fraction']==.5
    assert measure(record(4))['production_complete'] is None

def test_container_change_blocks(tmp_path,monkeypatch):
    db=tmp_path/'obs.db'; con=lp.open_store(db); snap=lp.snapshot(con,T,{}); con.close()
    p=tmp_path/'snap.json'; lp.atomic_json(p,snap)
    calls=iter(range(8)); monkeypatch.setattr(c,'inspect_sensor',lambda s:{'generation':str(next(calls)),'running':True})
    monkeypatch.setattr(c,'native_rows',lambda *args:({}, {}, 0, {}))
    r,_=c.collect({},p,db,lambda:T)
    assert r['source_window_states']=={'SOURCE_READ_UNRELIABLE':120}

def test_large_archive_index_resumes_and_reuses_metadata(tmp_path):
    _,old=setup(tmp_path)
    (old/'log_tcp_complete').write_text(HEADER+flow(T-3600)*26000)
    (old/'log_tcp_nocomplete').write_text(HEADER+flow(T-3600)*26000)
    health={'started_utc':START}
    rows,issues,_,first=c.native_rows('tstat',T-60,T+30,health,tmp_path)
    assert len(rows)==1 and issues['archive_scan_limit'] and issues['archive_unverified']
    for _ in range(8):
        rows,issues,_,current=c.native_rows('tstat',T-60,T+30,health,tmp_path)
        if not issues:
            break
    assert len(rows)==1 and not issues
    assert current['archive_index_state']=='LOADED'
    _,issues,_,warm=c.native_rows('tstat',T-60,T+30,health,tmp_path)
    assert not issues and warm['archive_metadata_reused']==3
    assert warm['archived_parsed_records']==0 and warm['archives_reread']==0


@pytest.mark.parametrize('operation',['rewrite','replace'])
def test_invalidate_archive_even_if_mtime_restored(tmp_path,operation):
    import os
    _,old=setup(tmp_path)
    p=old/'log_tcp_complete'
    p.write_text(HEADER+flow(T-3600))
    health={'started_utc':START}
    assert not c.native_rows('tstat',T-60,T+30,health,tmp_path)[1]
    st=p.stat()
    if operation=='rewrite':
        p.write_text(HEADER+flow(T))
    else:
        replacement=p.with_suffix('.tmp')
        replacement.write_text(HEADER+flow(T))
        replacement.replace(p)
    os.utime(p,ns=(st.st_atime_ns,st.st_mtime_ns))
    _,issues,_,diagnostic=c.native_rows('tstat',T-60,T+30,health,tmp_path)
    assert issues['archive_record_in_audit_horizon']==1
    assert diagnostic['archives_modified']==1


@pytest.mark.parametrize('corruption',['syntax','checksum','provenance'])
def test_archive_index_invalidated_and_rebuilt(tmp_path,corruption):
    import json
    _,old=setup(tmp_path)
    (old/'log_tcp_complete').write_text(HEADER+flow(T))
    health={'started_utc':START}
    c.native_rows('tstat',T-60,T+30,health,tmp_path)
    index=tmp_path/'coverage_audit/tstat_archive_index.json'
    if corruption=='syntax':
        index.write_text('{')
    else:
        envelope=json.loads(index.read_bytes())
        envelope['payload']['provenance'][1]='different-root'
        if corruption=='provenance':
            envelope['sha256']=lp.snapshot_digest(envelope['payload'])
        index.write_text(json.dumps(envelope))
    _,issues,_,diag=c.native_rows('tstat',T-60,T+30,health,tmp_path)
    assert diag['archive_index_state']=='INVALID' and diag['archives_reread']==3
    assert issues['archive_record_in_audit_horizon']==1


def test_active_limits_keep_partial_diagnostics(tmp_path,monkeypatch):
    active,_=setup(tmp_path)
    p=active/'log_tcp_complete'
    p.write_text(HEADER+flow(T)+flow(T+1))
    monkeypatch.setattr(c,'MAX_RECORDS',1)
    _,issues,count,diag=c.native_rows('tstat',T-60,T+30,{'started_utc':START},tmp_path)
    assert issues['active_record_limit']==1 and count==1 and diag['active_parsed_records']==1
    assert diag['active_files']==3 and 'archive_read_ms' in diag
    monkeypatch.setattr(c.native,'MAX_FILE',24)
    _,issues,_,diag=c.native_rows('tstat',T-60,T+30,{'started_utc':START},tmp_path)
    assert issues['active_read_limit']==3 and diag['active_files']==3


def test_archive_missing_header_is_unverified(tmp_path):
    _,old=setup(tmp_path)
    (old/'log_tcp_complete').write_text(flow(T))
    _,issues,_,diag=c.native_rows('tstat',T-60,T+30,{'started_utc':START},tmp_path)
    assert issues['archive_unverified']==1
    assert diag['archived_read_issues']['invalid_or_missing_header']==1


def test_tstat_restart_is_detected_without_collectors_state(tmp_path):
    import shutil
    active,_=setup(tmp_path)
    start='2026-12-14T22:29:00Z'
    new=tmp_path/'tstat/run-20261214T222900Z/session.out'
    shutil.copytree(active,new)
    _,issues,_,diag=c.native_rows('tstat',T-30,T+30,{'started_utc':start},tmp_path)
    assert diag['active_run']=='run-20261214T222900Z'
    assert issues['archive_record_in_audit_horizon']==1
    earlier=dict(lo=T-30,hi=T+30,read_started=T,read_finished=T+1,
                 usable=True,records={},generation=RUN)
    resumed=dict(earlier,read_started=T+2,read_finished=T+3,generation=diag['active_run'])
    assert c.compare(earlier,resumed)['state']=='GENERATION_CHANGED'

def test_verified_archives_do_not_mask_active_sqlite_mismatch(tmp_path):
    active,_=setup(tmp_path)
    health={'started_utc':START}
    records,issues,_,_=c.native_rows('tstat',T-60,T+30,health,tmp_path)
    assert not issues
    after,issues,_,_=c.native_rows('tstat',T-60,T+30,health,tmp_path)
    assert not issues
    base=dict(lo=T-60,hi=T+30,read_started=T,read_finished=T+1,
              usable=True,records=records,generation=RUN)
    stable=c.compare(base,dict(base,records=after,read_started=T+2,read_finished=T+3))
    assert stable['state']=='OBSERVED_OVERLAP_STABLE'
    path=active/'log_tcp_complete'
    event=next(c.native.tstat_lines(path.read_text(),c.native.NATIVE[path.name],Counter()))
    row=lp.normalize(dict(sourcetype=event['sourcetype'],_raw=lp.canonical(event['event']),
                          event_epoch=T,index_epoch=T+10))
    db_path=tmp_path/'observations.sqlite3'
    db=lp.open_store(db_path)
    with db:
        db.execute('INSERT INTO observations VALUES (?,?,?,?,?)',
                   (row['observation_id'],T,T+10,lp.canonical(row),'fixture'))
    db.close()
    database=c.fe.read_rows(db_path,T,T+30)
    stored={r['observation_id']:dict(time=r['event_time'],digest=c.signature(r)) for r in database}
    assert c.reconcile_window(T,T+30,after,stored,True,stable)['state']=='OBSERVED_RECORDS_RECONCILED'
    assert c.reconcile_window(T,T+30,after,{},True,stable)['state']=='SNAPSHOT_MISMATCH'
