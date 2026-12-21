"""Only synthetic local fixtures; not evidence of bank detection performance."""
import copy
import sys
import time
from pathlib import Path
import pytest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import qualified_snapshot as q


def fixture(active=(15,20),now=None):
    now=int(time.time()) if now is None else now
    cutoff=int((now-60)//30)*30
    sources={s:dict(read_usable=True,container=dict(running=True,generation=s),continuity=dict(state='OBSERVED_OVERLAP_STABLE',overlap_start=cutoff-900,overlap_end=cutoff),parsed_records_all_times=10) for s in q.SOURCES}
    windows=[];rows=[]
    for i,t in enumerate(range(cutoff-900,cutoff,30)):
        r=[dict(source='suricata',kind='stats',event_time=t+1,index_time=t+3,observation_id=f's{i}',fields=dict(quality='CUMULATIVE_COUNTERS'))]
        if i in active:
            r.append(dict(source='tstat',kind='flow_observation',event_time=t+2,index_time=t+40,observation_id=f't{i}',fields=dict(flow_kind='tcp_complete.csv',src_ip='a',dest_ip='b',dest_port=8080,time_basis='flow_end')))
        rows+=r
        counts=q.Counter(x['source'] for x in r)
        vals=q.lp.summarize(r)['candidate_observed_features']
        windows.append(dict(observation_digest=q.lp.snapshot_digest(r),start=t,end=t+30,status='DIAGNOSTIC_ONLY',v81_model_input=None,live_scoring_ready=False,upstream_summary_match=True,feature_issues={},observed_features=vals,sources={s:dict(state='OBSERVED_RECORDS_RECONCILED' if counts[s] else 'ZERO_IN_RECONCILED_SNAPSHOT',native_count=counts[s],sqlite_count=counts[s],not_in_sqlite=0,not_in_native_snapshot=0,payload_conflicts=0,coverage_verified=False,zero_authorized_for_model=False) for s in q.SOURCES}))
    a=dict(schema_version=1,audit_revision='04B.2',scope='LOCAL_BANK_COVERAGE_DIAGNOSTIC_ONLY',state='RUNNING',coverage='UNVERIFIED_PARTIAL',live_scoring_ready=False,rf_ready=False,v81_ready=False,authorized_zero_count=0,model_ready_windows=0,generated_utc=q.lp.utc(now),upstream_generated_utc=q.lp.utc(now),cutoff_utc=q.lp.utc(cutoff),window_summary_mismatches=0,window_count=30,windows=windows,sources=sources)
    up=dict(state='RUNNING',scope='LOCAL_BANK_DIAGNOSTIC_ONLY',schema_version=1,generated_utc=q.lp.utc(now),cutoff_utc=q.lp.utc(cutoff),coverage='UNVERIFIED_PARTIAL',live_scoring_ready=False,rf_ready=False,v81_ready=False)
    generation=dict(rowid_max=len(rows),sha256=q.lp.snapshot_digest(rows))
    a['observation_generation']=up['observation_generation']=generation
    return a,up,rows,now


def run(tmp_path,fixture_data,engine=None):
    a,up,rows,now=fixture_data
    with q.closing(q.old.open_history(tmp_path/'score.sqlite3')) as db:
        return q.evaluate(a,up,rows,engine,db,now)


def test_idle_no_synthetic_windows(tmp_path):
    o=run(tmp_path,fixture(()));assert o['status']=='NO_ELIGIBLE_ACTIVE_WINDOWS' and o['window_states']=={'EMPTY_RECONCILED_NOT_SCORED':30} and not o['scores']


def test_sparse_active_real_model(tmp_path):
    o=run(tmp_path,fixture(),q.old.load_engine());assert o['new_scores']==2 and o['eligible_active_windows']==2
    assert [r['active_history_rows'] for r in o['scores']]==[1,2]
    assert all(0<=r['conditional_snapshot_score']<=1 for r in o['scores'])
    assert o['authorized_zero_count']==o['model_ready_windows']==0 and o['live_scoring_ready'] is False
    assert not ({'priority','action_mode','replay','rule'}&o['scores'][0].keys())


def test_dedup(tmp_path,monkeypatch):
    monkeypatch.setattr(q,'score',lambda e,r:(.2,1))
    f=fixture();a=run(tmp_path,f);b=run(tmp_path,f)
    assert a['new_scores']==2 and b['new_scores']==0 and b['history_score_count']==2
    assert a['new_score_latency_seconds']['window_to_score']['samples']==2
    assert b['new_score_latency_seconds']['window_to_score']['samples']==0


def test_late_record_blocks(tmp_path,monkeypatch):
    monkeypatch.setattr(q,'score',lambda e,r:(.2,1))
    f=fixture((15,));a,up,rows,now=f
    r=next(x for x in rows if x['source']=='tstat').copy();r['observation_id']='late';rows.append(r)
    o=run(tmp_path,f);assert o['window_states']['snapshot_changed']==1 and not o['scores']


@pytest.mark.parametrize('kind',['mismatch','unreliable','conflict','overlap','quality','changed_summary'])
def test_no_score_if_history_bad(tmp_path,kind):
    f=fixture((15,));a,up,rows,now=f;w=a['windows'][10];s=w['sources']['aminer']
    if kind=='mismatch': w['upstream_summary_match']=False
    elif kind=='unreliable': a['sources']['aminer']['read_usable']=False
    elif kind=='conflict': s['payload_conflicts']=1
    elif kind=='overlap': s['state']='AWAITING_STABLE_OVERLAP'
    elif kind=='quality':w['feature_issues']={'invalid':1}
    elif kind=='changed_summary':w['observed_features']['alerts']=1
    assert not run(tmp_path,f)['scores']


@pytest.mark.parametrize('kind',['stale','blocked','grid','readiness'])
def test_invalid_report(kind):
    a,up,rows,now=fixture()
    if kind=='stale':now+=181
    elif kind=='blocked':up['state']='BLOCKED'
    elif kind=='grid':a['windows'].pop()
    elif kind=='readiness':a['authorized_zero_count']=1
    with pytest.raises(ValueError):q.validate(a,up,now)


def test_lag():
    a,up,rows,now=fixture()
    rows.extend(dict(source='suricata',event_time=now+0.75,index_time=i)
                for i in (now,now-1,now+0.5,float('nan')))
    r=q.lag_summary(rows)
    assert r['tstat']['event_to_index_max_s']==38 and r['tstat']['index_after_window_end']==2 and r['aminer']['event_to_index_max_s'] is None
    assert r['suricata']['same_second_unresolved']==1
    assert r['suricata']['negative_or_invalid_lag']==3
    assert r['suricata']['event_to_index_p50_s']==2
    only_unresolved=q.lag_summary([dict(source='suricata',event_time=now+0.75,index_time=now)])
    assert only_unresolved['suricata']['event_to_index_p50_s'] is None


def test_recent_first_and_no_future_rows(tmp_path,monkeypatch):
    observed=[]
    def record(engine,rows):
        observed.append([r['start'] for r in rows])
        return .2,1
    monkeypatch.setattr(q,'score',record)
    out=run(tmp_path,fixture((18,29)))
    assert observed[0][-1]>observed[1][-1] and observed[0][-1] not in observed[1]
    assert [r['timing_class'] for r in out['scores']]==['BACKFILL','RECENT_EXPERIMENT']
    for r in out['scores']:
        total=sum(r[k] for k in ('close_to_pipeline_s','pipeline_to_audit_s','audit_to_transform_s','transform_wall_s'))
        assert abs(total-r['window_end_to_score_seconds'])<.001


def test_training_reference_missing_and_invalid(tmp_path):
    assert q.training_reference(None) is None
    p=tmp_path/'x.csv';p.write_text('invalid')
    with pytest.raises(ValueError,match='SHA'):q.training_reference(p)


def test_health_generation_and_aminer(monkeypatch):
    a,_,_,_=fixture()
    monkeypatch.setattr(q.audit,'inspect_sensor',lambda s:dict(running=True,generation=s))
    monkeypatch.setattr(q.audit.native,'docker_text',lambda *a:('false',False));q.check_health(a)
    monkeypatch.setattr(q.audit.native,'docker_text',lambda *a:('',False))
    with pytest.raises(ValueError,match='AMiner'):q.check_health(a)
    monkeypatch.setattr(q.audit,'inspect_sensor',lambda s:dict(running=True,generation='changed'))
    with pytest.raises(ValueError,match='generation'):q.check_health(a)
