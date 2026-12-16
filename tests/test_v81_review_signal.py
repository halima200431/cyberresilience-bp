import hashlib
import json
import sqlite3
from api import v81_review_signal as s

NOW=1800000180

def fixture(tmp_path, values, offsets=None):
    offsets=offsets or list(range(-150,-150+30*len(values),30))
    common=dict(coverage='UNVERIFIED_PARTIAL',live_scoring_ready=False)
    audit=s.utc(NOW-2)
    v=dict(common,scope=s.SCOPE,policy=s.POLICY,model_sha256=s.SHA,model_integrity='VERIFIED',
           audit_generated_utc=audit,authorized_zero_count=0,model_ready_windows=0,scores=[])
    a=dict(common,generated_utc=audit,authorized_zero_count=0,model_ready_windows=0,window_summary_mismatches=0,
           sources={x:dict(read_usable=True,container={'running':True},continuity={'state':'OBSERVED_OVERLAP_STABLE'}) for x in s.SOURCES})
    reports=dict(v81=v,coverage=a,pipeline=common,features=dict(common,window_summary_mismatches=0))
    health={k:{'availability':'FRESH'} for k in reports}
    path=tmp_path/'v81_qualified_snapshot/scores.sqlite3';path.parent.mkdir()
    with sqlite3.connect(path) as db:
        db.execute('CREATE TABLE scores(input_sha256 TEXT PRIMARY KEY,window_end INTEGER,payload TEXT)')
        for i,(val,offset) in enumerate(zip(values,offsets)):
            end=NOW+offset
            row=dict(common,scope=s.SCOPE,policy=s.POLICY,model_sha256=s.SHA,
                     input_sha256=hashlib.sha256(str(i).encode()).hexdigest(),window_end_utc=s.utc(end),
                     scored_utc=s.utc(end+15),conditional_snapshot_score=val,reconciled_history_slots=11,active_history_rows=4)
            v['scores'].append(row)
            db.execute('INSERT INTO scores VALUES (?,?,?)',(row['input_sha256'],end,json.dumps(row)))
    return reports,health,path

def test_threshold_strict(tmp_path):
    r,h,_=fixture(tmp_path,[s.THRESHOLD]);assert s.review_signal(tmp_path,r,h,NOW)['status']=='BELOW_THRESHOLD'

def test_review_only_hold_and_readonly(tmp_path):
    r,h,p=fixture(tmp_path,[.95,.2,.1]);before=p.read_bytes()
    a=s.review_signal(tmp_path,r,h,NOW);b=s.review_signal(tmp_path,r,h,NOW)
    assert a['status']=='REVIEW_CANDIDATE' and a['candidate']['trigger_score']==.95
    assert a['candidate']['candidate_id']==b['candidate']['candidate_id']
    assert not a['operational'] and not a['execution_allowed'] and a['human_review_required']
    assert p.read_bytes()==before

def test_gap_resets(tmp_path):
    r,h,_=fixture(tmp_path,[.99,.1],[-150,-90]);assert s.review_signal(tmp_path,r,h,NOW)['status']=='BELOW_THRESHOLD'

def test_hold_expired(tmp_path):
    r,h,_=fixture(tmp_path,[.95,.1,.1,.1,.1,.1],[-180,-150,-120,-90,-60,-30]);assert s.review_signal(tmp_path,r,h,NOW)['status']=='BELOW_THRESHOLD'

def test_stale_report(tmp_path):
    r,h,_=fixture(tmp_path,[.99]);h['coverage']['availability']='STALE';assert s.review_signal(tmp_path,r,h,NOW)['status']=='BLOCKED'

def test_mismatch_persisted(tmp_path):
    r,h,_=fixture(tmp_path,[.1]);r['v81']['scores'][0]['conditional_snapshot_score']=.99;assert s.review_signal(tmp_path,r,h,NOW)['status']=='BLOCKED'

def test_audit_changed(tmp_path):
    r,h,_=fixture(tmp_path,[.99]);r['coverage']['generated_utc']=s.utc(NOW-1);assert s.review_signal(tmp_path,r,h,NOW)['status']=='BLOCKED'

def test_missing_source(tmp_path):
    r,h,_=fixture(tmp_path,[.99]);r['coverage']['sources']['tstat']['read_usable']=False;assert s.review_signal(tmp_path,r,h,NOW)['status']=='BLOCKED'

def test_history_not_promoted(tmp_path):
    r,h,_=fixture(tmp_path,[.99]);r['v81']['scores']=[];assert s.review_signal(tmp_path,r,h,NOW)['status']=='NO_SCORE'

def test_stale_score(tmp_path):
    r,h,_=fixture(tmp_path,[.99],[-210]);assert s.review_signal(tmp_path,r,h,NOW)['status']=='NO_RECENT_SCORE'


def test_frozen_contract():
    from pathlib import Path
    base=Path(__file__).resolve().parents[1]/'ai/proactive_v81'
    p=json.loads((base/'evidence/selection_frozen.json').read_text())['policies']['ai']
    assert (p['threshold'], p['hold_seconds'], p['step']) == (s.THRESHOLD,s.HOLD,s.STEP)
    assert hashlib.sha256((base/'models/ai.joblib').read_bytes()).hexdigest()==s.SHA


def test_integration_projection(tmp_path):
    from api import live_soc
    r,h,_=fixture(tmp_path,[.95,.1])
    for key,value in r.items():
        folder,scope,states,_=live_soc.REPORTS[key]
        path=tmp_path/folder/'latest.json';path.parent.mkdir(parents=True,exist_ok=True)
        data=dict(schema_version=1,scope=scope,generated_utc=s.utc(NOW-1),status=states[0],**value) if 'scope' not in value and 'generated_utc' not in value else dict(value)
        data.update(schema_version=1,scope=scope,status=states[0]);data.setdefault('generated_utc',s.utc(NOW-1))
        path.write_text(json.dumps(data))
    result=live_soc.snapshot(tmp_path,NOW)
    assert result['v81_review']['status']=='REVIEW_CANDIDATE'
    assert result['live_scoring_ready'] is False and result['v81_ready'] is False

def test_threshold_next_float_and_no_automatic_action(tmp_path):
    import math
    r,h,_=fixture(tmp_path,[math.nextafter(s.THRESHOLD, 1.)])
    out=s.review_signal(tmp_path,r,h,NOW)
    assert out['status']=='REVIEW_CANDIDATE'
    assert out['candidate']['raw_threshold'] is True
    assert out['execution_allowed'] is False and out['operational'] is False

def test_stale_crossing_cannot_maintain_current_candidate(tmp_path):
    r,h,_=fixture(tmp_path,[.95,.1],[-210,-180])
    out=s.review_signal(tmp_path,r,h,NOW)
    assert out['status']=='BELOW_THRESHOLD'
    assert not any(row['priority'] for row in out['timeline'])

def test_hold_boundary(tmp_path):
    r,h,_=fixture(tmp_path,[.95,.1,.1,.1,.1],[-150,-120,-90,-60,-30])
    out=s.review_signal(tmp_path,r,h,NOW)
    assert out['status']=='REVIEW_CANDIDATE'
    assert out['candidate']['trigger_score']==.95
    assert out['candidate']['raw_threshold'] is False
