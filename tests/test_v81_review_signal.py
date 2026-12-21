import copy
import hashlib
import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor

import pytest
from api import v81_review_signal as s

NOW=1800000180

def fixture(tmp_path, values, offsets=None):
    offsets=offsets or list(range(-150,-150+30*len(values),30))
    common=dict(coverage='UNVERIFIED_PARTIAL',live_scoring_ready=False)
    audit=s.utc(NOW)
    cutoff=NOW-30
    windows=[]
    for start in range(cutoff-900,cutoff,30):
        windows.append(dict(start=start,end=start+30,status='DIAGNOSTIC_ONLY',
                            live_scoring_ready=False,v81_model_input=None,upstream_summary_match=True,
                            observation_digest=s.lp.snapshot_digest([start]),observed_features={},
                            feature_issues={},sources={x:dict(native_count=1,sqlite_count=1,
                            not_in_sqlite=0,not_in_native_snapshot=0,payload_conflicts=0,
                            coverage_verified=False,zero_authorized_for_model=False,
                            state='OBSERVED_RECORDS_RECONCILED') for x in s.SOURCES}))
    joint=dict(common,schema_version=1,state='RUNNING',generated_utc=audit,
               cutoff_utc=s.utc(cutoff),observation_generation=dict(rowid_max=30,sha256='a'*64))
    v=dict(common,scope=s.SCOPE,policy=s.POLICY,model_sha256=s.SHA,model_integrity='VERIFIED',
           generated_utc=audit,audit_generated_utc=audit,authorized_zero_count=0,model_ready_windows=0,scores=[])
    a=dict(joint,scope='LOCAL_BANK_COVERAGE_DIAGNOSTIC_ONLY',audit_revision='04B.2',
           holdback_seconds=30,rf_ready=False,v81_ready=False,upstream_generated_utc=audit,
           authorized_zero_count=0,model_ready_windows=0,window_summary_mismatches=0,
           window_count=30,windows=windows,sources={x:dict(read_usable=True,
           container={'running':True,'generation':x},continuity={'state':'OBSERVED_OVERLAP_STABLE',
           'disappeared':0,'changed':0,'new_in_overlap':0,'overlap_start':cutoff-900,
           'overlap_end':cutoff}) for x in s.SOURCES})
    p=dict(joint,scope='LOCAL_BANK_DIAGNOSTIC_ONLY',holdback_seconds=30,window_seconds=30,
           window_count=len(windows),windows=[{k:w[k] for k in ('start','end','observation_digest')} for w in windows])
    f=dict(joint,scope='LOCAL_BANK_FEATURE_DIAGNOSTIC_ONLY',
           upstream_generated_utc=audit,window_summary_mismatches=0)
    v['snapshot_evidence']=dict(audit=copy.deepcopy(a),audit_sha256=s.lp.snapshot_digest(a),
                                features=s.fe.feature_proof(f))
    reports=dict(v81=v,coverage=a,pipeline=p,features=f)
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
    r,h,_=fixture(tmp_path,[.99])
    r['coverage']['generated_utc']=s.utc(NOW+1)
    out=s.review_signal(tmp_path,r,h,NOW+1)
    assert out['status']=='REVIEW_CANDIDATE'
    assert out['snapshot_provenance']['audit_utc']==s.utc(NOW)
    assert out['snapshot_provenance']['latest_audit_utc']==s.utc(NOW+1)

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
        data=dict(value, schema_version=1, scope=scope)
        if 'state' not in data:
            data['status']=states[0]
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


@pytest.mark.parametrize('change', ['audit_conflict', 'pipeline_revision', 'source_generation',
                                    'cutoff', 'features_proof', 'bundle_corrupt', 'grid_gap'])
def test_incompatible_snapshot_never_presents_a_signal(tmp_path, change):
    r,h,_=fixture(tmp_path,[.99])
    a=r['coverage']
    a['generated_utc']=s.utc(NOW+1)
    slot=NOW-180
    if change=='audit_conflict':
        next(w for w in a['windows'] if w['start']==slot)['sources']['wazuh']['sqlite_count']=2
    if change=='pipeline_revision':
        next(w for w in r['pipeline']['windows'] if w['start']==slot)['observation_digest']='f'*64
    if change=='source_generation':
        a['sources']['wazuh']['container']['generation']='new'
    if change=='cutoff':
        a['cutoff_utc']=s.utc(NOW-60)
    if change=='features_proof':
        r['features']['observation_generation']={'rowid_max':31,'sha256':'b'*64}
    if change=='bundle_corrupt':
        r['v81']['snapshot_evidence']['audit']['cutoff_utc']=s.utc(NOW-60)
    if change=='grid_gap':
        a['windows'].pop()
    out=s.review_signal(tmp_path,r,h,NOW+1)
    assert out['status']=='BLOCKED' and out['candidate'] is None and not out['timeline']


def test_new_pipeline_and_features_keep_exact_old_proof(tmp_path):
    r,h,_=fixture(tmp_path,[.99],[-120])
    old_proof=s.fe.feature_proof(r['features'])
    cutoff=NOW
    r['pipeline'].update(generated_utc=s.utc(NOW+30),cutoff_utc=s.utc(cutoff),
                         observation_generation={'rowid_max':31,'sha256':'c'*64})
    r['pipeline']['windows']=r['pipeline']['windows'][1:]
    r['pipeline']['window_count']=len(r['pipeline']['windows'])
    r['features'].update(s.fe.feature_proof(r['features']),
                         snapshot_proofs=[old_proof])
    r['features'].update(generated_utc=s.utc(NOW+31),upstream_generated_utc=s.utc(NOW+30),
                         cutoff_utc=s.utc(cutoff),observation_generation=r['pipeline']['observation_generation'])
    r['coverage']['generated_utc']=s.utc(NOW+31)
    out=s.review_signal(tmp_path,r,h,NOW+31)
    assert out['status']=='REVIEW_CANDIDATE'
    assert out['snapshot_provenance']['features_utc']==s.utc(NOW)
    assert s.review_signal(tmp_path,r,h,NOW+61)['status']=='NO_RECENT_SCORE'


def test_temporary_instability_recovers_without_reusing_invalid_audit(tmp_path):
    r,h,_=fixture(tmp_path,[.99])
    r['coverage']['generated_utc']=s.utc(NOW+1)
    source=r['coverage']['sources']['wazuh']
    source['continuity']['state']='LATE_ADDITIONS'
    assert s.review_signal(tmp_path,r,h,NOW+1)['status']=='BLOCKED'
    source['continuity']['state']='OBSERVED_OVERLAP_STABLE'
    r['coverage']['generated_utc']=s.utc(NOW+2)
    assert s.review_signal(tmp_path,r,h,NOW+2)['status']=='REVIEW_CANDIDATE'


def test_backfill_score_remains_historical(tmp_path):
    r,h,_=fixture(tmp_path,[.99],[-210])
    row=r['v81']['scores'][0]
    row.update(timing_class='BACKFILL',scored_utc=s.utc(NOW-5))
    path=tmp_path/'v81_qualified_snapshot/scores.sqlite3'
    with sqlite3.connect(path) as db:
        db.execute('UPDATE scores SET payload=?',(json.dumps(row),))
    out=s.review_signal(tmp_path,r,h,NOW)
    assert out['status']=='NO_RECENT_SCORE' and out['candidate'] is None


def test_api_retries_cross_publication_and_blocks_corruption(tmp_path, monkeypatch):
    from api import live_soc
    reports,_,_=fixture(tmp_path,[.99])
    paths={}
    for key, report in reports.items():
        folder,scope,states,_=live_soc.REPORTS[key]
        path=tmp_path/folder/'latest.json'
        path.parent.mkdir(exist_ok=True)
        data=dict(report,schema_version=1,scope=scope)
        if 'state' not in data:
            data['status']=states[0]
        s.lp.atomic_json(path,data)
        paths[key]=path
    read=live_soc.read_report
    captured=[]
    def interleave(runtime,key,now):
        result=read(runtime,key,now)
        if key=='coverage':
            captured.append(result)
            if len(captured)==1:
                s.lp.atomic_json(paths[key],dict(reports[key],generated_utc=s.utc(NOW+1)))
        return result
    monkeypatch.setattr(live_soc,'read_report',interleave)
    result=live_soc.snapshot(tmp_path,NOW+1)
    assert len(captured)==2 and result['v81_review']['status']=='REVIEW_CANDIDATE'
    assert result['v81_audit_context']['audit_utc']==s.utc(NOW)
    assert result['v81_audit_context']['latest_audit_utc']==s.utc(NOW+1)
    paths['coverage'].write_text('{')
    assert live_soc.snapshot(tmp_path,NOW+1)['v81_review']['status']=='BLOCKED'
    paths['coverage'].unlink()
    assert live_soc.snapshot(tmp_path,NOW+1)['v81_review']['status']=='BLOCKED'


def test_concurrent_atomic_publications_never_expose_partial_json(tmp_path):
    path=tmp_path/'latest.json'
    def publish(writer):
        for i in range(8):
            s.lp.atomic_json(path,{'writer':writer,'values':[i]*128})
            data=s.lp.read_json_report(path)
            assert len(data['values'])==128 and len(set(data['values']))==1
    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(publish, range(2)))
    assert not list(tmp_path.glob('*.tmp'))
