"""Synthetic unit fixtures only; never published as bank observations."""
import sys
from pathlib import Path
import time
import pytest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import live_v81 as m


def fixture(n=11):
    now=int(time.time())//30*30+10
    cutoff=int((now-60)//30)*30
    windows=[]
    for start in range(cutoff-n*30,cutoff,30):
        fs=[dict(name=c['name'],unit=c['unit'],observed_value=1,state='PARTIAL_OBSERVATION',
                 source_records_used={s:1 for s in c['sources']},sources_without_eligible_records=[],
                 coverage_verified=False,model_value=None) for c in m.fe.v81_contract()]
        windows.append(dict(start=start,end=start+30,status='DIAGNOSTIC_ONLY',live_scoring_ready=False,
                            v81_model_input=None,upstream_summary_match=True,feature_issues={},v81_features=fs,
                            v81_observed_count=12,capture_quality_observations={},technical_suricata_relays_observed=0))
    return dict(schema_version=1,scope='LOCAL_BANK_FEATURE_DIAGNOSTIC_ONLY',state='RUNNING',coverage='UNVERIFIED_PARTIAL',
                live_scoring_ready=False,v81_ready=False,rf_ready=False,generated_utc=m.utc(now),upstream_generated_utc=m.utc(now),
                cutoff_utc=m.utc(cutoff),window_summary_mismatches=0,window_count=n,windows=windows,
                v81=dict(base_count=12,transformed_count=56,window_seconds=30,history_seconds=300,hold_seconds=120,
                         input_contract=m.fe.v81_contract(),ordered_transformed_features=m.fe.transformed_names())),now


def test_short_history():
    s,now=fixture(2); eligible,complete,reasons=m.candidates(m.validate_report(s,now))
    assert not eligible and complete==2 and reasons['insufficient_contiguous_history']==2


def test_exact_history():
    s,now=fixture(); eligible,complete,_=m.candidates(m.validate_report(s,now))
    assert len(eligible)==1 and complete==11 and len(eligible[0])==11


def test_gap():
    s,now=fixture(12); del s['windows'][5]; s['window_count']-=1
    assert not m.candidates(m.validate_report(s,now))[0]


@pytest.mark.parametrize('change',['missing','absent','quality'])
def test_missing_or_quality(change):
    s,_=fixture();w=s['windows'][2];f=w['v81_features'][0]
    if change=='missing':f['observed_value']=None
    elif change=='absent':f['source_records_used']['tstat']=0;f['sources_without_eligible_records']=['tstat']
    else:w['feature_issues']={'test':1}
    assert not m.candidates(s['windows'])[0]


def test_zero_observed():
    s,_=fixture(); s['windows'][0]['v81_features'][0]['observed_value']=0
    assert m.candidates(s['windows'])[0][0][0][0]['flows']==0


def test_malformed_feature_order():
    s,_=fixture(); s['windows'][0]['v81_features'].reverse()
    with pytest.raises(ValueError,match='order'):m.candidates(s['windows'])


def test_stale():
    s,now=fixture()
    with pytest.raises(ValueError,match='stale'):m.validate_report(s,now+181)


def test_mismatch():
    s,now=fixture();s['window_summary_mismatches']=1
    with pytest.raises(ValueError,match='mismatch'):m.validate_report(s,now)


def test_no_readiness_override():
    s,now=fixture();s['live_scoring_ready']=True
    with pytest.raises(ValueError,match='readiness'):m.validate_report(s,now)


def test_duplicate_revision(tmp_path,monkeypatch):
    s,now=fixture(); calls=[]
    def predict(engine,h):calls.append(h);return .2,1.
    monkeypatch.setattr(m,'predict',predict)
    db=m.open_history(tmp_path/'h.sqlite3')
    try:
        a=m.evaluate(s,None,db,now);b=m.evaluate(s,None,db,now)
        assert a['new_scores']==1 and b['new_scores']==0 and len(calls)==1
        assert b['scores']==a['scores'] and not b['live_scoring_ready']
        s['windows'][0]['v81_features'][0]['observed_value']=2
        c=m.evaluate(s,None,db,now)
        assert c['new_scores']==1 and c['history_score_count']==2 and c['scores'][0]['input_sha256']!=a['scores'][0]['input_sha256']
    finally:db.close()


def test_blocked_no_model_call(tmp_path):
    s,now=fixture(2);db=m.open_history(tmp_path/'h.sqlite3')
    try:
        out=m.evaluate(s,None,db,now)
        assert out['status']=='NO_ELIGIBLE_WINDOWS' and out['scores']==[]
    finally:db.close()


def test_real_frozen_model(tmp_path):
    engine=m.load_engine();s,now=fixture();db=m.open_history(tmp_path/'h.sqlite3')
    try:
        out=m.evaluate(s,engine,db,now);row=out['scores'][0]
        assert out['model_integrity']=='VERIFIED' and 0<=row['conditional_score']<=1
        assert row['transform_and_inference_ms']>=0 and row['history_windows']==11
        assert not ({'priority','ai_priority','replay','action_mode','rule'}&row.keys())
        assert out['live_scoring_ready'] is False
    finally:db.close()
