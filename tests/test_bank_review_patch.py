from app import bank_review as b
from demo_lab.sensors import live_pipeline as p, feature_engineering as f
import pytest,json

def test_review(tmp_path):
    path=tmp_path/'review.sqlite3'; k='a'*64
    c=dict(trigger_input_sha256=k,trigger_window_utc='2026-12-16T00:00:00Z',trigger_scored_utc='2026-12-16T00:01:00Z')
    d=dict(generated_utc='2026-12-16T00:01:00Z',v81_review=dict(status='REVIEW_CANDIDATE',execution_allowed=False,candidate=c),v81_audit_context=dict(aligned=True))
    assert b.capture(d,path) and not b.capture(d,path)
    a=dict(alert_id='A',simulation=True,service_id='SVC-PORTAL-DEMO',attack_type_source='soc_qualification',timestamp='2026-12-16T00:02:00Z')
    with pytest.raises(ValueError):b.save(k,'Alerte SOC associée','preuve','A',[],path)
    assert not b.matches(b.entries(path)[k],[dict(a,timestamp='2026-12-16T00:00:30Z')])
    b.save(k,'Alerte SOC associée','preuve','A',[a],path)
    assert b.entries(path)[k]['alert_id']=='A'
    assert not b.capture(dict(d,v81_audit_context=dict(aligned=False)),path)

def test_holdback(tmp_path):
    db=p.open_store(tmp_path/'obs.sqlite3'); now=1800000180
    try:
        old=p.snapshot(db,now,{}); new=p.snapshot(db,now,{},holdback=30)
        assert f.timestamp(new['cutoff_utc'])-f.timestamp(old['cutoff_utc'])==30
        path=tmp_path/'latest.json';path.write_text(json.dumps(new));assert f.read_snapshot(path,now)[0]['holdback_seconds']==30
        new['holdback_seconds']=60;path.write_text(json.dumps(new))
        with pytest.raises(ValueError):f.read_snapshot(path,now)
    finally:db.close()
