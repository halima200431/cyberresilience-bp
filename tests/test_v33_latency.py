from collections import defaultdict
from contextlib import closing
import sqlite3

import pytest

from demo_lab.sensors import coverage_audit_v2 as audit, live_pipeline as pipeline
from test_live_pipeline import row, T


def fixture_records(count=6688):
    raw, indexed = defaultdict(dict), defaultdict(dict)
    for i in range(count):
        source = audit.SOURCES[i % 4]
        at = (i % 30) * 30 + (i % 11) / 11
        record = {'time': at, 'digest': str(i)}
        raw[source][i] = record
        if i % 13:
            indexed[source][i] = record if i % 19 else dict(record, digest='conflict')
    indexed['wazuh']['extra'] = {'time': 848.5, 'digest': 'extra'}
    return raw,indexed


@pytest.mark.parametrize('count',[0,6688])
def test_grouped_reconciliation_preserves_each_window_and_refusal(count):
    raw, indexed = fixture_records(count)
    ra, db = audit.window_evidence(raw), audit.window_evidence(indexed)
    assert sum(len(records) for per_window in ra.values() for records in per_window.values()) == count
    for state in ('AWAITING_STABLE_OVERLAP','OBSERVED_OVERLAP_STABLE'):
        continuity={'state':state,'overlap_start':0,'overlap_end':870}
        for start in range(0,900,30):
            for source in audit.SOURCES:
                old=audit.reconcile_window(start,start+30,raw[source],indexed[source],True,continuity)
                new=audit.reconcile_window(start,start+30,ra[start][source],db[start][source],True,continuity)
                assert old==new


def test_revision_poll_reloads_only_publications_and_wakes_at_new_grid(tmp_path,monkeypatch):
    path=tmp_path/'pipeline.json'
    clock=[0]
    reads=[]
    monkeypatch.setattr(audit.time,'monotonic',lambda:clock[0])
    monkeypatch.setattr(audit.time,'sleep',lambda delay:clock.__setitem__(0,clock[0]+delay))
    monkeypatch.setattr(audit.fe,'revision',lambda _:int(clock[0]//2))
    def read(_):
        reads.append(clock[0])
        return {'cutoff_utc':'new' if clock[0]>=4 else 'old'}
    monkeypatch.setattr(pipeline,'read_json_report',read)
    audit.await_pipeline_grid(path,'old',0,15)
    assert reads==[2,4]
    assert clock[0]==4
    reads.clear()
    audit.await_pipeline_grid(path,None,2,15)
    assert reads==[] and clock[0]==19


def test_committed_index_samples_exclude_duplicates_and_rollback(tmp_path):
    with closing(pipeline.open_store(tmp_path/'pipeline.sqlite3')) as db:
        timestamps=[]
        event=row()
        pipeline.ingest(db,[event,event],T,inserted_index_times=timestamps)
        assert len(timestamps)==1
        assert pipeline.latency_stats([T+20-timestamps[0]])['samples']==1
        with db:
            db.execute("CREATE TRIGGER fault BEFORE UPDATE ON meta WHEN old.key='cursor' "
                       "BEGIN SELECT RAISE(ABORT,'fixture fault'); END")
        with pytest.raises(sqlite3.IntegrityError):
            pipeline.ingest(db,[row(n=2)],T+1,inserted_index_times=timestamps)
        assert len(timestamps)==1
        assert pipeline.cursor(db,0)==T
        assert db.execute('SELECT count(*) FROM observations').fetchone()[0]==1


def test_percentiles_count_invalid_and_keep_missing_explicit():
    assert pipeline.latency_stats(range(1,21))==dict(samples=20,invalid=0,median=10.5,p95=19,maximum=20)
    assert pipeline.latency_stats([float('nan'),-1])==dict(samples=0,invalid=2,median=None,p95=None,maximum=None)

def test_restarted_audit_establishes_continuity_again_for_delayed_rows():
    common=dict(lo=0,hi=900,generation='same',usable=True)
    old=dict(common,read_started=0,read_finished=1,records={})
    entry=dict(common,read_started=2,read_finished=3,records={'late':dict(time=840,digest='id')})
    assert audit.compare(None,entry)['state']=='NO_BASELINE'
    assert audit.compare(old,entry)['state']=='LATE_ADDITIONS'
    repeated=dict(entry,read_started=4,read_finished=5)
    assert audit.compare(entry,repeated)['state']=='OBSERVED_OVERLAP_STABLE'
