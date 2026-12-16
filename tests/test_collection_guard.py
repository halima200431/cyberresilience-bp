import pytest
from demo_lab.scripts.collection_guard import Receipts, single_writer

def test_lock(tmp_path):
    p=tmp_path/'lock'
    with single_writer(p):
        with pytest.raises(RuntimeError):
            with single_writer(p): pass
    with single_writer(p): pass

def test_persistent_receipt(tmp_path):
    p=tmp_path/'state.sqlite3'
    with Receipts(p) as r:
        assert r.begin('abc')
        assert r.unresolved()==1
        assert not r.begin('abc')
        r.accepted('abc')
    with Receipts(p) as r:
        assert not r.begin('abc')
        assert r.unresolved()==0
        assert r.begin('def')
    with Receipts(p) as r:
        assert r.unresolved()==1
        assert not r.begin('def')


def test_unconfirmed_closed_no_replay(tmp_path):
    with Receipts(tmp_path / "closed.db") as r:
        assert r.begin("event-test")
        with r.db:
            r.db.execute(
                "UPDATE deliveries SET state='unconfirmed_closed' WHERE id=?",
                ("event-test",)
            )
        assert r.unresolved() == 0

    with Receipts(tmp_path / "closed.db") as r:
        assert r.unresolved() == 0
        assert not r.begin("event-test")
