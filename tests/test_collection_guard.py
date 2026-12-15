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
