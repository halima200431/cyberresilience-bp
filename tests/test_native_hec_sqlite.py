import hashlib
import sqlite3
import time
from unittest.mock import Mock

import pytest

from demo_lab.scripts.collection_guard import Receipts
from demo_lab.sensors import forward_native_splunk as native
from splunk import publish_v81 as publisher


def test_batch_conflict_rolls_back_reservations(tmp_path):
    with Receipts(tmp_path/'receipts') as receipts:
        receipts.begin('old')
        receipts.accepted('old')
        with pytest.raises(sqlite3.IntegrityError):
            receipts.begin_batch(['new', 'old'])
        assert not receipts.has_delivery('new')
        assert receipts.unresolved() == 0


def test_batch_confirmation_is_atomic(tmp_path):
    with Receipts(tmp_path/'receipts') as receipts:
        receipts.begin_batch(['one', 'two'])
        with pytest.raises(RuntimeError, match='Unexpected receipt state'):
            receipts.accept_batch(['one', 'missing'])
        assert receipts.unresolved() == 2
        receipts.accept_batch(['one', 'two'])
        assert receipts.unresolved() == 0


@pytest.fixture
def wazuh_load(monkeypatch):
    now = time.time()
    observations = [native.wazuh({'timestamp': now-1, 'rule': {'description': 'Fixture'},
                                  'marker': i}) for i in range(1058)]

    def records(issues, cursor, checkpoint):
        yield from observations
        checkpoint['fixture_position'] = len(observations)

    monkeypatch.setattr(native, 'SOURCES', ('wazuh',))
    monkeypatch.setattr(native, 'wazuh_incremental', records)
    return now, observations


def test_load_batch_sizes_and_commit_boundaries(tmp_path, wazuh_load):
    now, events = wazuh_load
    expected = events[604:]
    delivered = []
    sizes = []
    with Receipts(tmp_path/'receipts') as receipts:
        ids = [item['event']['observation_id'] for item in events[:604]]
        receipts.begin_batch(ids)
        receipts.accept_batch(ids)

        def send(batch):
            assert receipts.unresolved() == len(batch)
            assert 'fixture_position' not in receipts.wazuh_cursor()
            assert not receipts.db.in_transaction
            sizes.append(len(batch))
            delivered.extend(batch)
            return {'phases_ms': {'connect_tls_ms': 1}}

        report = native.run_cycle(tmp_path, now-10, receipts, send)['wazuh']
        assert report['counts']['duplicate_skipped'] == 604
        assert report['counts']['hec_accepted'] == 454
        assert report['hec_phases_ms'] == {'connect_tls_ms': 5}
        assert receipts.wazuh_cursor()['fixture_position'] == 1058
        assert receipts.unresolved() == 0
    assert sizes == [100, 100, 100, 100, 54]
    assert delivered == expected


def test_sqlite_error_after_hec_keeps_pending_and_cursor(tmp_path, wazuh_load):
    now, events = wazuh_load
    failed_id = events[1]['event']['observation_id']
    sent = Mock()
    db = tmp_path/'receipts'
    with Receipts(db) as receipts:
        receipts.db.execute(f"""CREATE TRIGGER fail_confirmation BEFORE UPDATE ON deliveries
                              WHEN old.id = '{failed_id}'
                              BEGIN SELECT raise(ABORT, 'fixture failure'); END""")
        with pytest.raises(sqlite3.IntegrityError, match='fixture failure'):
            native.run_cycle(tmp_path, now-10, receipts, sent)
        assert receipts.unresolved() == 100
        assert 'fixture_position' not in receipts.wazuh_cursor()
    with Receipts(db) as receipts:
        with pytest.raises(RuntimeError, match='pending HEC receipts'):
            native.run_cycle(tmp_path, now-10, receipts, sent)
    sent.assert_called_once()


def test_localhost_transport_keeps_tls_name_and_times_phases(monkeypatch):
    cert = b'local fixture'
    config = {
        'SPLUNK_HEC_URL': 'https://localhost:8088/services/collector/event',
        'SPLUNK_HEC_TOKEN': 'fixture',
        'SPLUNK_HEC_CERT_SHA256': hashlib.sha256(cert).hexdigest(),
    }
    for key, value in config.items():
        monkeypatch.setenv(key, value)
    connection = Mock()
    connection.sock.getpeercert.return_value = cert
    connection.getresponse.return_value.status = 200
    connection.getresponse.return_value.read.return_value = b'{"code":0}'
    factory = Mock(return_value=connection)
    monkeypatch.setattr(publisher.http.client, 'HTTPSConnection', factory)
    result = publisher.send_envelopes([{}], report_timing=True, prefer_ipv4_loopback=True)
    assert factory.call_args.args == ('localhost', 8088)
    assert connection._create_connection is publisher._dial_loopback_ipv4_first
    assert connection.auto_open == 0
    assert result['hec_code'] == 0
    assert {'connect_tls_ms', 'response_headers_ms', 'response_body_ms'} <= result['phases_ms'].keys()
    connection.request.assert_called_once()
    connection.close.assert_called_once()


def test_loopback_tcp_fallback_occurs_before_any_request(monkeypatch):
    connected = object()
    dial = Mock(side_effect=[ConnectionRefusedError(), connected])
    monkeypatch.setattr(publisher.socket, 'create_connection', dial)
    assert publisher._dial_loopback_ipv4_first(('localhost', 8088), 5) is connected
    assert [call.args[0] for call in dial.call_args_list] == [('127.0.0.1', 8088), ('::1', 8088)]
