from collections import Counter
import os
import time

import pytest

from demo_lab.scripts.collection_guard import Receipts
from demo_lab.sensors import forward_native_splunk as native
from splunk.publish_v81 import SplunkError


HEADER = b'#00#c_ip:1 s_ip:2 s_port:3 first:4 last:5\n'
BASENAME = 'log_tcp_complete'


def row(when, port):
    end = int(when * 1000)
    return f'172.23.0.1 172.23.0.2 {port} {end - 1000} {end}\n'.encode()


@pytest.fixture
def lab(tmp_path, monkeypatch):
    monkeypatch.setattr(native, 'SOURCES', ('tstat',))
    path = tmp_path / 'tstat' / 'run-active' / BASENAME
    path.parent.mkdir(parents=True)
    return tmp_path, path, time.time()


def append(path, data):
    with path.open('ab') as stream:
        stream.write(data)


def cycle(root, since, rec, send):
    return native.run_cycle(root, since, rec, send)['tstat']


def test_initial_append_partial_and_restart(lab):
    root, path, now = lab
    first = row(now, 5000)
    late = row(now - 30, 5001)
    path.write_bytes(HEADER + first + first + late[:-1])
    expected = list(native.snapshot(root, 'tstat', Counter()))
    sent = []
    with Receipts(root/'receipts') as rec:
        report = cycle(root, now-60, rec, sent.extend)
        assert report['counts']['duplicate_skipped'] == 1
        assert report['issues']['partial_line'] == 1
        assert sent == expected[:1]
        assert cycle(root, now-60, rec, sent.extend)['counts'] == {}
    append(path, late[-1:])
    with Receipts(root/'receipts') as rec:
        assert cycle(root, now+1, rec, sent.extend)['counts']['hec_accepted'] == 1
        assert cycle(root, now+1, rec, sent.extend)['counts'] == {}
    assert [item['event']['dest_port'] for item in sent] == [5000, 5001]


def test_archive_new_generation_and_truncation(lab):
    root, path, now = lab
    sent = []
    path.write_bytes(HEADER + row(now, 5000))
    with Receipts(root/'receipts') as rec:
        cycle(root, now-60, rec, sent.extend)
        archived = root/'tstat'/'run-archive'/BASENAME
        archived.parent.mkdir()
        append(path, row(now-30, 5001))
        path.rename(archived)
        os.utime(archived, (1, 1))
        path.write_bytes(HEADER + row(now, 5002) + row(now, 5003))
        report = cycle(root, now-60, rec, sent.extend)
        assert report['counts']['hec_accepted'] == 3
        assert report['issues']['tstat_generation_reset'] == 1
        path.write_bytes(HEADER + row(now, 5004))
        report = cycle(root, now-60, rec, sent.extend)
        assert report['issues']['tstat_generation_reset'] == 1
        assert report['counts']['hec_accepted'] == 1
    assert {item['event']['dest_port'] for item in sent} == set(range(5000, 5005))


def test_header_diagnostics_and_temporary_error(lab):
    root, path, now = lab
    sent = []
    path.write_bytes(b'# unrecognized header\n' + row(now, 5000))
    with Receipts(root/'receipts') as rec:
        first = cycle(root, now-60, rec, sent.extend)
        assert first['issues']['no_header'] == 1
        assert first['issues']['invalid_or_missing_header'] == 1
        assert cycle(root, now-60, rec, sent.extend)['issues'] == first['issues']
        checkpoint = rec.tstat_cursor()
        path.write_bytes(HEADER + row(now, 5001) + b'\xff\n')
        assert cycle(root, now-60, rec, sent.extend)['issues']['source_read_error_UnicodeDecodeError'] == 1
        assert rec.tstat_cursor() == checkpoint
        path.write_bytes(HEADER + row(now, 5001))
        assert cycle(root, now-60, rec, sent.extend)['counts']['hec_accepted'] == 1


def test_uncertain_hec_keeps_checkpoint_and_resumes(lab):
    root, path, now = lab
    sent = []
    path.write_bytes(HEADER + row(now, 5000))
    with Receipts(root/'receipts') as rec:
        cycle(root, now-60, rec, sent.extend)
        checkpoint = rec.tstat_cursor()
        append(path, row(now, 5001))
        def uncertain(batch):
            sent.extend(batch)
            raise SplunkError('uncertain')
        with pytest.raises(SplunkError):
            cycle(root, now-60, rec, uncertain)
        assert rec.tstat_cursor() == checkpoint
    append(path, row(now, 5002))
    with Receipts(root/'receipts') as rec:
        with pytest.raises(RuntimeError, match='pending HEC receipts'):
            cycle(root, now+1, rec, sent.extend)
        rec.accepted(sent[-1]['event']['observation_id'])
        report = cycle(root, now+1, rec, sent.extend)
        assert report['counts']['duplicate_skipped'] == 1
        assert report['counts']['hec_accepted'] == 1
    assert [item['event']['dest_port'] for item in sent] == [5000, 5001, 5002]
