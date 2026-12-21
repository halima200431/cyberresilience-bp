from collections import Counter
from datetime import datetime
import gzip
import json
import subprocess
import sys

import pytest

from demo_lab.scripts.collection_guard import Receipts
from demo_lab.sensors import forward_native_splunk as native
from splunk.publish_v81 import SplunkError


def row(when, marker):
    return (json.dumps({'timestamp': when, 'rule': {'description': 'Fixture'},
                        'marker': marker}) + '\n').encode()


@pytest.fixture
def lab(tmp_path, monkeypatch):
    now = datetime(2026, 12, 19, 23, 59).timestamp()
    root = tmp_path / 'alerts'
    root.mkdir()
    active = root / 'alerts.json'
    active.touch()
    archive = root / '2026' / 'Dec' / 'ossec-alerts-19.json'
    archive.parent.mkdir(parents=True)
    today = ['2026-12-19']
    run = subprocess.run

    def docker(args, **kwargs):
        assert args[:3] == ['docker', 'exec', '-i']
        script = args[7].replace('today = dt.date.today().isoformat()', f'today = {today[0]!r}')
        return run([sys.executable, '-I', '-c', script, str(root), args[-1]], **kwargs)

    monkeypatch.setattr(native.time, 'time', lambda: now)
    monkeypatch.setattr(native, 'SOURCES', ('wazuh',))
    monkeypatch.setattr(native.subprocess, 'run', docker)
    return tmp_path, active, archive, today, now


def cycle(root, since, rec, send):
    return native.run_cycle(root, since, rec, send)['wazuh']


def append(path, data):
    with path.open('ab') as stream:
        stream.write(data)


def test_initial_partial_append_restart_and_late(lab):
    root, active, archive, _, now = lab
    first = row(now, 1)
    late = row(now-30, 2)
    active.write_bytes(first + first + late[:-1])
    archive.hardlink_to(active)
    sent = []
    with Receipts(root/'db') as rec:
        report = cycle(root, now-60, rec, sent.extend)
        assert report['counts']['duplicate_skipped'] == 1
        assert report['issues']['partial_line'] == 1
        assert sent == list(native.json_lines(first.decode(), native.wazuh, Counter()))
        assert cycle(root, now-60, rec, sent.extend)['counts'] == {}
    append(active, late[-1:])
    with Receipts(root/'db') as rec:
        assert cycle(root, now+1, rec, sent.extend)['counts']['hec_accepted'] == 1
        assert cycle(root, now+1, rec, sent.extend)['counts'] == {}


def test_midnight_archive_and_temporary_empty(lab):
    root, active, archive, today, now = lab
    sent = []
    initial = row(now, 1)
    active.write_bytes(initial)
    archive.hardlink_to(active)
    with Receipts(root/'db') as rec:
        cycle(root, now-60, rec, sent.extend)
        append(active, row(now, 2))
        active.unlink()
        active.touch()
        today[0] = '2026-12-20'
        report = cycle(root, now-60, rec, sent.extend)
        assert report['counts']['hec_accepted'] == 1
        assert report['issues']['wazuh_active_empty'] == 1
        assert 'wazuh_previous_tail_unavailable' not in report['issues']
        archive.with_suffix('.json.gz').write_bytes(gzip.compress(archive.read_bytes()))
        archive.unlink()
        append(active, row(now, 3))
        report = cycle(root, now-60, rec, sent.extend)
        assert report['counts']['hec_accepted'] == 1
        assert cycle(root, now-60, rec, sent.extend)['counts'] == {}
    assert len(sent) == 3


def test_truncation_then_delayed_gzip_recovery(lab):
    root, active, archive, today, now = lab
    sent = []
    initial = row(now, 1)
    active.write_bytes(initial)
    with Receipts(root/'db') as rec:
        cycle(root, now-60, rec, sent.extend)
        active.write_bytes(b'')
        today[0] = '2026-12-20'
        report = cycle(root, now-60, rec, sent.extend)
        assert report['issues']['wazuh_previous_tail_unavailable'] == 1
        assert report['issues']['wazuh_generation_reset'] == 1
        archive.with_suffix('.json.gz').write_bytes(gzip.compress(initial + row(now, 2)))
        active.write_bytes(row(now, 3))
        report = cycle(root, now-60, rec, sent.extend)
        assert report['counts']['hec_accepted'] == 2
        assert report['counts'].get('duplicate_skipped', 0) == 0
        assert 'wazuh_previous_tail_unavailable' not in report['issues']


def test_temporary_read_error_and_container_replacement(lab):
    root, active, archive, _, now = lab
    sent = []
    active.write_bytes(row(now, 1))
    with Receipts(root/'db') as rec:
        cycle(root, now-60, rec, sent.extend)
        checkpoint = rec.wazuh_cursor()
        active.rename(archive)
        report = cycle(root, now-60, rec, sent.extend)
        assert report['issues']['source_read_error_RuntimeError'] == 1
        assert rec.wazuh_cursor() == checkpoint
        active.write_bytes(row(now, 2))
        report = cycle(root, now-60, rec, sent.extend)
        assert report['issues']['wazuh_generation_reset'] == 1
        assert report['counts']['hec_accepted'] == 1


def test_hec_uncertainty_and_restart(lab):
    root, active, _, _, now = lab
    sent = []
    first, second, third = (row(now, i) for i in range(3))
    active.write_bytes(first)
    with Receipts(root/'db') as rec:
        cycle(root, now-60, rec, sent.extend)
        checkpoint = rec.wazuh_cursor()
        append(active, second)
        def uncertain(batch):
            raise SplunkError('uncertain')
        with pytest.raises(SplunkError):
            cycle(root, now-60, rec, uncertain)
        assert rec.wazuh_cursor() == checkpoint
    append(active, third)
    with Receipts(root/'db') as rec:
        with pytest.raises(RuntimeError, match='pending HEC receipts'):
            cycle(root, now+1, rec, sent.extend)
        rec.accepted(native.wazuh(json.loads(second))['event']['observation_id'])
        report = cycle(root, now+1, rec, sent.extend)
        assert report['counts']['duplicate_skipped'] == 1
        assert report['counts']['hec_accepted'] == 1
    assert len(sent) == 2


def test_archive_read_error_keeps_active_delivery_and_retries(lab):
    root, active, archive, _, now = lab
    sent = []
    compressed = archive.with_suffix('.json.gz')
    compressed.write_bytes(b'not gzip')
    active.write_bytes(row(now, 1))
    with Receipts(root/'db') as rec:
        report = cycle(root, now-60, rec, sent.extend)
        assert report['issues']['wazuh_archive_read_error'] == 1
        assert report['counts']['hec_accepted'] == 1
        compressed.write_bytes(gzip.compress(row(now, 2)))
        report = cycle(root, now-60, rec, sent.extend)
        assert 'wazuh_archive_read_error' not in report['issues']
        assert report['counts']['hec_accepted'] == 1
    assert len(sent) == 2
