from datetime import datetime, timezone
import json

import pytest

from demo_lab.scripts.collection_guard import Receipts
from demo_lab.sensors import forward_native_splunk as native
from splunk.publish_v81 import SplunkError


def observation(when, marker):
    return {'AnalysisComponent': {'AnalysisComponentName': 'Fixture'},
            'LogData': {'DetectionTimestamp': when}, 'marker': marker}


def line(when, payload):
    stamp = datetime.fromtimestamp(when, timezone.utc).strftime('%Y-%m-%dT%H:%M:%S')
    return stamp + '.123456789Z ' + payload + '\n'


class DockerFixture:
    now = 1797710000
    identifier = 'a' * 64
    started = '2026-12-19T00:00:00.000000000Z'

    def __init__(self):
        self.lines = []
        self.requests = []
        self.unavailable = False

    def add(self, logged, detected, marker):
        obj = observation(detected, marker)
        self.lines.extend((logged, line(logged, piece)) for piece in json.dumps(obj, indent=2).splitlines())
        return native.aminer(obj)

    def text(self, *args):
        if args[0] == 'inspect':
            return f'{self.identifier} {self.started}\n', False
        assert args[:3] == ('logs', '--timestamps', '--since')
        assert args[4] == '--until'
        assert args[6] == self.identifier
        start, end = int(args[3]), int(args[5])
        self.requests.append((start, end))
        if self.unavailable:
            raise RuntimeError('temporary read failure')
        return ''.join(payload for t, payload in self.lines if start <= t < end), False


@pytest.fixture
def lab(monkeypatch):
    docker = DockerFixture()
    monkeypatch.setattr(native.time, 'time', lambda: docker.now)
    monkeypatch.setattr(native, 'SOURCES', ('aminer',))
    monkeypatch.setattr(native, 'docker_text', docker.text)
    return docker


def cycle(root, since, rec, send):
    return native.run_cycle(root, since, rec, send)['aminer']


def test_initial_overlap_timestamp_ties_and_late_restart(tmp_path, lab):
    now = lab.now
    first = lab.add(now-1, now-1, 1)
    sent = []
    with Receipts(tmp_path/'db') as rec:
        assert cycle(tmp_path, now-60, rec, sent.extend)['counts']['hec_accepted'] == 1
    second = lab.add(now-1, now-20, 2)
    third = lab.add(now+1, now-20, 3)
    lab.now += 10
    with Receipts(tmp_path/'db') as rec:
        report = cycle(tmp_path, lab.now, rec, sent.extend)
        assert report['counts']['hec_accepted'] == 2
        assert report['counts']['duplicate_skipped'] == 1
        assert rec.aminer_cursor()['since'] == now-60
        lab.now += 40
        assert cycle(tmp_path, lab.now, rec, sent.extend)['counts'].get('hec_accepted', 0) == 0
        lab.now += 10
        assert cycle(tmp_path, lab.now, rec, sent.extend)['counts'] == {}
    assert sent == [first, second, third]
    assert lab.requests[:2] == [(now-360, now), (now-30, now+10)]


def test_rotation_restart_and_replacement(tmp_path, lab):
    now = lab.now
    lab.add(now-1, now-1, 1)
    sent = []
    with Receipts(tmp_path/'db') as rec:
        cycle(tmp_path, now-60, rec, sent.extend)
        lab.lines.clear()
        second = lab.add(now+1, now-5, 2)
        lab.started = '2026-12-19T03:12:00.000000000Z'
        lab.now += 10
        report = cycle(tmp_path, lab.now, rec, sent.extend)
        assert report['issues']['aminer_log_anchor_missing'] == 1
        assert report['issues']['aminer_container_restarted_or_replaced'] == 1
        assert report['issues']['aminer_history_gap_possible'] == 1
        lab.identifier = 'b' * 64
        lab.lines.clear()
        third = lab.add(now+11, now+1, 3)
        lab.now += 10
        report = cycle(tmp_path, lab.now, rec, sent.extend)
        assert report['counts']['hec_accepted'] == 1
        assert report['issues']['aminer_history_gap_possible'] == 1
    assert sent[1:] == [second, third]


def test_bounded_catchup_and_temporary_read_failure(tmp_path, lab):
    now = lab.now
    sent = []
    with Receipts(tmp_path/'db') as rec:
        cycle(tmp_path, now-1, rec, sent.extend)
        checkpoint = rec.aminer_cursor()
        expected = lab.add(now+50, now, 1)
        lab.now += 900
        lab.unavailable = True
        assert cycle(tmp_path, lab.now, rec, sent.extend)['issues']['source_read_error_RuntimeError'] == 1
        assert rec.aminer_cursor() == checkpoint
        lab.unavailable = False
        assert cycle(tmp_path, lab.now, rec, sent.extend)['counts']['hec_accepted'] == 1
        assert lab.requests[-1] == (now-30, now+300)
        assert rec.aminer_cursor()['through'] == now+300
    assert sent == [expected]


def test_read_limit_splits_work_and_never_commits_saturation(tmp_path, lab, monkeypatch):
    now = lab.now
    sent = []
    with Receipts(tmp_path/'db') as rec:
        cycle(tmp_path, now-5, rec, sent.extend)
        checkpoint = rec.aminer_cursor()
        lab.add(now+1, now, 1)
        lab.add(now+30, now, 2)
        lab.now += 40
        monkeypatch.setattr(native, 'AMINER_MAX_DOCKER_LINES', 10)
        report = cycle(tmp_path, lab.now, rec, sent.extend)
        assert report['issues']['aminer_read_limit'] >= 1
        assert report['counts']['hec_accepted'] == 1
        assert rec.aminer_cursor()['through'] == now+20
        assert rec.aminer_cursor() != checkpoint
        checkpoint = rec.aminer_cursor()
        monkeypatch.setattr(native, 'AMINER_MAX_DOCKER_LINES', 1)
        lab.now += 10
        report = cycle(tmp_path, lab.now, rec, sent.extend)
        assert report['issues']['bounded_snapshot_possible_gap'] == 1
        assert rec.aminer_cursor() == checkpoint
    assert len(sent) == 1


def test_uncertain_hec_requires_reconciliation_before_resume(tmp_path, lab):
    now = lab.now
    sent = []
    with Receipts(tmp_path/'db') as rec:
        cycle(tmp_path, now-60, rec, sent.extend)
        checkpoint = rec.aminer_cursor()
        uncertain = lab.add(now+1, now, 1)
        lab.now += 10
        def fail(batch):
            raise SplunkError('uncertain')
        with pytest.raises(SplunkError):
            cycle(tmp_path, lab.now, rec, fail)
        assert rec.aminer_cursor() == checkpoint
    expected = lab.add(now+2, now-10, 2)
    with Receipts(tmp_path/'db') as rec:
        with pytest.raises(RuntimeError, match='pending HEC receipts'):
            cycle(tmp_path, lab.now, rec, sent.extend)
        assert rec.aminer_cursor() == checkpoint
        rec.accepted(uncertain['event']['observation_id'])
        report = cycle(tmp_path, lab.now, rec, sent.extend)
        assert report['counts']['duplicate_skipped'] == 1
        assert report['counts']['hec_accepted'] == 1
    assert sent == [expected]


def test_parsing_diagnostic_and_future_record_replayed(tmp_path, lab):
    now = lab.now
    lab.lines.append((now-2, line(now-2, '{broken')))
    future = lab.add(now-1, now+5, 1)
    sent = []
    with Receipts(tmp_path/'db') as rec:
        report = cycle(tmp_path, now-60, rec, sent.extend)
        assert report['issues']['unparsed_json'] == 1
        assert report['issues']['aminer_future_deferred'] == 1
        assert 'through' not in rec.aminer_cursor()
        lab.now += 10
        assert cycle(tmp_path, lab.now, rec, sent.extend)['counts']['hec_accepted'] == 1
    assert sent == [future]
