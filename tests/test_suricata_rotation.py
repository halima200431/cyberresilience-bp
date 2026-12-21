import json

import pytest

from demo_lab.sensors import rotate_suricata as rotation
from demo_lab.sensors.forward_native_splunk import suricata_anchor


@pytest.mark.parametrize('acknowledged', [True, False])
def test_rotation_preserves_checkpoint_and_fails_closed(tmp_path, monkeypatch, acknowledged):
    folder = tmp_path/'suricata'
    folder.mkdir()
    active = folder/'eve.json'
    marker = folder/'rotation_boundary.json'
    original = b'old sample\nunread tail\n'
    active.write_bytes(original)
    offset = len(b'old sample\n')
    with active.open('rb') as stream:
        cursor = dict(identity=rotation.suricata_identity(stream), offset=offset,
                      anchor=suricata_anchor(stream, offset))
    monkeypatch.setattr(rotation, 'checkpoint', lambda _: cursor)
    monkeypatch.setattr(rotation, 'ROTATE_AT', 1)

    def docker(*args):
        if args[0] == 'inspect':
            return json.dumps([dict(Destination='/out', Type='bind', Source=str(folder))])
        if args[2] == 'suricatasc':
            return '{"return":"OK","message":{"commands":["reopen-log-files"]}}'
        pending = json.loads(marker.read_text())
        assert pending['state'] == 'ROTATING'
        assert pending['resume_epoch'] == 4102444799
        active.rename(folder/args[-2])
        if acknowledged:
            active.write_bytes(b'new sample\n')
        return json.dumps({'return': 'OK' if acknowledged else 'NOK'})

    monkeypatch.setattr(rotation, 'docker', docker)
    if acknowledged:
        assert rotation.rotate(tmp_path).startswith('eve.json.')
        assert active.read_bytes() == b'new sample\n'
    else:
        with pytest.raises(RuntimeError, match='not acknowledged'):
            rotation.rotate(tmp_path)
        with pytest.raises(RuntimeError, match='interrupted rotation'):
            rotation.rotate(tmp_path)
    state = json.loads(marker.read_text())
    assert (folder/state['archive']).read_bytes() == original
    assert state['state'] == ('ROTATED' if acknowledged else 'ROTATING')
