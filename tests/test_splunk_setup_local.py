import importlib.util
import json
from pathlib import Path
import ssl
import sys
from unittest.mock import Mock, patch
import xml.etree.ElementTree as ET
import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('setup_local', ROOT / 'splunk/setup_local.py')
setup = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(setup)


def test_env_keeps_other_settings_and_removes_duplicates():
    result = setup.merge_env('\ufeff# comment\nAPI_TOKEN=keep\nSPLUNK_HEC_URL=old\nSPLUNK_HEC_URL=older\n', {'SPLUNK_HEC_URL':'new','API_PORT':'8010'})
    assert result.count('SPLUNK_HEC_URL=') == 1
    assert '# comment\nAPI_TOKEN=keep\nSPLUNK_HEC_URL=new\n' in result
    assert result.endswith('API_PORT=8010\n')


def test_atomic_env(tmp_path):
    p = tmp_path / '.env'
    setup.write_env(p, 'A=old\n')
    setup.write_env(p, 'A=new\n')
    assert p.read_text() == 'A=new\n'
    assert list(tmp_path.iterdir()) == [p]


def test_studio_wrapper_preserves_json():
    p = ROOT / 'splunk/dashboards/soc_overview_studio_v2.json'
    data = json.loads(p.read_text(encoding='utf-8-sig'))
    xml = ET.fromstring(setup.studio_xml(p))
    assert xml.attrib['version'] == '2'
    assert xml.findtext('label') == data['title']
    assert json.loads(xml.findtext('definition')) == data


def test_studio_cdata_and_xml_escaping(tmp_path):
    p = tmp_path / 'x.json'
    data = {'title':'A & B < C', 'description':'test ]]> sample'}
    p.write_text(json.dumps(data))
    xml = ET.fromstring(setup.studio_xml(p))
    assert xml.findtext('label') == data['title']
    assert json.loads(xml.findtext('definition')) == data


def test_mismatch_stops_before_sending_credentials():
    conn = Mock()
    conn.sock.getpeercert.return_value = b'other certificate'
    with patch.object(setup.http.client, 'HTTPSConnection', return_value=conn):
        with pytest.raises(setup.SetupError, match='TLS certificate mismatch'):
            setup.request(8089, '0'*64, '/services/server/info', auth='Basic secret')
    conn.request.assert_not_called()
    conn.close.assert_called_once()


def test_fixture_compatible_with_existing_publisher(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT/'splunk'))
    import publish_v81
    records = [json.loads(line) for line in setup.FIXTURE.read_text().splitlines() if line.strip()]
    env = [publish_v81.make_envelope(r, 'team-smoke-test', test_only=True) for r in records]
    assert len(env) == len({x['event']['score_id'] for x in env}) == 20
    assert all(x['event']['test_only'] and x['event']['simulation'] for x in env)
    assert all(x['time'] == x['event']['window_end'] for x in env)


def test_existing_objects_not_recreated():
    rest = Mock()
    def fake(path, form=None, missing=False):
        if '?count=0' in path:
            return {'entry':[{'name':'http://resilix-local','content':{'token':'12345678-1234-1234-1234-123456789abc','index':'resilix_alerts','disabled':False}}]}
        return {}
    rest.call.side_effect = fake
    assert setup.configure(rest, False).endswith('9abc')
    writes = [c for c in rest.call.call_args_list if len(c.args)>1 and c.args[1] is not None]
    assert len(writes) == 1 and writes[0].args[1]['enableSSL'] == '1'
