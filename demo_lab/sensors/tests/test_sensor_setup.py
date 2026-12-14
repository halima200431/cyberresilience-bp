import importlib.util
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
from types import SimpleNamespace
import xml.etree.ElementTree as ET

HERE=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(HERE))
import feed_bank as f
spec=importlib.util.spec_from_file_location('sensor_setup', HERE/'setup.py')
s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s)

def http(**changes):
    return dict(kind='http_access',component='nginx',simulation=True,timestamp='2026-12-14T15:00:00+00:00',peer_ip='172.23.0.1',method='GET',path='/accounts',protocol='HTTP/1.1',status=200,response_bytes=120,**changes)

class Tests(unittest.TestCase):
    def test_http_real_fields(self):
        obj=http(cookie='secret',password='secret')
        name,r=f.normalized(json.dumps(obj))
        self.assertEqual(name,'http.jsonl');self.assertNotIn('cookie',r);self.assertNotIn('password',r)
        self.assertIn('"GET /accounts HTTP/1.1" 200 120',f.apache_line(r))
    def test_application(self):
        name,r=f.normalized(json.dumps(dict(kind='application',component='resilix_bank',simulation=True,event='login_refused',reason_code='credentials',route='/login',password='secret')))
        self.assertEqual(name,'application.jsonl');self.assertNotIn('password',r)
    def test_ignore_other_source(self):
        self.assertIsNone(f.normalized('{"kind":"http_access","component":"other","simulation":true}'))
        self.assertIsNone(f.normalized('not JSON'))
    def test_refuse_query(self):
        obj=http();obj['path']='/accounts?token=x'
        self.assertIsNone(f.normalized(json.dumps(obj)))
    def test_invalid_status(self):
        obj=http();obj['status']=999
        with self.assertRaises(ValueError):f.apache_line(obj)
    def test_bank_binding(self):
        data={'Id':'test','State':{'Running':True},'Config':{'Labels':{'com.docker.compose.project':'resilix-demo-lab','com.docker.compose.service':'nginx'}},'NetworkSettings':{'Networks':{'resilix-demo-lab_bank_frontend':{'IPAddress':'172.20.0.2'},'resilix-demo-lab_bank_internal':{'IPAddress':'172.21.0.2'}}}}
        with patch.object(s,'docker',return_value=SimpleNamespace(stdout=json.dumps([data]))):
            self.assertEqual(s.bank_binding()['BANK_FRONT_IP'],'172.20.0.2')
        data['State']['Running']=False
        with patch.object(s,'docker',return_value=SimpleNamespace(stdout=json.dumps([data]))):
            with self.assertRaises(ValueError):s.bank_binding()
    def test_wazuh_xml(self):
        conf=ET.parse(HERE/'wazuh/ossec.conf').getroot()
        self.assertEqual(conf.findtext('active-response/disabled'),'yes')
        self.assertEqual(len(conf.findall('localfile')),3)
        ET.parse(HERE/'wazuh/local_rules.xml')
    def test_compose_boundaries(self):
        import yaml
        services=yaml.safe_load((HERE/'compose.yaml').read_text())['services']
        self.assertEqual(set(services),{'tstat','suricata','wazuh','aminer'})
        for svc in services.values():
            self.assertNotIn('ports',svc);self.assertFalse(svc.get('privileged',False));self.assertNotIn('docker.sock',str(svc))
        for n in ('tstat','suricata'):
            self.assertEqual(services[n]['network_mode'],'container:${BANK_NGINX_ID:?Run setup.py start first}')
        for n in ('wazuh','aminer'): self.assertEqual(services[n]['network_mode'],'none')

if __name__=='__main__':unittest.main()
