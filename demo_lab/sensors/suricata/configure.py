from pathlib import Path
import yaml
p=Path('/etc/suricata/suricata.yaml')
c=yaml.safe_load(p.read_text())
c['default-rule-path']='/var/lib/suricata/rules'
c['rule-files']=['suricata.rules']
c['default-log-dir']='/out'
c['outputs']=[{'eve-log':{'enabled':True,'filetype':'regular','filename':'eve.json','types':[{'alert':{'payload':False,'payload-printable':False,'packet':False,'metadata':False}},'stats']}}, {'stats':{'enabled':False}}]
c['stats']={'enabled':True,'interval':10}
c['pcap'] = [{'interface': 'default', 'snaplen': 65535, 'promisc': False}]
# No inline blocking or capture of payload to disk.
Path('/etc/suricata/resilix.yaml').write_text('%YAML 1.1\n---\n'+yaml.safe_dump(c,sort_keys=False))
