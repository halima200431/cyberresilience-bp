"""Preserve the signed package's default rule-list declarations, not its log sources."""
from pathlib import Path
import re
import xml.etree.ElementTree as ET
base=Path('/opt/wazuh-package.conf').read_text()
base=re.sub(r'<\?xml[^>]*\?>','',base)
original=ET.fromstring('<root>'+base+'</root>')
p=Path('/var/ossec/etc/ossec.conf')
conf=ET.parse(p)
rs=conf.getroot().find('ruleset')
for item in original.findall('.//ruleset/list'):
    if item.text and not any(x.text==item.text for x in rs.findall('list')):
        ET.SubElement(rs,'list').text=item.text
conf.write(p,encoding='unicode')
