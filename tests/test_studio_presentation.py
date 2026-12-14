"""Pure presentation checks; no Streamlit runtime or network needed."""
import base64
import re
import xml.etree.ElementTree as ET
from pathlib import Path
import pytest
from app.components.presentation import palette, palette_css, diagram_uri, STAGES, SUBVIEWS
from app.config import PAGES

@pytest.mark.parametrize('theme',['light','dark'])
def test_vector_is_valid_and_centered(theme):
    uri=diagram_uri(theme)
    svg=base64.b64decode(uri.split(',',1)[1]).decode('utf-8')
    root=ET.fromstring(svg)
    assert root.attrib['viewBox']=='0 0 560 420'
    ns={'s':'http://www.w3.org/2000/svg'}
    halo=root.find("s:circle[@class='hero-halo']",ns)
    assert (halo.attrib['cx'],halo.attrib['cy'])==('280','210')
    for ellipse in root.findall('s:ellipse',ns):
        assert (ellipse.attrib['cx'],ellipse.attrib['cy'])==('280','210')
    assert 'var(--' not in svg and '<script' not in svg and 'data-go=' not in svg

@pytest.mark.parametrize('theme',['light','dark'])
def test_palette_resolves(theme):
    p=palette(theme)
    assert all(k in p for k in ['--bg','--ink','--orange','--cta','--white','--muted','--border'])
    assert f'color-scheme:{theme}' in palette_css(theme)
    def lum(hexcolor):
        rgb=[int(hexcolor[i:i+2],16)/255 for i in (1,3,5)]
        rgb=[v/12.92 if v<=.04045 else ((v+.055)/1.055)**2.4 for v in rgb]
        return sum(v*w for v,w in zip(rgb,(.2126,.7152,.0722)))
    a,b=sorted([lum(p['--bg']),lum(p['--ink'])]);assert (b+.05)/(a+.05)>=4.5
    assert palette('invalid')==palette('light')

def test_all_architecture_links_resolve_to_existing_views():
    assert [p.label for p in PAGES]==['Accueil','Overview','IA & SOC','Incidents','GRC & OPA','Rapports','Continuité']
    for name,sub,desc,page,view in STAGES:
        assert page in [p.label for p in PAGES]
        if view:assert view in SUBVIEWS[page]
    assert 'Simulation RF / V8.1' in SUBVIEWS['IA & SOC']
    assert 'SOAR & revue humaine' in SUBVIEWS['Incidents']
    assert 'Décisions OPA' in SUBVIEWS['GRC & OPA']

def test_themes_distinct():
    assert palette('light')['--bg']!=palette('dark')['--bg']
    assert diagram_uri('light')!=diagram_uri('dark')
