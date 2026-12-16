"""Pure Studio V6 palette and vector helpers. No network or API calls."""
from pathlib import Path
import json
import re
import base64

ASSETS = Path(__file__).resolve().parents[1] / 'assets'
PALETTES = json.loads((ASSETS / 'studio_palette.json').read_text(encoding='utf-8'))

def palette(theme):
    return PALETTES['dark' if theme == 'dark' else 'light']

def palette_css(theme):
    p = palette(theme)
    return ':root{' + ';'.join(f'{k}:{v}' for k,v in p.items()) + ';color-scheme:' + ('dark' if theme == 'dark' else 'light') + ';}'

def diagram_uri(theme):
    svg = (ASSETS / 'studio_orbit.svg').read_text(encoding='utf-8')
    p = palette(theme)
    svg = re.sub(r'var\((--[\w-]+)\)', lambda m: p[m[1]], svg)
    style = f'<style>.orbit{{fill:none;stroke:{p["--orange"]};stroke-width:1.4;stroke-dasharray:4 6}}.art-label{{font:750 13px Segoe UI,Arial,sans-serif;fill:{p["--ink"]}}}.art-small{{font:500 10px Segoe UI,Arial,sans-serif;fill:{p["--muted"]}}}.float{{animation:float 5s ease-in-out infinite}}@keyframes float{{50%{{transform:translateY(-6px)}}}}.pulse{{transform-origin:280px 210px;animation:pulse 3s ease-in-out infinite}}@keyframes pulse{{50%{{opacity:.5;transform:scale(1.035)}}}}@media(prefers-reduced-motion:reduce){{.pulse,.float{{animation:none}}}}</style>'
    svg = svg.replace('<defs>',style+'<defs>',1)
    return 'data:image/svg+xml;base64,' + base64.b64encode(svg.encode('utf-8')).decode('ascii')

STAGES = (
    ('Collecter','Journaux','Les observations du laboratoire sont normalisées. Le raccordement bancaire live reste à valider.','Overview',None),
    ('Détecter','RF E0 / V8.1','Les modèles analysent des données compatibles. Une prédiction ou priorité n’est pas automatiquement un incident.','IA & SOC','Surveillance SOC'),
    ('Qualifier','SOC','La qualification explicite attribue la gravité et conserve la provenance du signal.','IA & SOC','Surveillance SOC'),
    ('Évaluer','GRC / BIA','Les réponses GRC et BIA relient le risque aux services métier et à leurs objectifs de reprise.','GRC & OPA','Évaluation GRC / BIA'),
    ('Décider','OPA','La politique OPA recommande ou non une escalade ; aucune décision n’est inventée par l’interface.','GRC & OPA','Décisions OPA'),
    ('Orchestrer','SOAR','Le suivi distingue la livraison n8n, le workflow et la décision individuelle authentifiée.','Incidents','SOAR & revue humaine'),
    ('Reprendre','PCA / PRA','Les hypothèses de continuité sont comparées aux objectifs BIA ; aucune reprise réelle n’est déclenchée.','Continuité',None),
)
SUBVIEWS = {
    'IA & SOC': ('Surveillance SOC','Simulation RF / V8.1'),
    'Incidents': ('Dossiers & corrélation','SOAR & revue humaine'),
    'GRC & OPA': ('Évaluation GRC / BIA','Décisions OPA'),
}
