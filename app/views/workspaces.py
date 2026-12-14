"""Dispatch the preserved collective workflows to dedicated view modules."""
from app.views import soc, simulation, grc, soar, continuity
VIEWS={'SOC et IA':soc,'Scénarios de recette':simulation,'GRC / BIA / OPA':grc,'SOAR et revue humaine':soar,'Comparaison et RTO':continuity}
def render(page,api,alerts):
    VIEWS[page].render(api,alerts)
