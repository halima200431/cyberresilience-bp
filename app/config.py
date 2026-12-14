"""Studio V6 navigation; business modules remain unchanged."""
from dataclasses import dataclass

@dataclass(frozen=True)
class Page:
    label: str
    key: str
    subtitle: str

PAGES = [
    Page('Accueil', 'home', 'Intelligence au service de la résilience.'),
    Page('Overview', 'overview', 'Une lecture partagée de votre posture de cyber-résilience.'),
    Page('IA & SOC', 'soc', 'Prédictions, surveillance et qualification : chaque signal conserve son sens.'),
    Page('Incidents', 'incidents', 'Retrouver les preuves, les décisions et la revue humaine.'),
    Page('GRC & OPA', 'grc', 'Relier les signaux cyber aux impacts métier et aux décisions.'),
    Page('Rapports', 'reports', 'Dossiers de preuve, traçabilité et rapports PDF par alerte ou incident.'),
    Page('Continuité', 'continuity', 'Comparer les délais historiques et explorer les hypothèses de reprise.'),
]
