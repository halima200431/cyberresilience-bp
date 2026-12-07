# RESILIX AI — Méthodologie d'évaluation des risques cyber

**Responsable :** Asma Bensassi Nour

**Tickets :** RESILIXAI-36, RESILIXAI-37, RESILIXAI-38, RESILIXAI-39

## 1. Objectif

Construire un registre structuré permettant l'identification, l'analyse, l'évaluation et la préparation du traitement des risques cyber associés aux services bancaires simulés.

La méthodologie est inspirée des principes de gestion des risques d'ISO/IEC 27005.

## 2. Périmètre

- Trois services bancaires simulés.
- Neuf actifs informatiques.
- Dix scénarios de risques cyber.

## 3. Échelle de probabilité

| Note | Niveau |
|---|---|
| 1 | Très rare |
| 2 | Peu probable |
| 3 | Possible |
| 4 | Probable |
| 5 | Très probable |

L'estimation repose sur l'exposition hypothétique de l'actif, les menaces et les vulnérabilités identifiées.

## 4. Échelle d'impact

| Note | Niveau |
|---|---|
| 1 | Négligeable |
| 2 | Mineur |
| 3 | Modéré |
| 4 | Majeur |
| 5 | Très grave |

L'impact tient compte des conséquences potentielles sur la confidentialité, l'intégrité, la disponibilité et les activités métier.

La criticité du service issue de la BIA constitue un élément de contexte. Elle n'est pas systématiquement identique à l'impact du scénario de risque.

## 5. Calcul de la criticité

Score de risque = Probabilité × Impact.

| Score | Niveau |
|---|---|
| 1 à 5 | Faible — low |
| 6 à 10 | Modéré — moderate |
| 11 à 15 | Élevé — high |
| 16 à 25 | Critique — critical |

Les échelles et seuils sont définis pour les besoins du projet académique.

## 6. Traitement des risques

Les stratégies de traitement prises en charge sont :

- Mitigate : réduire le risque.
- Avoid : éviter le risque.
- Transfer : transférer le risque.
- Accept : accepter le risque.

La stratégie initiale proposée pour les dix scénarios est la réduction du risque.

Chaque risque possède un propriétaire fonctionnel simulé et des mesures de sécurité proposées.

Les risques restent ouverts tant que leur traitement et l'efficacité des mesures ne sont pas validés.

## 7. Structure du registre

Le fichier risk_register.csv contient 22 champs couvrant l'identification des risques, l'analyse qualitative, l'évaluation quantitative ordinale, le traitement et le contexte de simulation.

Les identifiants risk_id, service_id et asset_id assurent la traçabilité entre les composants.

Les champs probability_rationale et impact_rationale documentent les justifications des évaluations.

## 8. Distribution initiale attendue

- Risques critiques : 3.
- Risques élevés : 4.
- Risques modérés : 3.
- Risques faibles : 0.

## 9. Automatisation et validation

Le script assess_risks.py permet de calculer automatiquement les scores et les niveaux de risques ainsi que de vérifier la cohérence des évaluations.

Le mode --apply enrichit le registre.

Le mode --check valide le registre sans modifier les données.

Les tests automatisés couvrent les calculs, les seuils de criticité, les données invalides et la présence des informations de traitement.

## 10. Intégration

Le registre prépare l'intégration avec le SOC, le module IA/XAI, la BIA, le PCA/PRA et le moteur de politiques OPA/Rego.

L'harmonisation des labels d'attaque et la validation de bout en bout restent nécessaires.

## 11. Hypothèses et limites

Les actifs, menaces, vulnérabilités, évaluations et propriétaires sont hypothétiques.

L'évaluation concerne les risques inhérents. Aucun risque résiduel n'est calculé en l'absence de preuves relatives à l'efficacité des contrôles.

Les mesures proposées ne sont pas considérées comme déployées.

La méthodologie ne constitue ni un audit réel de Banque Populaire ni une attestation de conformité ISO/IEC 27005.