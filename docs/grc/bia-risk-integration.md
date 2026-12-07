# RESILIX AI — Intégration BIA/GRC

**Responsable :** Ikram Laabouki

**Ticket Jira :** RESILIXAI-53

**Story :** RESILIXAI-47

**Branche de validation :** integration/bia-grc-53

## 1. Objectif

Associer les services bancaires simulés évalués dans la Business Impact Analysis (BIA) aux scénarios de risques identifiés dans le registre GRC.

Cette association permet d'enrichir les risques cyber avec les informations de criticité métier, les objectifs de reprise et les solutions temporaires de continuité d'activité.

## 2. Référentiels sources

| Fichier | Responsabilité | Contenu |
|---|---|---|
| grc/bia.csv | Module BIA | Services, impacts, criticités, RTO/RPO et solutions temporaires |
| grc/services.csv | Module GRC | Référentiel des services |
| grc/assets.csv | Module GRC | Inventaire des actifs |
| grc/risk_register.csv | Module GRC | Scénarios et évaluations des risques |

La validation initiale repose sur la contribution GRC du commit `d06f3fc`, intégrée localement dans la branche de validation via le commit `709c68a`.

## 3. Méthode de liaison

La liaison repose sur le champ commun `service_id`.

Une jointure dynamique associe chaque risque GRC à un service BIA unique.

Cette approche évite la duplication des identifiants de risques dans le fichier BIA et permet de prendre en compte les nouveaux risques sans modifier manuellement le référentiel BIA.

Le module fonctionne en lecture seule et ne modifie aucun fichier CSV source.

## 4. Associations validées

| Service | Criticité métier | RTO | RPO | Risques associés |
|---|---:|---|---|---|
| SVC-PORTAL-DEMO | 4/5 | 240 min | 60 min | RISK-001, RISK-002, RISK-003, RISK-010 |
| SVC-TRANSFER-DEMO | 5/5 | 60 min | 15 min | RISK-004, RISK-005, RISK-006 |
| SVC-REPORTING-DEMO | 2/5 | 1440 min | 480 min | RISK-007, RISK-008, RISK-009 |

Résultat : dix risques associés à trois services bancaires simulés.

Tous les objectifs RTO/RPO restent hypothétiques.

## 5. Implémentation

Le fichier `grc/bia_risk_link.py` expose les fonctions suivantes :

| Fonction | Responsabilité |
|---|---|
| load_records | Chargement et validation des champs CSV |
| unique_index | Vérification de l'unicité des identifiants |
| read_integer | Validation des valeurs numériques |
| build_risk_contexts | Construction des contextes de risques enrichis |
| get_risk_context | Recherche du contexte associé à un risque |
| main | Interface en ligne de commande |

Les scores et niveaux de risques sont conservés à partir du registre GRC. Aucun nouveau calcul de risque n'est effectué par le module BIA.

## 6. Exemple d'intégration SOAR

Le scénario RISK-001 correspond à une attaque DDoS simulée visant le portail de consultation bancaire.

Le contexte enrichi contient notamment :

```json
{
  "risk_id": "RISK-001",
  "service_id": "SVC-PORTAL-DEMO",
  "asset_id": "AST-001",
  "attack_type": "DDoS",
  "risk_score": 16,
  "risk_level": "critical",
  "business_criticality": 4,
  "rto_minutes": 240,
  "rpo_minutes": 60,
  "recovery_objectives_hypothetical": true,
  "human_approval_required": true,
  "simulation": true
}
```

Ce contexte enrichi est distinct du contrat JSON d'entrée des incidents.

La criticité métier, le niveau de risque GRC et la sévérité d'un incident constituent trois indicateurs distincts.

## 7. Contrôles de cohérence

Le module vérifie notamment :

- La présence des fichiers et des champs obligatoires.
- L'unicité des identifiants de services et de risques.
- L'existence des services associés aux risques.
- La couverture de tous les services BIA.
- Les bornes des valeurs numériques.
- Les niveaux de risques autorisés.
- Le caractère simulé des données.
- Le caractère hypothétique des objectifs de reprise.

Les tests d'intégration vérifient également la correspondance avec l'inventaire GRC, les relations entre actifs et services ainsi que la compatibilité avec l'exemple d'incident DDoS.

## 8. Utilisation

Depuis la racine du dépôt, vérifier l'ensemble des associations :

```powershell
python -m grc.bia_risk_link
```

Consulter le contexte d'un risque précis :

```powershell
python -m grc.bia_risk_link --risk-id RISK-001
```

Vérifier le rejet d'un identifiant inexistant :

```powershell
python -m grc.bia_risk_link --risk-id RISK-999
```

Cette dernière commande doit retourner une erreur contrôlée et un code de retour égal à 1.

## 9. Tests automatisés

Les tests spécifiques sont disponibles dans `tests/test_bia_risk_link.py`.

```powershell
python -m pytest tests/test_bia_risk_link.py -v
```

Pour exécuter l'ensemble des tests du projet :

```powershell
python -m pytest -v
```

Résultats obtenus le 7 décembre 2026 :

| Suite de tests | Tests réussis |
|---|---:|
| BIA | 32/32 |
| Contrat SOAR | 30/30 |
| MLflow | 3/3 |
| GRC | 33/33 |
| Intégration BIA/GRC | 35/35 |
| Total | 133/133 |

Les 27 sous-tests GRC ont également réussi.

Aucun échec n'a été constaté.

## 10. Intégrité des référentiels

Les empreintes SHA-256 des fichiers BIA et du registre GRC sont comparées avant et après l'exécution des fonctions de liaison.

Les tests négatifs utilisent exclusivement des fichiers CSV temporaires.

Les fichiers sources ne sont pas modifiés par le module.

## 11. Limites et hypothèses

Toutes les données sont fictives et réservées au prototype académique.

Les contrôles de cohérence avec l'inventaire GRC sont réalisés par les tests d'intégration et les validateurs GRC existants.

Le module de liaison ne remplace pas les mécanismes d'évaluation des risques d'Asma.

La validation actuelle est réalisée sur une branche d'intégration locale. La fusion définitive dépend de l'intégration officielle du module GRC.

Aucune décision PCA/PRA réelle n'est exécutée automatiquement.

## 12. Perspectives

Le contexte enrichi pourra être exploité ultérieurement par le backend, le moteur de politiques OPA/Rego et les workflows n8n.

L'intégration de bout en bout devra vérifier la réception des incidents, leur validation, l'enrichissement métier, les recommandations de crise, la validation humaine et la traçabilité des décisions.