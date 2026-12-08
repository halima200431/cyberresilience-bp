
# RESILIX AI - SOAR Integration Contract

## 1. Objectif

Ce document définit le contrat d'intégration entre le
backend FastAPI et le module SOAR basé sur n8n.

Le module SOAR assure la réception des incidents,
l'enrichissement par la BIA et la préparation des
recommandations de continuité d'activité PCA/PRA.

Le projet reste un prototype académique entièrement
simulé.

## 2. Version et statut

- Version du contrat : 1.0
- Norme : JSON Schema Draft 2020-12
- Statut : proposition techniquement testée
- Validation collective : en attente

## 3. Fichiers de référence

- incident.schema.json : contrat des incidents entrants.
- examples/incident-ddos.json : exemple d'incident.
- tests/test_soar_contracts.py : tests automatisés.
- grc/bia.csv : référentiel des services métier.

## 4. Interface entrante proposée

- Producteur cible : backend FastAPI.
- Consommateur : workflow n8n.
- Méthode HTTP : POST.
- Chemin du webhook : resilix/incident.
- Endpoint de test : /webhook-test/resilix/incident.
- Endpoint prévu après publication : /webhook/resilix/incident.
- Content-Type : application/json.
- Authentification : aucune pour les tests locaux uniquement ; mécanisme à définir avec l'équipe avant l'intégration.

Le webhook local a été configuré et testé dans le cadre de RESILIXAI-56.

Le workflow reste volontairement non publié. L'intégration effective avec le backend FastAPI reste à réaliser.

Le chemin définitif et le mécanisme d'authentification devront être validés collectivement.

## 5. Champs du contrat

| Champ | Type | Description |
|---|---|---|
| schema_version | string | Version du contrat |
| event_id | string | Identifiant unique de l'événement |
| incident_id | string | Identifiant de l'incident |
| alert_id | string | Référence de l'alerte SOC |
| risk_id | string | Référence du risque GRC |
| service_id | string | Identifiant du service BIA |
| attack_type | string | Type d'attaque |
| severity | string | Sévérité de l'incident |
| workflow_action | string | Action demandée |
| timestamp | string | Horodatage UTC de l'événement |
| human_approval_required | boolean | Validation humaine obligatoire |
| simulation | boolean | Caractère simulé de l'incident |

Tous les champs sont obligatoires.

## 6. Services bancaires autorisés

| Identifiant | Service |
|---|---|
| SVC-PORTAL-DEMO | Portail de consultation bancaire |
| SVC-TRANSFER-DEMO | API de virements simulée |
| SVC-REPORTING-DEMO | Reporting interne |

Ces identifiants doivent être cohérents avec le
référentiel BIA et le registre des risques GRC.

## 7. Règles de validation

- La version du contrat doit être 1.0.
- Les identifiants ne doivent pas être vides.
- Le service doit appartenir au catalogue BIA.
- Les sévérités autorisées sont low, medium, high
  et critical.
- L'horodatage doit être valide et exprimé en UTC.
- L'action autorisée est request_crisis_review.
- human_approval_required doit être true.
- simulation doit être true.
- Les propriétés inconnues sont refusées.

## 8. Workflow cible

1. Réception de l'incident depuis FastAPI.
2. Validation du contrat JSON.
3. Contrôle des doublons à partir de event_id.
4. Récupération des données BIA du service concerné.
5. Exploitation de la décision GRC/OPA.
6. Préparation d'une recommandation PCA/PRA.
7. Demande de validation humaine.
8. Transmission de la décision au backend.
9. Enregistrement de la décision par le backend.

La réception d'un incident ne signifie pas
l'approbation ou l'activation d'un PCA/PRA.

## 9. Réponse n8n proposée

Après validation et prise en charge de l'incident,
n8n pourra retourner un accusé de réception.

Exemple :

{
  "event_id": "EVT-001",
  "incident_id": "INC-001",
  "status": "accepted",
  "simulation": true
}

Le statut accepted indique uniquement la prise
en charge du message, et non une décision humaine.

## 10. Validation humaine

La décision humaine devra contenir au minimum :

- L'identifiant de l'incident.
- L'identité vérifiée du décideur.
- La décision : approved ou rejected.
- La justification de la décision.
- L'horodatage UTC.

Le format définitif et l'endpoint de transmission
seront validés avec l'équipe backend.

Aucune activation réelle ou automatique d'un
PCA/PRA n'est autorisée.

## 11. Gestion des erreurs prévue

| Situation | Comportement attendu |
|---|---|
| JSON invalide | Rejet du message |
| Service inconnu | Rejet et journalisation |
| Evénement dupliqué | Aucun traitement supplémentaire |
| BIA indisponible | Suspension du traitement |
| OPA indisponible | Aucune décision inventée |
| Approbation refusée | Aucune activation |
| Backend indisponible | Conservation de l'état et réessai contrôlé |

## 12. Sécurité et traçabilité

- Les secrets ne doivent jamais être versionnés.
- Les interfaces doivent être authentifiées.
- Les échanges doivent conserver les identifiants
  de corrélation.
- Le backend est responsable des écritures dans
  la base SQLite commune.
- Les décisions humaines doivent être traçables.
- Les données restent entièrement fictives.

## 13. Tests automatisés

Installation :

    python -m pip install -r requirements.txt

Exécution :

    python -m pytest tests/test_soar_contracts.py -v

Résultat obtenu :

- 30 tests exécutés.
- 30 tests réussis.
- 0 échec.

## 14. Limites actuelles

Cette contribution concerne uniquement la définition
et la validation du contrat JSON entrant.

Le webhook n8n, la déduplication persistante,
l'authentification, l'intégration BIA, les échanges
FastAPI et la validation humaine ne sont pas encore
implémentés dans cette contribution.

Les formats de réponse et de décision humaine
restent des propositions à valider collectivement.

## 15. Validation du scénario DDoS — RESILIXAI-57

Le fichier `examples/incident-ddos.json` constitue l'événement de référence pour les tests du workflow SOAR.

### Contexte du scénario

- Événement : EVT-001.
- Incident : INC-001.
- Alerte SOC : ALT-001.
- Type d'attaque : DDoS.
- Service : SVC-PORTAL-DEMO.
- Risque GRC : RISK-001.
- Actif : AST-001.
- Sévérité de l'incident : critical.
- Score de risque GRC : 16/25.
- Criticité métier BIA : 4/5.
- RTO hypothétique : 240 minutes.
- RPO hypothétique : 60 minutes.

### Résultats de validation

Les vérifications réalisées le 7 décembre 2026 confirment :

- La conformité de l'événement au contrat JSON version 1.0.
- La présence des douze champs obligatoires.
- La cohérence avec les référentiels BIA et GRC.
- La réception des douze champs dans le webhook n8n.
- Le retour d'une réponse HTTP 200 au format JSON.
- La réussite des 30 tests du contrat SOAR.
- La réussite des 35 tests d'intégration BIA/GRC.

Total : 65 tests réussis, aucun échec.

### Références

- `docs/contracts/examples/incident-ddos.json`
- `docs/contracts/incident.schema.json`
- `tests/test_soar_contracts.py`
- `tests/test_bia_risk_link.py`
- `grc/bia.csv`
- `grc/risk_register.csv`
- `soar/workflows/incident-intake.json`
- `docs/evidence/soar/05_webhook_received_payload.png`
- `docs/evidence/soar/RESILIXAI-56-validation.txt`

### Limites

L'événement est entièrement fictif. Son horodatage et ses identifiants sont des valeurs de test reproductibles.

La validation du contrat est actuellement réalisée par les tests Python. La validation automatique dans n8n, la déduplication persistante, la classification et l'approbation humaine effective restent à implémenter.

Aucune attaque DDoS réelle ni activation réelle du PCA/PRA n'est exécutée.
