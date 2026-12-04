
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

- Producteur : backend FastAPI.
- Consommateur : workflow n8n.
- Méthode HTTP : POST.
- Endpoint : /webhook/resilix-incident
- Content-Type : application/json.
- Authentification : à définir avec l'équipe.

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
