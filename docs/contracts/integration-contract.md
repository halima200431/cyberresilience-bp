# RESILIX AI - Contrat d'intégration v1.0 (proposition)

Story RESILIXAI-61, tickets 62 à 68. Statut : proposition à valider collectivement.
Ce document complète, sans les modifier, `incident.schema.json`, `soar-contract.md` et les politiques `grc/policies/`.
La version du message est `1.0`, celle de la politique OPA est `1.0.0` et celle de l'API est `v1`.

## Architecture et responsabilités

Le modèle ML produit une classe binaire et un score. Le SOC qualifie le résultat, associe un service de démonstration, fixe la sévérité et le type d'attaque s'il est connu. Le backend valide l'alerte et conserve ses identifiants. Le GRC associe un risque depuis le registre, puis OPA évalue l'incident. Si OPA recommande une revue de crise, le backend valide le contrat SOAR et transmet l'incident à n8n. n8n prépare la revue et renvoie un accusé de réception. Une personne habilitée enregistre ensuite une décision; aucune action réelle ne peut être exécutée. Le backend est le seul responsable des écritures dans SQLite; Streamlit consomme le backend. Les services ne sont pas implémentés par ce contrat.

| Module | Produit | Consomme |
|---|---|---|
| ML / XAI | classe, score d'attaque, version, référence SHAP facultative | modèle et variables locales |
| SOC | alerte qualifiée (alert.schema.json) | résultat ML, contexte simulé |
| GRC / OPA | association risque-service et recommandation | alerte, registre, opa-input.schema.json |
| SOAR / BCM | accusé et demande de décision humaine | incident.schema.json, BIA |
| Backend | validation, corrélation, persistance, erreurs | contrats des modules |

## Alerte qualifiée

`alert.schema.json` : Draft 2020-12, propriétés inconnues refusées. Tous les champs ci-dessous sont obligatoires sauf `explanation_ref`.

| Champ | Type / contrainte | Producteur / signification |
|---|---|---|
| schema_version | string = 1.0 | version du message |
| event_id | string non vide | corrélation de bout en bout |
| alert_id | string non vide | identifiant SOC unique |
| detector | random_forest, lstm, baseline | détecteur |
| model_version | string non vide | version du modèle ou des règles |
| predicted_label | ATTACK | alerte malveillante qualifiée; BENIGN ne crée pas d'alerte dans ce flux |
| attack_score | number [0,1] | score de classe attaque; pour RF, predict_proba classe 1; pas une probabilité calibrée ni une sévérité |
| severity | low, medium, high, critical | qualification SOC, jamais déduite automatiquement du score |
| service_id | identifiant du catalogue de démonstration | association SOC / métier |
| attack_type | string non vide | type qualifié ou UNKNOWN |
| attack_type_source | simulation_context, soc_qualification, unknown | provenance du type; unknown implique UNKNOWN |
| timestamp | date-time UTC suffixe Z | horodatage de l'événement |
| simulation | true (booléen) | périmètre académique |
| explanation_ref | string non vide, facultatif | identifiant opaque de preuve SHAP, jamais un chemin ou URL à ouvrir automatiquement |

Services autorisés : SVC-PORTAL-DEMO, SVC-TRANSFER-DEMO, SVC-REPORTING-DEMO (repris du contrat SOAR). Les références doivent aussi être vérifiées dans le catalogue et le registre par le backend. Le schéma seul ne garantit pas leur existence. Les champs sont proposés; aucune modification des modèles binaires. Pas de type DDoS prédit par RF : le scénario fixe ce type indépendamment.

## OPA : interface et adaptation

Contrat interne existant : `data.resilix.incident.decision`, version de politique 1.0.0.
Le backend projette exactement six champs : incident_id, risk_id (RISK- suivi de trois chiffres), service_id, attack_type, severity, simulation=true. Voir `opa-input.schema.json`.
En HTTP, envoyer `POST /v1/data/resilix/incident/decision` à OPA, avec le corps `{ "input": { ... } }`. Extraire la propriété `result` de la réponse HTTP, et valider sa structure via `opa-decision.schema.json` (décisions valides uniquement). Les champs obligatoires sont listés dans ces deux schémas. Le backend conserve event_id et alert_id par corrélation avec incident_id; OPA ne les retourne pas.

| Entrée severity du contrat commun | classification | escalation_required | recommended_action |
|---|---|---|---|
| low | normal | false | continue_monitoring |
| medium | high | false | request_analyst_review |
| high | high | false | request_analyst_review |
| critical | critical | true | request_crisis_review |

Rego accepte aussi normal et moderate, mais le contrat commun v1 utilise uniquement les quatre sévérités SOAR. Une entrée rejetée par Rego donne invalid / request_manual_review, input_valid=false : ce n'est pas une autorisation. Toute décision absente, invalide ou indisponible suspend l'escalade. Le backend vérifie aussi la correspondance des identifiants et de source_severity avec la requête. `execution_allowed=false` et `human_approval_required=true` dans toute décision utilisable. La criticité GRC est distincte de la sévérité SOC; ne pas modifier les règles existantes.

## FastAPI et n8n

Le document `openapi.json` spécifie les routes, méthodes, entrées/sorties et erreurs prévues. Les routes /api/v1/predict et /api/v1/explain pourront être ajoutées après accord sur le format des variables. Le Sprint 2 propose POST /api/v1/risks/evaluate, décrit dans openapi.json et docs/grc/risk-evaluation-api.md; son format reste soumis à revue collective. Cette route ne transmet aucune décision à n8n. Le serveur FastAPI n'est pas livré par cette story de définition.

n8n : `POST /webhook/resilix-incident`, JSON conforme à `incident.schema.json` existant (12 champs obligatoires). Aucun champ OPA supplémentaire n'est ajouté. Le backend n'envoie un incident que si une décision OPA valide et correspondante recommande request_crisis_review, avec escalation_required=true; le workflow_action du contrat SOAR reste request_crisis_review. L'accusé de réception reprend event_id, incident_id, status=accepted, simulation=true; il signifie uniquement prise en charge. Voir le contrat SOAR pour les champs détaillés. L'identité du décideur provient d'une authentification vérifiée, jamais d'un champ libre envoyé par le client. L'approbation humaine ne permet aucune exécution réelle.

## Erreurs et sécurité (comportements à implémenter)

`error.schema.json` définit l'enveloppe commune, y compris details (tableau éventuellement vide). 400 JSON malformé; 401 authentification absente/invalide; 403 droits insuffisants; 404 ressource ou référence inconnue; 409 identifiant réutilisé avec contenu différent; 422 contrat invalide; 500 erreur interne; 502 réponse amont incohérente; 503 dépendance indisponible. Ne jamais renvoyer de secret, trace interne ou données brutes dans les messages. FastAPI devra adapter ses erreurs par défaut à cette enveloppe; ce n'est pas encore fait.

Idempotence proposée : une alerte consolidée et un incident de revue par event_id en v1, identifiants uniques; même message JSON validé (égalité structurelle, pas ordre des clés) retourne la ressource ou l'accusé initial avec 200, contenu différent avec le même identifiant retourne 409. Écriture atomique et état persistant côté backend et déduplication côté n8n avant traitement. En cas d'échec de transmission, conserver l'incident et l'état pending, réessayer de manière contrôlée avec les mêmes identifiants; ne jamais inventer d'approbation. BIA indisponible : suspendre le traitement. Ces garanties sont des exigences de conception, pas des tests d'un service en fonctionnement.

Configuration proposée dans `.env.example` : jetons vides, URL locales. Backend protégé par Bearer (sauf /health), contrôle des rôles, identité individuelle vérifiée pour la décision humaine; un jeton de service partagé ne suffit pas pour cette dernière. n8n Header Auth X-Webhook-Token. OPA et SQLite non exposés publiquement. TLS et authentification adaptés si les composants communiquent hors localhost. Ne pas versionner `.env` ni les tokens réels. Tous les objets sont simulés, aucune exécution réelle. Authentification et noms de variables restent à approuver par l'équipe.

## Scénario commun et tests

`examples/golden-path.json` reprend exactement l'incident DDoS existant et ses identifiants. Le score 0.98 est une donnée de test synthétique, pas un résultat mesuré. Les objets alert, opa_input, expected_opa_decision, incident et expected_n8n_ack sont des fixtures; les champs expected sont des résultats attendus, non des preuves d'exécution réelle. L'identifiant RISK-001 est repris de la fixture SOAR; vérifier sa correspondance métier avec le registre avant intégration réelle.

Depuis la racine : `python -m pytest tests/test_integration_contracts.py -v`, puis `python -m pytest -q`. Si OPA est installé et accessible dans PATH, le test optionnel exécute réellement la politique Rego sur l'entrée commune et compare la décision. Sinon, il est marqué skipped. Les tests ne lancent pas FastAPI, Splunk ou n8n. Le catalogue BIA devra être renseigné avant la recette complète.

## Validation collective (RESILIXAI-63 et RESILIXAI-61)

| Responsable | Périmètre à confirmer | État initial |
|---|---|---|
| Halima | ML/XAI, contrat backend, tests et documentation | En attente de vérification locale |
| Hidaya | champs SOC, sévérité et routes d'alerte | En attente |
| Asma | projection OPA, références risque/service et décision | En attente |
| Ikram | format SOAR, webhook, authentification, accusé et décision humaine | En attente |

Consigner les validations réelles (nom, date, commentaire Jira ou PR, version) avant de clôturer RESILIXAI-61. Ne pas déduire une validation collective des tests automatiques.


## Extension RESILIXAI-69 — backend E0

`POST /api/v1/detections` uses `detection-request.schema.json` and `detection.schema.json`. It persists BENIGN and ATTACK; only ATTACK produces an alert using supplied SOC context. The existing qualified alert schema is unchanged. See `../backend-api.md`. Collective approval of the integration contract is not implied.

## Extension proposée RESILIXAI-145 — V8.1 surveillance

Contrat additif `surveillance.schema.json`, séparé des alertes qualifiées et des résultats RF. `POST /api/v1/surveillance` (Bearer) enregistre un score simulé, `GET` permet sa consultation paginée. `score_id`, `event_id` et `correlation_id` identifient la fenêtre dans le rejeu et reprennent le score_id Splunk; conserver le même run_id. Le service métier est fourni explicitement comme contexte fictif, non inféré. `decision_timestamp` est la fin logique de fenêtre lors du rejeu, pas l'heure réelle de calcul; `ingested_at` est attribué par le backend. Un score élevé ou maintenu demande une revue humaine, sans alerte ATTACK, incident, publication HEC ni appel GRC/OPA/n8n automatique. 201 à la création, 200 au rejeu identique, 409 si le même identifiant porte un contenu différent. La qualification et la promotion explicite vers le flux SOC restent à coordonner avec M1/GRC/SOAR. Validation collective requise.

## Extension proposée RESILIXAI-126 — SOC qualifié vers GRC

Le flux de surveillance V8.1 reste inchangé : il ne crée ni alerte ni incident automatiquement. Après qualification explicite par le SOC, l'extension additive du contrat d'alerte accepte `gradient_boosting`, `model_version=8.1`, `attack_type=WEB Reconnaissance` (libellé proposé), `attack_type_source=soc_qualification`. Le backend exige un score de surveillance prioritaire déjà enregistré et vérifie le service, le score, l'horodatage de fenêtre et `event_id=score_id=correlation_id`. Dans cette alerte qualifiée seulement, `attack_score` reprend le score de surveillance sans l'interpréter comme probabilité d'attaque ni déduire la sévérité. Le statut de surveillance ne change pas. Un jeton de service n'atteste pas l'identité humaine du qualificateur.

`POST /api/v1/grc/incidents/evaluate` (Bearer) reçoit `alert_id` et `incident_id` attribué par le backend. Il retrouve l'alerte enregistrée, réutilise la route de scoring Sprint 2 et renvoie `context`, `assessment`, `opa_decision`, `source_alert` et `soar_payload`. Ce dernier vaut null hors revue de crise; sinon il respecte exactement `incident.schema.json` (12 champs, aucune extension US-09). Les identifiants et timestamps sont repris sans transformation. La route ne persiste pas d'incident, ne publie pas vers n8n et ne déclenche aucune action réelle; ces responsabilités restent côté backend/SOAR. Le backend doit garantir l'association persistante incident/alerte et l'idempotence du transport lors de la recette. Les changements additifs de contrat et le libellé WEB doivent être approuvés avec M1/M2/M4.

## Extension Sprint 3 - Gestion des incidents et des decisions

### Interfaces finales

| Methode | Endpoint | Authentification |
| --- | --- | --- |
| POST | /api/v1/incidents | Bearer |
| GET | /api/v1/incidents/{incident_id} | Bearer |
| POST | /api/v1/incidents/{incident_id}/decision | Basic individuelle locale |
| GET | /api/v1/incidents/{incident_id}/status | Bearer |
| POST | /api/v1/incidents/{incident_id}/status | Bearer |

### Responsabilites

FastAPI est responsable de la persistance des incidents,
des statuts et des decisions humaines.

n8n orchestre les revues et transmet les statuts techniques.

Le backend determine l'identite du reviewer authentifie.
Le decider_id ne doit pas etre fourni librement par le client.

La date de decision enregistree est produite par le serveur.

### Statuts et decisions

Les statuts techniques et les decisions humaines
sont distincts.

Les decisions finales autorisees sont approved et rejected.

Les statuts techniques transmis par le workflow comprennent
awaiting_approval, expired et blocked.

Le backend controle les transitions, les identifiants,
les delais et les rejeux.

Une decision finale ne doit pas etre remplacee par
une decision contradictoire.

### Accuses de reception

Le workflow controle les reponses du backend et
la correlation des identifiants.

Verify Final Status verifie la reponse de synchronisation
finale avant de considerer celle-ci comme valide.

Une reponse invalide reste non confirmee.

### Contraintes

- simulation=true.
- execution_allowed=false.
- Aucune activation automatique reelle.
- Aucun secret dans les contrats ou les preuves.
- Authentification individuelle locale de demonstration.
- Pas de garantie de livraison exactly-once.

Cette extension decrit le prototype implemente au Sprint 3.
Les schemas et routes du backend constituent la reference
technique pour les champs et codes HTTP exacts.

