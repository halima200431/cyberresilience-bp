# Orchestration SOAR — RESILIXAI-127

État du 14 décembre 2026. Travail sur `feature/soar-integration-sprint3`.
L'export reste **inactif, non publié et réservé à des incidents simulés**.
Après réimportation dans n8n 2.49.9, l'utilisatrice confirme les essais locaux
réels du formulaire. Le moteur n8n est réel ; les incidents et actions bancaires
restent fictifs. Aucun test n'est relancé pour cette finalisation documentaire.
La partie SOAR compatible avec les interfaces présentes est implémentée.
L'US ne peut pas être déclarée intégrée de bout en bout : l'attribution humaine
vérifiée, la transmission et la persistance métier restent bloquées côté interfaces.

**Évolution backend après `157765a` :** la création/lecture d'incident, son stockage
et un dispatch local après création avec activation explicite sont maintenant
implémentés. Le POST de décision existe mais refuse toute identité non vérifiée.
Les callbacks de statuts et le handoff restent bloqués selon le choix de
l'utilisatrice. Voir le [périmètre backend actuel](backend-soar-integration.md)
et sa [validation](../evidence/soar/RESILIXAI-155-159-160-backend-validation.md).
Les essais manuels n8n décrits ci-dessous précèdent ce nouveau chemin backend.

**Recette backend réelle du 14 décembre :** RESILIXAI-155 est techniquement
réussie, sous réserve de validation collective. L'utilisatrice rapporte le
critique `INC-S3-DISPATCH-4dda1bfc` en HTTP 201, accepted/acknowledged,
error_code=None, en 3,479 secondes, puis rejeu HTTP 200 ; elle confirme
manuellement le dispatch automatique et le formulaire fonctionnel.
Pour `INC-S3-HIGH-640b8216`, escalation_required=false et soar_payload=null,
avec création de revue non critique rejetée en HTTP 422. Avec webhook indisponible,
`INC-S3-FAIL-fd3fee56` est conservé en HTTP 201, failed/dispatch_failed,
SOAR_HTTP_ERROR après 1,083 seconde, puis rejeu HTTP 200.
Les deux incidents persistés restent consultables après redémarrage de FastAPI,
leurs rejeux donnent HTTP 200 et l'audit final compte exactement une réservation
dispatching par incident. Ces résultats sont rapportés, sans capture ou sortie
brute inventée ; le [relevé détaillé](../evidence/soar/RESILIXAI-155-159-160-backend-validation.md)
distingue observations HTTP/SQLite et confirmations manuelles.
La création explicite reste nécessaire, sans garantie générale de traitement
exactement une fois dans n8n ni reprise automatique après livraison incertaine.
159 et 160 ne sont pas déclarés terminés. Aucun test n'est relancé ici.

## Contrats examinés avant modification

- `docs/contracts/incident.schema.json` : entrée stricte de douze champs, inchangée.
- `docs/contracts/opa-decision.schema.json` : décision OPA v1.0.0, inchangée.
- `docs/contracts/error.schema.json` : enveloppe d'erreur, inchangée.
- `docs/contracts/openapi.json` : `WebhookAck`, `HumanDecisionRequest`, `HumanDecision`.
- `api/soc_grc.py` : `SocEvaluationRequest` et `SocEvaluationResponse` réellement servis.
- `api/grc_schemas.py`, `api/risk_evaluation_schemas.py` : contexte BIA et évaluation.
- `api/main.py`, `api/database.py` : routes et persistance réellement implémentées.
- `docs/grc/soc-grc-integration.md`, `docs/grc/risk-evaluation-api.md` et le workflow Sprint 2.

Les documents historiques de contrat indiquent encore « proposition » ou
« validation collective en attente ». Ce changement respecte leurs structures ;
il ne prétend pas obtenir une validation collective par des tests techniques.
Les intitulés des tickets 127, 154–160 et 165–166 ont été consultés dans Jira
en lecture seule. Aucun ticket n'a été modifié ou clôturé.

## Réutilisation du workflow

`soar/workflows/incident-intake.json` conserve les 21 nœuds et leurs identifiants
du Sprint 2. Six nœuds sont ajoutés : préparation d'une erreur de disponibilité,
préparation d'une erreur de contrat, réponse d'erreur de dépendance, deux
préparations du retour backend et routage de l'état initial. Total : **27 nœuds**.

Le webhook `POST /webhook-test/resilix-incident` garde Header Auth, la validation
du message strict et les réponses `WebhookAck` à quatre champs. Le formulaire
garde Basic Auth, la justification obligatoire et l'attente de cinq minutes.
Aucun credential propre à une instance n'est inclus dans l'export.

Chemin principal :

1. Valider l'incident et conserver ses identifiants sans les régénérer.
2. Attribuer uniquement une priorité d'affichage issue de la sévérité SOC.
3. Appeler **une seule fois** `POST /api/v1/grc/incidents/evaluate` avec
   `alert_id` et `incident_id` ; authentification Bearer existante.
4. Vérifier le contexte et l'évaluation, la corrélation de `source_alert` avec
   le message reçu, puis la décision OPA et la projection `soar_payload`.
5. Utiliser `escalation_required` de la décision validée pour choisir le parcours.
6. Si nécessaire, présenter BIA, recommandation et motif OPA, puis attendre la
   décision humaine. Sinon, terminer sans ouvrir le formulaire de crise.
7. Préparer les objets de retour et conserver `delivery_status=not_sent`.

`Identify Business Service` appelle désormais le connecteur SOC–GRC. Le nœud
historique `Evaluate OPA Policy` devient un nœud Code qui sélectionne la décision
de cette même réponse. Il n'effectue plus de second appel HTTP à OPA.

Le SOAR ne multiplie pas probabilité et impact, ne déduit aucun niveau de risque
du score ML et n'applique aucun seuil de risque. Il copie `assessment.risk_score`
et `assessment.risk_level`. Le champ historique `risk_level` conserve la valeur
de `context` ; `risk_assessment_level` est la référence présentée au décideur.
La conversion lexicale `moderate` → `medium` sert uniquement au contrôle de
cohérence entre les deux contrats existants. La table de vérification OPA reprend
les contraintes du schéma v1 ; elle ne produit pas de décision de secours.

Le connecteur FastAPI réutilise son moteur GRC et appelle OPA lors de la requête.
Il ne propose pas la lecture d'une évaluation déjà persistée par `incident_id`.
L'absence de recalcul est donc garantie **dans n8n** ; la consommation d'un
snapshot GRC/OPA précédemment enregistré nécessite encore une interface backend.

## Prérequis et compatibilité Sprint 2

L'alerte SOC qualifiée doit déjà exister dans FastAPI, et ses données doivent
correspondre à l'incident. Le backend est responsable de l'attribution de
`incident_id`. Pour V8.1, le score de surveillance doit aussi être enregistré et
la qualification SOC explicite doit précéder l'alerte. Le workflow ne promeut
jamais automatiquement un score de surveillance.

Les incidents DDoS historiques restent acceptés avec leurs douze champs, après
enregistrement de l'alerte de `golden-path.json`. Une démonstration Sprint 2 qui
envoyait un incident seul doit désormais préparer cette alerte. Les anciennes
routes GRC et OPA restent disponibles et n'ont pas été modifiées.

Dans n8n local : importer le JSON dans une copie temporaire non publiée, choisir
un chemin de test distinct et associer les credentials Header Auth, Bearer et
Basic Auth locaux. L'URL backend reste celle du Sprint 2,
`http://host.docker.internal:8000`, à adapter si la topologie change.
Ne pas publier le workflow pour exécuter les tests de démonstration.

## Validation humaine — RESILIXAI-159

`approved` et `rejected` nécessitent une justification non vide. Le workflow
conserve les dates UTC de demande, d'expiration, de soumission et de fin.
Une soumission invalide ou arrivée à/après l'expiration bloque la décision,
même si elle porte une date de soumission antérieure. Un refus ne produit aucune
activation. Une approbation ne produit que `approved_simulation`.

Basic Auth partagé protège le formulaire local ; il ne prouve pas l'identité
individuelle. `identity_verified` reste toujours `false`. Aucun `decider_id`
n'est inventé. L'attribution individuelle demandée par l'US est donc **non satisfaite**
jusqu'à l'intégration de l'authentification et des habilitations du backend.

Dans tous les résultats et retours préparés : `simulation=true`,
`human_approval_required=true`, `execution_allowed=false`,
`automatic_activation=false`.

## Retour backend préparé — RESILIXAI-160

Deux nœuds Code distincts préparent le même objet **interne** `backend_handoff` :

- `Prepare Initial Backend Handoff` prépare l'attente humaine, la non-escalade
  ou les erreurs de dépendance, puis rejoint `Route Initial State` et la réponse
  HTTP initiale correspondante.
- `Prepare Final Backend Handoff` reçoit les résultats d'approbation, de rejet,
  de saisie invalide ou d'expiration. Ce nœud est terminal, sans aucune sortie.

Les deux nœuds conservent le même code de préparation ; un test vérifie leur
équivalence. Ils ne partagent aucune continuation vers une réponse HTTP.

| Élément | Contrat / comportement |
|---|---|
| `correlation` | Les cinq identifiants incident, événement, alerte, risque et service |
| `decision_request` | Requête proposée uniquement après une décision humaine locale valide |
| `workflow_state` | Snapshot interne des statuts et horodatage ; aucun contrat de transport n'est inventé |
| `error_response` | Enveloppe conforme à `error.schema.json`, ou null |
| `identity_verified` | false |
| `transmission_allowed` | false |
| `delivery_status` | not_sent |

La requête de décision préparée utilise la route **proposée**
`POST /api/v1/incidents/{incident_id}/decision`. Son corps contient exactement
`decision`, `reason`, `timestamp`, `simulation`, conformément à
`HumanDecisionRequest`. Aucun champ d'identité n'est envoyé. L'objet complet
`HumanDecision` n'est pas construit : seul un backend authentifiant réellement
une personne pourra attribuer `decider_id` et enregistrer la décision.

La requête reste bloquée même après une approbation locale. La route backend
prévue est désormais enregistrée mais retourne 403 faute d'identité individuelle.
Aucun nœud HTTP
n'appelle cette route, et aucun envoi ni réessai automatique n'est activé.
Les erreurs de validation à l'entrée renvoient directement l'enveloppe 422,
sans attribuer une corrélation fiable à un message invalide.

## Correction structurelle du Wait — 14 décembre 2026

L'essai réel signalé sur n8n 2.49.9 recevait correctement l'incident et répondait
HTTP 200, mais l'ouverture du formulaire échouait avec
`Unused Respond to Webhook node found in the workflow`.

La préparation partagée des états initiaux et finaux créait un chemin structurel
des résultats humains vers `Respond Accepted`, `Respond No Escalation` et
`Respond Dependency Error`. Il existait un cycle passant par le Wait, même si
les valeurs de statut empêchaient les tests simulés de suivre ce cycle.

Après correction, le seul trajet aval du Wait est :

```text
Wait - Human Approval
  → Validate Human Decision → Route Human Decision
    → Record Approved Decision / Record Rejected Decision / Block Invalid Decision
      → Prepare Final Backend Handoff → fin
```

Les résultats humains ne rejoignent plus le routeur initial. Les tests inspectent
toutes les branches et tous les ports, sans tenir compte des conditions : graphe
acyclique et aucun `Respond to Webhook` atteignable après le Wait. Les paramètres
des 26 nœuds précédents, les réponses HTTP et le code de validation sont conservés.
L'ajout d'un handoff terminal ne produit aucun envoi backend.

Après réimportation du workflow corrigé dans n8n 2.49.9, l'ouverture du formulaire,
l'approbation, le rejet et l'expiration après cinq minutes sont confirmés comme
réussis par l'utilisatrice. Cette confirmation manuelle complète les tests
automatisés ; elle n'est pas présentée comme une observation directe de l'agent
ni comme une preuve d'attribution nominative ou de persistance backend.
Voir la [preuve du correctif](../evidence/soar/RESILIXAI-127-wait-graph-fix.md)
pour les résultats, leur provenance et la procédure de reproduction locale.

## Validation locale consolidée

| Source | Résultats fournis |
|---|---|
| Intégration locale rapportée par l'utilisatrice | FastAPI/GRC/OPA réussie ; workflow corrigé réimporté dans n8n 2.49.9 |
| Sorties PowerShell rapportées par l'utilisatrice | Webhook critique HTTP 200/ACK conforme ; high : escalation_required=false, recommended_action=request_analyst_review, soar_payload=null ; payload incomplet HTTP 422/VALIDATION_ERROR avec détails des champs manquants |
| Confirmations manuelles de l'utilisatrice | Formulaire ouvert, approbation, rejet et expiration après cinq minutes réussis |
| Tests automatisés précédemment exécutés par l'agent | 73 tests SOAR ; 537 tests applicatifs réussis, 2 ignorés et 27 sous-tests réussis avec option OPA live |

Les nouvelles sorties PowerShell brutes, captures, dates d'exécution et
identifiants de run ne sont pas fournis. Seul le relevé communiqué est consigné.
Le résultat high est une décision backend ; il ne constitue pas à lui seul une
preuve d'exécution complète du parcours high dans le runtime n8n. Les tests
automatisés couvrent ce parcours dans le simulateur. Aucun nouveau résultat
d'indisponibilité backend/OPA dans n8n réel n'est ajouté.

Le [bilan des neuf sous-tâches](../evidence/soar/RESILIXAI-127-validation.md)
distingue les validations locales des critères non satisfaits. RESILIXAI-155
dispose désormais d'une recette technique réussie du dispatch backend, sous
réserve de validation collective ; RESILIXAI-159 reste bloquée
pour l'identité vérifiée et RESILIXAI-160 partielle pour les retours et décisions.
L'US n'est pas déclarée entièrement terminée et aucun statut Jira n'est modifié.

## Erreurs et traçabilité

| Situation | Réponse / résultat |
|---|---|
| Contrat incident invalide | 422, `VALIDATION_ERROR`, aucun appel backend |
| Appel FastAPI en échec, timeout, référence inconnue ou authentification backend refusée | 503, `SERVICE_UNAVAILABLE`, aucune revue humaine |
| Réponse GRC/BIA/OPA invalide ou non corrélée | 502, `UPSTREAM_ERROR`, aucune revue humaine |
| Décision humaine invalide | Accusé initial déjà envoyé ; état final blocked, erreur interne préparée |
| Délai humain expiré | Accusé initial déjà envoyé ; état final expired, erreur interne préparée |

Les erreurs techniques HTTP sont volontairement normalisées à la frontière
SOAR : leur corps, les headers, l'URL de reprise et le message brut ne sont pas
copiés dans le retour préparé. Le timeout de l'appel est de dix secondes.
Il n'existe pas de décision OPA de remplacement si le backend est indisponible.

Les statuts n8n restent dans les données de l'exécution, sans callback approuvé.
Le backend conserve désormais les incidents et ses propres états de livraison
dans SQLite, sans prétendre connaître les décisions ou expirations du formulaire.
Les paramètres de conservation de l'export restent désactivés.
Cela réduit l'historique disponible et ne garantit ni suppression physique
ni audit immuable. Une exécution
active peut toujours contenir les headers du webhook et l'URL de reprise ;
ne jamais exporter ses données brutes ou une capture contenant ces informations.
`backend_handoff` n'est ni une file d'envoi persistante ni une preuve de livraison.

## Interfaces manquantes et responsabilités

1. Validation collective de la recette technique 155 réussie du 14 décembre ;
   l'évaluation SOC–GRC reste sans dispatch et la création de l'incident reste explicite.
2. Lecture d'un snapshot GRC/OPA déjà persisté, si l'on souhaite éviter une
   nouvelle évaluation backend à réception dans n8n.
3. Authentification individuelle et rôles : le POST de décision prévu est
   implémenté en refus explicite tant qu'aucun fournisseur n'est validé.
4. Contrat et endpoint pour statuts, erreurs, audit et accusé de livraison backend.
5. Déduplication n8n et stratégie de reprise après erreur : les réservations
   persistantes backend empêchent déjà un deuxième envoi automatique ; elles
   ne garantissent pas une livraison exactement une fois.
6. Preuves de livraison/persistance et audit nominatif à fournir après intégration
   des interfaces absentes. La recette locale du formulaire est désormais confirmée
   par l'utilisatrice, sans preuve de ces capacités backend.

Ces éléments relèvent de la coordination backend/SOAR ; le présent changement
ne duplique ni SQLite, ni les routes FastAPI, ni le moteur GRC/BIA, ni les règles OPA.

## Vérifications reproductibles

```powershell
.venv\Scripts\python.exe -m pytest tests/test_soar_workflow.py -q
.venv\Scripts\python.exe -m pytest tests/ -q
```

Node.js doit être disponible dans PATH. Le simulateur
`tests/soar_workflow_runner.cjs` exécute les véritables sources Code et les
expressions IF/Switch/réponses du JSON versionné. Il substitue HTTP et Wait et ne
valide pas l'authentification, le rendu du formulaire, les credentials, l'import
ou la persistance du runtime n8n. Quatre tests traversent FastAPI réel en mémoire
et une base SQLite temporaire, puis injectent sa réponse dans le graphe simulé.

Pour ces quatre parcours et les tests backend avec OPA local réel déjà démarré :

```powershell
$env:RESILIX_LIVE_OPA = 'true'
.venv\Scripts\python.exe -m pytest tests/test_grc_api.py tests/test_opa_api.py tests/test_opa_client.py tests/test_risk_evaluation.py tests/test_soc_grc_integration.py tests/test_soar_workflow.py -q
Remove-Item Env:RESILIX_LIVE_OPA
```

Les tests ordinaires emploient un transport OPA simulé ; seuls les tests qui
sélectionnent explicitement le client local atteignent réellement OPA.
Un modèle RF synthétique sert aux tests API, sans évaluation des performances ML.
Les résultats et limites sont consignés dans
[`RESILIXAI-127-validation.md`](../evidence/soar/RESILIXAI-127-validation.md).
Le scénario métier figure dans
[`continuity-recovery-scenario.md`](continuity-recovery-scenario.md).

## Architecture finale du Sprint 3

Le workflow final contient 37 noeuds, dont 5 noeuds HTTP.

FastAPI constitue la source de reference pour les incidents,
les statuts et les decisions humaines.

Le processus final comprend :

1. Enregistrement de l'alerte.
2. Evaluation GRC et OPA.
3. Recuperation du contexte BIA.
4. Creation explicite de l'incident dans FastAPI.
5. Transmission vers n8n lorsque l'escalade est requise.
6. Accuse de reception et persistance du statut.
7. Revue humaine individuelle.
8. Lecture de la decision depuis FastAPI.
9. Synchronisation des statuts finaux.
10. Verification de l'accuse de reception final.

Les decisions humaines sont attribuees et horodatees
par le backend.

Le formulaire n8n sert a la confirmation de la revue.
Il ne peut pas fabriquer une decision humaine.

Le noeud Verify Final Status controle la coherence
de la reponse finale du backend.

Les erreurs de synchronisation restent non confirmees.

La reservation transactionnelle de l'envoi limite les
retransmissions lors des rejeux identiques.

Cette reservation ne constitue pas une garantie exactly-once.

Toutes les operations restent fictives.
Aucune activation reelle du PCA/PRA n'est autorisee.

