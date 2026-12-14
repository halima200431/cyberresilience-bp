# RESILIXAI-155/159/160 — Analyse préalable backend/SOAR

Base examinée : branche `feature/soar-integration-sprint3`, commit `157765a`.
L'arbre de travail était propre. Aucun changement des interfaces partagées
n'a précédé cette analyse. Les statuts ci-dessous distinguent disponibilité
technique, proposition contractuelle et décision d'équipe.

## Fonctionnalités réutilisables

| Élément | État et responsabilité |
|---|---|
| FastAPI et authentification | `api/main.py` : Bearer de service partagé uniquement ; aucune identité humaine individuelle |
| SQLite | `api/database.py` : transactions BEGIN IMMEDIATE, alertes/détections idempotentes ; surveillance dans `proactive_routes.py` |
| SOC–GRC | `api/soc_grc.py` : alerte déjà enregistrée, qualification explicite V8.1, évaluation corrélée, projection SOAR stricte |
| Évaluation GRC/OPA | `api/risk_evaluation_schemas.py`, `grc/risk_engine.py`, `api/opa_client.py` ; aucune réimplémentation nécessaire |
| Workflow n8n | 27 nœuds, validation du message, un appel à `/api/v1/grc/incidents/evaluate`, handoffs initiaux/final terminal ; aucune transmission du handoff |
| Contrat incident | Douze champs stricts, simulation et validation humaine obligatoires ; ACK à quatre champs |
| Contrat décision | HumanDecisionRequest : decision approved/rejected, reason, timestamp UTC, simulation ; decider_id exclusivement attribué par le serveur |

Fichiers et dépendances examinés : `api/main.py`, `api/database.py`,
`api/soc_grc.py`, `api/schemas.py`, `api/risk_evaluation_schemas.py`,
`api/proactive_routes.py`, `api/opa_client.py`, `api/grc_schemas.py`,
`docs/contracts/openapi.json`, `integration-contract.md`, `incident.schema.json`,
`soar/workflows/incident-intake.json`, `.env.example` et les tests backend,
SOC–GRC, contrats et SOAR. Aucun fournisseur OIDC, JWT utilisateur ou annuaire
d'utilisateurs authentifiés n'est présent dans le backend examiné.

## Contrats disponibles et limites d'approbation

Les fichiers communs restent explicitement marqués « proposition à valider
collectivement ». Les tests antérieurs attestent leur conformité technique,
pas une approbation collective. Le travail compatible peut implémenter leurs
routes prévues sans changer leurs corps ou remplacer les fonctions existantes :

- POST `/api/v1/incidents` : corps/réponse Incident, 201 création, 200 rejeu
  identique, 409 conflit ; alerte enregistrée et OPA critique corrélé requis.
- GET `/api/v1/incidents/{incident_id}` : Incident strict, sans statut ajouté.
- POST `/api/v1/incidents/{incident_id}/decision` : HumanDecisionRequest puis
  HumanDecision ; réservé à une personne authentifiée et habilitée. Le Bearer
  partagé ne peut pas satisfaire ce prérequis.

Il n'existe ni endpoint ni schéma commun pour les statuts/erreurs n8n,
l'expiration du Wait, la consultation d'une décision ou une preuve d'identité.
`expired` n'est pas une valeur autorisée de HumanDecisionRequest. Ajouter ces
interfaces ou champs sans accord serait une extension contractuelle.

## Modifications backend compatibles proposées

1. Ajouter un module d'orchestration isolé et des tables SQLite additives,
   sans remplacer les tables ou routes SOC/GRC existantes.
2. Implémenter la création/lecture d'incident déjà prévues dans l'OpenAPI.
   Réutiliser l'évaluation SOC–GRC existante pour valider la corrélation et la
   recommandation, puis persister avant tout envoi.
3. Déclencher l'envoi uniquement après cette création explicite et seulement
   si OPA exige la revue de crise. L'évaluation SOC–GRC demeure sans dispatch :
   la consultation n8n ne peut pas déclencher une boucle FastAPI→n8n→FastAPI.
4. Dispatch local désactivé par défaut, activable par configuration explicite.
   Valider l'ACK et corréler les IDs ; persister seulement codes d'erreur
   assainis et dates, jamais URL configurée, token, headers ou réponse brute.
5. Réserver transactionnellement un seul envoi par incident. Aucun réessai
   automatique après résultat ambigu : un timeout peut cacher une réception
   n8n réussie. Le rejeu de création ne renvoie pas le webhook une seconde fois.
   Une livraison exactement une fois exigerait aussi une déduplication n8n.
6. Préparer le stockage de décisions et la route prévue, mais refuser tout
   appel sans principal humain vérifié. Tester la persistance avec identités
   explicitement simulées ; cela ne valide pas l'authentification réelle.

## Décisions soumises à validation avant extension

### Identité individuelle (RESILIXAI-159)

Option A : conserver le refus explicite tant qu'un fournisseur d'identité n'est
pas choisi. Aucun nom libre ou token de service n'est promu en identité humaine.

Option B : raccorder un fournisseur OIDC existant : émetteur, audience, clés,
identifiant stable et rôle de revue à définir avec l'équipe ; le jeton personnel
doit être présenté au backend directement par l'utilisateur. Un callback n8n
avec un compte partagé ne peut pas l'usurper.

Option C : comptes individuels locaux de démonstration, authentifiés séparément,
habilitations et secrets hors Git. Cela introduit une nouvelle architecture,
dont le mode de provisionnement et l'intégration au formulaire doivent être
approuvés. Une identité de compte local n'atteste pas une identité civile.

### Statuts, expiration et consultation (RESILIXAI-160)

Option minimale proposée : une interface de statut n8n authentifiée comme service,
avec ID d'événement de statut idempotent, IDs de corrélation, statut autorisé,
dates UTC et erreur limitée à un code ; aucune identité libre ni URL de formulaire.
L'expiration est un état système, jamais une décision humaine `expired` inventée.
Une route GET de consultation restituerait statut et décision persistés.
Ces routes et schémas ne figurent pas dans les contrats communs et nécessitent
un accord avant leur ajout. Sans accord, stockage interne uniquement et
transmission du handoff laissée bloquée.

### Choix confirmés par l'utilisatrice pendant cette session

- Identité : conserver le refus des décisions jusqu'au choix d'un fournisseur
  d'identité. Aucune nouvelle architecture d'authentification n'est introduite.
- Statuts : implémenter seulement les routes prévues ; le handoff n8n reste bloqué.
  Aucun callback de statut, contrat d'expiration ou GET de décision n'est ajouté.

Le stockage de décisions est donc une primitive interne préparée et testable,
pas une fonctionnalité HTTP autorisant une décision humaine réelle. Les essais
de stockage emploient des identifiants fictifs, sans revendiquer leur vérification.
Une interface déjà proposée dans l'OpenAPI est implémentée sans modifier le
document partagé ; cela ne change pas son statut d'approbation collective.

## Chevauchements à éviter

- Ne pas rendre la route SOC–GRC de l'US 126 productrice d'effets secondaires.
- Ne pas publier automatiquement les scores SOC ni modifier leurs seuils/qualifications.
- Ne pas recalculer risque ou politique dans n8n ; ne pas changer les règles Rego.
- Ne pas ajouter SQLite ou une identité humaine parallèle dans n8n.
- Garder l'ACK comme prise en charge, sans le confondre avec une décision humaine.
- Ne pas ajouter de retour vers un Respond to Webhook après le Wait.

## Validation prévue

Tests ciblés nouveaux, puis une seule régression applicative complète. Les tests
de réseau n8n seront simulés et les identités de tests clairement marquées.
Le workflow réel et l'authentification individuelle devront être recettés
séparément après configuration et, pour les nouvelles interfaces, accord d'équipe.
