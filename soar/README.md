# RESILIX AI — Module SOAR et PCA/PRA

**Responsable :** Ikram Laabouki
**Tickets Jira :** RESILIXAI-55, RESILIXAI-56, RESILIXAI-57, RESILIXAI-58
**Sprint :** Sprint 1
**Branche :** feature/n8n-pca-pra

## 1. Objectif

Ce module a pour objectif d'orchestrer la réception et le traitement des incidents cyber simulés, en s'appuyant sur n8n Community.

Il permettra progressivement de connecter les modules SOC, GRC, BIA et OPA afin de produire des recommandations de continuité et de reprise d'activité nécessitant une validation humaine.

## 2. Environnement technique

| Composant | Version |
|---|---|
| Système d'exploitation | Windows 11 |
| WSL | WSL 2 |
| Docker Engine | 29.9.3 |
| Docker Compose | 5.7.0 |
| n8n Community | 2.49.9 |
| Fuseau horaire | Africa/Casablanca |

## 3. Prérequis

- Docker et Docker Compose installés.
- Moteur Docker opérationnel.
- Port TCP 5678 disponible.
- Connexion Internet pour le téléchargement initial de l'image Docker.

## 4. Installation

Depuis la racine du dépôt :

```powershell
docker compose -f soar/compose.yaml config
docker compose -f soar/compose.yaml pull
docker compose -f soar/compose.yaml up -d
```

L'interface n8n est accessible à l'adresse :

`http://localhost:5678`

Lors du premier démarrage, créer un compte propriétaire local avec un mot de passe fort et unique.

## 5. Architecture Docker

L'installation repose sur un projet Docker Compose isolé.

| Ressource | Identifiant |
|---|---|
| Projet Docker | resilix-soar |
| Conteneur | resilix-soar-n8n-1 |
| Réseau | resilix-soar_default |
| Volume | resilix-soar_n8n_data |
| Port | 127.0.0.1:5678 |
| Image | n8nio/n8n:2.49.9 |

Le volume persistant est monté dans le répertoire `/home/node/.n8n` du conteneur.

La base interne de n8n reste indépendante de la future base métier du backend RESILIX AI.

## 6. Configuration et sécurité

Les mesures suivantes sont appliquées :

- Utilisation d'une version fixe de l'image Docker.
- Limitation de l'accès au poste local via 127.0.0.1.
- Authentification par un compte propriétaire.
- Désactivation de la télémétrie de diagnostic et de la personnalisation.
- Application des permissions du fichier de configuration.
- Conservation des données dans un volume Docker persistant.
- Isolation du projet par Docker Compose.
- Absence de mots de passe ou de secrets dans le fichier compose.yaml.

L'installation est réservée à un environnement académique local et ne constitue pas un déploiement de production.

## 7. Vérification du fonctionnement

```powershell
docker compose -f soar/compose.yaml ps
docker compose -f soar/compose.yaml logs --tail 50 n8n
docker compose -f soar/compose.yaml exec n8n n8n --version
Invoke-RestMethod -Uri "http://localhost:5678/healthz"
```

Le résultat attendu pour le contrôle de disponibilité est :

```text
status
------
ok
```

## 8. Persistance des données

Le test de persistance consiste à supprimer et recréer le conteneur sans supprimer son volume.

```powershell
docker compose -f soar/compose.yaml down
docker volume ls --filter name=resilix-soar
docker compose -f soar/compose.yaml up -d
```

La conservation du volume et l'accès au compte propriétaire existant ont été vérifiés après recréation du conteneur.

La persistance des workflows initial et enrichi a été vérifiée lors des tâches RESILIXAI-56 et RESILIXAI-58.

**Attention :** ne pas utiliser l'option `-v` avec la commande `docker compose down`, car elle supprimerait le volume et les données associées.

## 9. Commandes de gestion

### Démarrer n8n

```powershell
docker compose -f soar/compose.yaml up -d
```

### Arrêter n8n

```powershell
docker compose -f soar/compose.yaml stop
```

### Redémarrer n8n

```powershell
docker compose -f soar/compose.yaml restart
```

### Consulter les logs

```powershell
docker compose -f soar/compose.yaml logs --tail 50 n8n
```

## 10. Validation technique

| Contrôle | Résultat |
|---|---|
| Docker Engine | Réussi |
| Conteneur hello-world | Réussi |
| Validation Docker Compose | Réussi |
| Téléchargement de l'image | Réussi |
| Démarrage de n8n | Réussi |
| Accès à l'interface Web | Réussi |
| Création du compte propriétaire | Réussi |
| Vérification de la version | Réussi |
| Endpoint healthz | Réussi |
| Conservation du volume | Réussi |
| Persistance du compte propriétaire | Réussi |

## 11. Limites et avertissements connus

Le Python Task Runner interne n'est pas disponible dans le conteneur utilisé. Cette limitation n'empêche pas le développement initial des workflows fondés sur les webhooks, les requêtes HTTP, les conditions et JavaScript.

Le mode interne des Task Runners fait également l'objet d'un avertissement de dépréciation. Une configuration externe devra être envisagée avant un éventuel déploiement de production.

Les avertissements de dépréciation ne sont pas assimilés à des erreurs bloquantes.

Toutes les données traitées dans ce module seront fictives ou synthétiques. Aucun système bancaire réel ne sera sollicité.

## 12. Prochaines étapes

- RESILIXAI-56 : configuration du webhook.
- RESILIXAI-57 : préparation d'un événement DDoS simulé.
- RESILIXAI-58 : réception et classification des incidents.
- RESILIXAI-59 : enregistrement et restitution.
- RESILIXAI-60 : validation humaine.

L'intégration finale avec GRC, BIA, OPA et le backend sera réalisée progressivement.

Aucune activation réelle du PCA ou du PRA ne sera effectuée automatiquement.

## 13. Configuration initiale du webhook — RESILIXAI-56 (historique)

### 13.1. Objectif

Mettre en place un point d'entrée HTTP permettant la réception des incidents cyber simulés au format JSON dans n8n.

### 13.2. Configuration du workflow

- Nom : RESILIX AI - Incident Intake
- Version n8n : 2.49.9
- Méthode HTTP : POST
- Chemin : resilix/incident
- Authentification : None, uniquement pour les tests locaux
- Mode de réponse : Using Respond to Webhook Node
- Code de réponse : HTTP 200
- Content-Type : application/json

### 13.3. Architecture

Le workflow initial contient deux nœuds :

1. Webhook : réception de la requête HTTP et des données JSON.
2. Respond to Webhook : transmission d'une confirmation de réception au client HTTP.

### 13.4. URL de réception

URL de test :

`http://localhost:5678/webhook-test/resilix/incident`

URL prévue après publication :

`http://localhost:5678/webhook/resilix/incident`

Le workflow reste volontairement non publié à cette étape.

### 13.5. Procédure de test

Depuis l'éditeur n8n, lancer le workflow complet avec le bouton Execute.

Dans PowerShell, depuis la racine du dépôt :

```powershell
$body = Get-Content "docs/contracts/examples/incident-ddos.json" -Raw -Encoding UTF8

$response = Invoke-WebRequest `
    -Uri "http://localhost:5678/webhook-test/resilix/incident" `
    -Method POST `
    -ContentType "application/json" `
    -Body $body `
    -UseBasicParsing

$response.StatusCode
$response.Content
$response.RawContentLength
```

### 13.6. Réponse HTTP attendue

```json
{
  "status": "received",
  "message": "Incident received successfully",
  "simulation": true,
  "human_approval_required": true
}
```

Cette réponse constitue uniquement une confirmation de réception. Elle ne représente ni une validation du contenu de l'incident ni une approbation humaine effective.

### 13.7. Résultats de validation

| Contrôle | Résultat |
|---|---|
| Réception HTTP POST | Réussi |
| Code HTTP | 200 |
| Taille de la réponse | 113 octets |
| Exécution des deux nœuds | Réussie |
| Réception des champs du contrat SOAR | 12/12 |
| Compatibilité avec l'exemple DDoS | Validée |
| Persistance après recréation du conteneur | Validée |
| Export JSON | Réussi |
| Syntaxe JSON | Valide |
| Importation du workflow | Réussie |

### 13.8. Incident technique rencontré et résolution

Lors du premier test, l'exécution isolée du nœud Webhook a retourné un code HTTP 200 avec un corps de réponse vide.

Le problème a été résolu en lançant le workflow complet depuis l'éditeur avec le bouton Execute.

Les deux nœuds ont ensuite été exécutés correctement et la réponse JSON attendue a été reçue.

## 14. Exportation et portabilité du workflow initial (historique)

Le workflow est disponible dans :

`soar/workflows/incident-intake.json`

Les métadonnées spécifiques à l'instance locale ont été supprimées :

- meta
- versionId
- Identifiant du workflow à la racine du JSON

Les identifiants des nœuds, les connexions et les paramètres fonctionnels sont conservés.

Le fichier peut être importé depuis l'éditeur n8n à l'aide de l'option Import from File.

Un test d'importation dans un workflow temporaire a confirmé la reconstruction des deux nœuds et de leur connexion.

## 15. Preuves de validation — RESILIXAI-56

Les preuves sont disponibles dans le dossier `docs/evidence/soar/`.

| Fichier | Description |
|---|---|
| 03_webhook_execution.png | Exécution réussie des deux nœuds |
| 04_webhook_http_response.png | Réponse HTTP 200 et contenu JSON |
| 05_webhook_received_payload.png | Données de l'incident reçues |
| 06_workflow_persistence.png | Persistance après recréation du conteneur |
| 07_workflow_import.png | Test d'importation du workflow |
| RESILIXAI-56-validation.txt | Résultats des vérifications techniques |

## 16. Limites à la fin de RESILIXAI-56 (historique)

Le webhook est actuellement réservé aux tests locaux en environnement académique.

L'authentification, la validation automatique du schéma JSON, la déduplication des incidents, la classification initiale et la journalisation métier seront implémentées dans les prochaines étapes.

La validation humaine effective reste à mettre en place.

Aucune action PCA/PRA réelle n'est déclenchée par le workflow.

## 17. Plan initial après RESILIXAI-56 (historique)

- RESILIXAI-57 : Préparer et valider un événement JSON simulant un incident DDoS.
- RESILIXAI-58 : Construire le flux de réception et de classification initiale.
- RESILIXAI-59 : Enregistrer ou afficher les résultats du workflow.
- RESILIXAI-60 : Mettre en place un point de validation humaine avant toute action de continuité ou de reprise.

## 18. Reception, validation et classification initiale — RESILIXAI-58

### 18.1. Objectif

Enrichir le workflow de reception des incidents afin de verifier
leur conformite au contrat SOAR v1.0, appliquer une classification
initiale et produire une reponse HTTP structuree.

Le workflow traite uniquement des incidents simules et ne declenche
aucune action automatique de continuite ou de reprise d'activite.

### 18.2. Architecture du workflow

Le workflow RESILIX AI - Incident Intake contient sept noeuds :

| Noeud | Role |
|---|---|
| Webhook | Reception des incidents JSON via HTTP POST |
| Validate Incident | Validation des donnees entrantes |
| Is Incident Valid? | Orientation selon le resultat de validation |
| Classify Incident | Classification initiale selon la severite |
| Respond Accepted | Reponse HTTP 200 pour un incident valide |
| Prepare Rejection | Construction d'une reponse d'erreur |
| Respond Rejected | Reponse HTTP 400 pour un incident invalide |

```mermaid
flowchart TD
    A[Webhook] --> B[Validate Incident]
    B --> C{Is Incident Valid?}
    C -->|True| D[Classify Incident]
    C -->|False| E[Prepare Rejection]
    D --> F[Respond Accepted - HTTP 200]
    E --> G[Respond Rejected - HTTP 400]
```

### 18.3. Contrat de donnees

La validation JavaScript s'appuie sur le contrat SOAR v1.0 :

- Schema : docs/contracts/incident.schema.json
- Exemple : docs/contracts/examples/incident-ddos.json
- Documentation : docs/contracts/soar-contract.md

Les douze champs obligatoires sont :

| Champ | Description |
|---|---|
| schema_version | Version du contrat |
| event_id | Identifiant de l'evenement |
| incident_id | Identifiant de l'incident |
| alert_id | Identifiant de l'alerte |
| risk_id | Identifiant du risque GRC |
| service_id | Identifiant du service bancaire simule |
| attack_type | Type d'attaque |
| severity | Niveau de severite |
| workflow_action | Action demandee |
| timestamp | Horodatage UTC |
| human_approval_required | Approbation humaine obligatoire |
| simulation | Indicateur de simulation |

### 18.4. Regles de validation

Le noeud Validate Incident controle :

- La structure du corps JSON.
- La presence des douze champs obligatoires.
- L'absence de proprietes inconnues.
- Les types et les chaines de caracteres non vides.
- La version du contrat, fixee a 1.0.
- L'appartenance du service au catalogue autorise.
- La severite parmi low, medium, high et critical.
- L'action request_crisis_review uniquement.
- La validite syntaxique et calendaire de l'horodatage UTC.
- La valeur booleenne true pour human_approval_required.
- La valeur booleenne true pour simulation.

Les services autorises sont :

- SVC-PORTAL-DEMO
- SVC-TRANSFER-DEMO
- SVC-REPORTING-DEMO

Un incident invalide est dirige vers la branche de rejet.

### 18.5. Classification initiale

La classification repose exclusivement sur la severite recue.

| Severite | Priorite | Escalade recommandee |
|---|---|---|
| critical | P1 | Oui |
| high | P2 | Oui |
| medium | P3 | Non |
| low | P4 | Non |

La methode de classification est severity_based, version 1.0.

Cette classification constitue un tri initial des incidents.
Elle ne remplace ni l'evaluation du risque GRC, ni l'analyse BIA,
ni les recommandations OPA.

L'indicateur requires_escalation represente une recommandation,
et non une escalation effectivement executee.

### 18.6. Reponses HTTP

Un incident valide retourne HTTP 200 avec notamment :

- status: accepted
- Les identifiants de correlation de l'incident.
- La severite et la priorite.
- requires_escalation.
- Les horodatages de validation et de classification.
- human_approval_required: true
- approval_status: pending
- simulation: true
- automatic_activation: false

Un incident invalide retourne HTTP 400 avec notamment :

- status: rejected
- error_code: INVALID_INCIDENT
- errors : liste des erreurs detectees.
- rejected_at : horodatage du rejet.
- human_approval_required: true
- simulation: true
- automatic_activation: false

Dans une reponse de rejet, simulation et human_approval_required
decrivent les contraintes imposees par le workflow et non les
valeurs initialement recues.

Le statut accepted indique une validation technique de l'incident,
et non une approbation humaine.

### 18.7. Tests fonctionnels

Les tests ont ete executes le 8 decembre 2026 sur n8n Community 2.49.9.

| Test | Scenario | HTTP attendu et obtenu | Resultat |
|---|---|---|---|
| T01 | Critical - P1 | 200 | Reussi |
| T02 | High - P2 | 200 | Reussi |
| T03 | Medium - P3 | 200 | Reussi |
| T04 | Low - P4 | 200 | Reussi |
| T05 | Champ incident_id absent | 400 | Reussi |
| T06 | Service inconnu | 400 | Reussi |
| T07 | Severite invalide | 400 | Reussi |
| T08 | Simulation false | 400 | Reussi |
| T09 | Approbation humaine false | 400 | Reussi |
| T10 | Horodatage invalide | 400 | Reussi |
| T11 | Action non autorisee | 400 | Reussi |
| T12 | Propriete inconnue | 400 | Reussi |

Bilan : 12 tests fonctionnels reussis sur 12.

### 18.8. Exportation et portabilite

Le workflow enrichi remplace la version initiale dans :

soar/workflows/incident-intake.json

Les metadonnees locales meta, versionId et id a la racine
ont ete supprimees.

Les sept noeuds, leurs identifiants, leurs connexions et leurs
parametres fonctionnels ont ete conserves.

La syntaxe JSON a ete validee avec :

```powershell
python -m json.tool soar/workflows/incident-intake.json
```

Le fichier nettoye a ete importe dans un workflow temporaire.

Le chemin du webhook temporaire a ete modifie en
resilix/incident-import-test afin d'eviter les conflits.

| Test de portabilite | Resultat |
|---|---|
| Importation du fichier nettoye | Reussie |
| Incident valide - HTTP 200 / P1 | Reussi |
| Incident invalide - HTTP 400 / SIMULATION_REQUIRED | Reussi |

Le workflow original conserve son chemin resilix/incident.

### 18.9. Persistance Docker

Le conteneur n8n a ete supprime et recree sans supprimer son volume.

```powershell
docker compose -f soar/compose.yaml down
docker volume ls --filter name=resilix-soar
docker compose -f soar/compose.yaml up -d
docker compose -f soar/compose.yaml ps
Invoke-RestMethod -Uri "http://localhost:5678/healthz"
```

Le volume resilix-soar_n8n_data a ete conserve.

Le controle healthz a retourne ok apres initialisation de n8n.

Un incident critique portant l'identifiant EVT-PERSISTENCE-001
a ensuite ete traite avec succes par le workflow original.

Resultat : HTTP 200, priorite P1 et automatic_activation false.

### 18.10. Incidents techniques rencontres et resolutions

Une erreur Invalid JSON in Response Body a ete rencontree lors
de la preparation initiale des reponses dynamiques.

La resolution consiste a construire directement le corps JSON dans
les noeuds Classify Incident et Prepare Rejection, puis a utiliser
First Incoming Item dans les noeuds de reponse HTTP.

Une interruption de connexion a egalement ete observee pendant
l'initialisation du conteneur apres sa recreation.

La consultation des logs et un nouveau controle healthz ont
confirme la disponibilite du serveur sans modification de la
configuration Docker.

### 18.11. Preuves de validation

Les preuves sont disponibles dans docs/evidence/soar/.

| Fichier | Description |
|---|---|
| 08_incident_validation_success.png | Validation de l'incident |
| 09_critical_incident_accepted.png | Classification P1 |
| 10_missing_field_rejected.png | Rejet d'un champ manquant |
| 11_classification_low.png | Classification P4 |
| 12_security_validation_tests.png | Controles de securite |
| 13_complete_classification_workflow.png | Architecture complete |
| 14_classification_workflow_import.png | Importation du workflow |
| 15_classification_workflow_persistence.png | Persistance du workflow |
| RESILIXAI-58-validation.txt | Synthese des resultats de validation |

### 18.12. Limites et securite

Le workflow reste non publie et reserve aux tests locaux.

Les douze scenarios valides ne constituent pas une preuve
d'equivalence exhaustive entre le validateur JavaScript et JSON Schema.

Le controle du service repose actuellement sur une liste statique.

Les fonctionnalites suivantes restent a implementer :

- Authentification du webhook.
- Verification dynamique des identifiants GRC et BIA.
- Deduplication persistante des evenements.
- Enregistrement et journalisation des resultats metier.
- Integration des recommandations OPA.
- Approbation humaine effective et tracable.

Les avertissements concernant le Python Task Runner interne
n'empechent pas l'execution du workflow JavaScript.

Aucune action PCA/PRA reelle n'est executee.

### 18.13. Bilan de validation

| Categorie | Tests reussis |
|---|---|
| Tests fonctionnels positifs | 4/4 |
| Tests fonctionnels negatifs | 8/8 |
| Tests HTTP apres importation | 2/2 |
| Test HTTP apres recreation Docker | 1/1 |
| Total | 15/15 |

## 19. Prochaines etapes

- RESILIXAI-59 : Enregistrer ou afficher le resultat du workflow.
- RESILIXAI-60 : Mettre en place un point de validation humaine.
- Integration progressive avec GRC, BIA, OPA et le backend.


## 20. Conservation et restitution des resultats — RESILIXAI-59

### 20.1. Objectif

Rendre les resultats du traitement des incidents consultables
apres leur execution dans n8n.

La solution utilise l'historique natif des executions, sans
introduire une seconde base de donnees metier.

### 20.2. Choix architectural

Le contrat d'integration commun prevoit que le backend central
soit seul responsable des ecritures metier dans SQLite.

Le backend FastAPI n'etant pas encore disponible a cette etape,
la conservation technique repose sur les executions n8n et
son volume Docker persistant.

Cette solution ne remplace pas la future journalisation metier.

### 20.3. Configuration

| Parametre JSON | Valeur |
|---|---|
| saveDataErrorExecution | all |
| saveDataSuccessExecution | all |
| saveManualExecutions | true |
| saveExecutionProgress | false |

Les executions manuelles sont conservees afin de permettre
la consultation des tests locaux du workflow non publie.

Les sept noeuds, les codes JavaScript et les connexions de
RESILIXAI-58 restent inchanges.

### 20.4. Consultation des resultats

Dans n8n, ouvrir le workflow puis l'onglet Executions.

Pour un incident accepte, consulter la sortie JSON du noeud
Classify Incident.

Pour un incident rejete, consulter la sortie JSON du noeud
Prepare Rejection.

Les informations consultables comprennent :

- Identifiants de correlation pour les incidents acceptes.
- Severite, priorite et classification.
- Statut du traitement.
- Horodatages UTC.
- Motifs de rejet.
- Indicateurs de simulation et de validation humaine.
- Absence d'activation automatique.

Une execution Succeeded dans n8n ne signifie pas
necessairement que l'incident a ete accepte.

Un rejet controle constitue une execution technique reussie.

### 20.5. Tests de validation

| Test | Scenario | Resultat |
|---|---|---|
| T59-01 | Consultation du resultat accepte | Reussi |
| T59-02 | Consultation du resultat rejete | Reussi |
| T59-03 | Historique apres actualisation | Reussi |
| T59-04 | Conservation apres recreation Docker | Confirmee par verification locale |

Les anciennes executions restent consultables sans relancer
le workflow.

Le volume resilix-soar_n8n_data assure la persistance
des donnees internes de n8n.

### 20.6. Exportation du workflow

Fichier : soar/workflows/incident-intake.json

La syntaxe JSON a ete validee.

Les metadonnees locales meta, versionId et id ont ete supprimees.

La comparaison avec la version precedente a confirme que
seule la propriete settings a change.

### 20.7. Preuves essentielles

Dossier : docs/evidence/soar/

| Fichier | Description |
|---|---|
| 16_execution_retention_settings.png | Configuration de conservation |
| 17_accepted_execution_history.png | Resultat accepte |
| 18_rejected_execution_history.png | Resultat rejete |
| 20_execution_history_persistence.png | Persistance Docker |
| RESILIXAI-59-validation.txt | Synthese des validations |

La capture 19_execution_history_after_refresh.png constitue
une preuve complementaire.

### 20.8. Limites

L'historique n8n est soumis aux politiques de retention
et de suppression des executions.

Il ne constitue pas un journal d'audit metier permanent
ou immuable.

Les adaptations suivantes restent necessaires pour
l'integration commune :

- Authentification du webhook.
- Harmonisation du chemin du webhook.
- Harmonisation du format de l'accuse de reception.
- Deduplication persistante.
- Integration des decisions OPA.
- Persistance metier via le backend central.
- Approbation humaine effective et tracable.

Aucune action PCA/PRA reelle n'est executee.

## 21. Prochaine etape

RESILIXAI-60 : Prevoir un point de validation humaine
avant toute action de continuite ou de reprise.

## 22. Validation humaine — RESILIXAI-60

### 22.1. Objectif

Introduire un point de validation humaine obligatoire avant
toute action de continuite ou de reprise d'activite.

Le prototype reste entierement simule.
Aucune activation reelle du PCA/PRA n'est autorisee.

### 22.2. Architecture du workflow

Le workflow contient desormais 14 noeuds.

Branche des incidents acceptes :

- Classify Incident
- Prepare Human Approval
- Respond Accepted
- Wait - Human Approval
- Validate Human Decision
- Route Human Decision

Branches finales :

- Record Approved Decision
- Record Rejected Decision
- Block Invalid Decision

La sortie Fallback du Switch est egalement connectee
au noeud Block Invalid Decision.

La branche de rejet des incidents invalides est conservee.

### 22.3. Formulaire de validation humaine

Le noeud Wait suspend le workflow jusqu'a la soumission
du formulaire ou l'expiration du delai.

Configuration :

| Parametre | Valeur |
|---|---|
| Resume | On Form Submitted |
| Authentication | Basic Auth |
| Form Title | RESILIX AI - Human Approval |
| decision | Dropdown: approved, rejected |
| reason | Textarea obligatoire |
| Limit Wait Time | 5 minutes |

Les deux champs sont obligatoires.

Le delai de cinq minutes est reserve aux demonstrations
et aux tests du prototype.

### 22.4. Authentification et portabilite

Le formulaire est protege par Basic Auth.

Le credential local n'est pas inclus dans le fichier
JSON versionne.

Apres importation :

1. Ouvrir Wait - Human Approval.
2. Conserver Authentication: Basic Auth.
3. Creer ou associer un credential local.
4. Configurer un identifiant et un mot de passe robustes.
5. Enregistrer le workflow sans le publier.

Aucun mot de passe ne doit etre versionne.

L'authentification locale ne constitue pas une verification
individuelle de l'identite du decideur.

Le champ identity_verified reste false.

### 22.5. Validation de la decision

Le noeud Validate Human Decision controle :

- L'etat accepted de l'incident.
- L'identifiant de correlation.
- Le statut initial pending.
- Le caractere obligatoire de la validation humaine.
- Les valeurs approved et rejected.
- La presence d'une justification non vide.
- Le maintien du mode simulation.
- L'absence d'activation automatique.

Une justification composee uniquement d'espaces est refusee.

Les horodatages sont generes en UTC.

### 22.6. Resultats possibles

| Situation | final_status | execution_allowed |
|---|---|---|
| Approbation valide | approved_simulation | false |
| Refus humain | rejected_by_human | false |
| Decision invalide ou absente | blocked | false |
| Expiration du delai | blocked | false |

Les resultats sont consultables dans l'historique n8n.

L'approbation autorise uniquement une revue de crise simulee.
Elle ne declenche aucune action reelle.

### 22.7. Tests fonctionnels et de securite

| Test | Scenario | Resultat |
|---|---|---|
| T60-01 | Mise en attente et acces au formulaire | PASS |
| T60-02 | Approbation humaine | PASS |
| T60-03 | Rejet humain | PASS |
| T60-04 | Justification invalide | PASS |
| T60-05 | Expiration du delai | PASS |
| T60-06 | Protection Basic Auth | PASS |
| T60-07 | Tracabilite des decisions | PASS |

Le test T60-04 couvre le formulaire et la validation
JavaScript independante avec des donnees fictives.

Resultats du controle Basic Auth sur l'acces au formulaire :

- Sans identifiants : HTTP 401.
- Identifiants incorrects : HTTP 401.
- Identifiants corrects : HTTP 200.

La portabilite a ete validee par importation du JSON nettoye,
association du credential et soumission d'une approbation.

Incident de test : INC-60-IMPORT-001.
Resultat : approved_simulation.
Horodatage : 2026-12-08T21:00:30.051Z.

### 22.8. Preuves de validation

Dossier : docs/evidence/soar/

| Fichier | Description |
|---|---|
| 21_human_approval_waiting.png | Attente de validation humaine |
| 22_human_approval_form.png | Formulaire de decision |
| 23_approved_decision_result.png | Approbation simulee |
| 24_rejected_decision_result.png | Refus humain |
| 25_invalid_decision_blocked.png | Blocage apres expiration |
| RESILIXAI-60-validation.txt | Synthese des tests |

### 22.9. Limites et integration future

Le workflow est fonctionnel dans un environnement local
et academique.

Les adaptations suivantes restent necessaires :

- Authentification individuelle du decideur par le backend.
- Gestion des roles et autorisations.
- Production du contrat HumanDecision complet.
- Transmission des decisions au backend FastAPI.
- Persistance metier et audit centralise.
- Deduplication persistante des incidents.
- Integration BIA et GRC/OPA dans le workflow.
- Harmonisation du webhook et de son accuse de reception.

Le champ approval_form_url ajoute a la reponse locale
est reserve aux tests. Il ne fait pas partie du contrat
commun definitif WebhookAck.

Les URL de reprise du workflow ne doivent pas etre partagees
ni exposees dans les preuves versionnees.

L'historique n8n ne constitue pas un journal d'audit immuable.

## 23. Bilan de la User Story RESILIXAI-54

Les six sous-taches sont techniquement realisees :

- RESILIXAI-55 : installation locale de n8n.
- RESILIXAI-56 : reception des alertes par webhook.
- RESILIXAI-57 : preparation du scenario DDoS.
- RESILIXAI-58 : validation et classification initiale.
- RESILIXAI-59 : conservation et consultation des resultats.
- RESILIXAI-60 : point de validation humaine.

La revue collective, la fusion dans main et l'integration
avec les autres modules restent a confirmer.
