# RESILIX AI — Module SOAR et PCA/PRA

**Responsable :** Ikram Laabouki
**User Stories Jira :** RESILIXAI-54 et RESILIXAI-113
**Tickets Jira :** RESILIXAI-55 a RESILIXAI-60 et RESILIXAI-114 a RESILIXAI-123
**Sprints :** Sprint 1 et Sprint 2
**Branche Sprint 1 :** feature/n8n-pca-pra
**Branche Sprint 2 :** feature/soar-escalation-pca-pra

> **Guide de lecture :**
> Les sections 1 a 23 documentent principalement les travaux historiques du Sprint 1.
> La section 24 decrit la configuration actuelle du workflow apres le Sprint 2.
> En cas de difference, les instructions de la section 24 sont prioritaires.
>
> Ce module est un prototype academique local entierement simule.
> Aucune activation reelle du PCA/PRA n'est autorisee.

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

---

## 24. Workflow d'escalade PCA/PRA - Sprint 2 - RESILIXAI-113

### 24.1. Objectif

Le workflow assure le traitement des incidents cyber simules,
leur enrichissement par les donnees GRC/BIA, la verification
des recommandations OPA et la validation humaine des demandes
de revue de crise PCA/PRA.

Le prototype fonctionne exclusivement en mode simulation.
Aucune action reelle de continuite ou de reprise d'activite
n'est declenchee.

### 24.2. Architecture actuelle

Le workflow RESILIX AI - Incident Intake contient 21 noeuds.

```mermaid
flowchart TD
    A[Webhook] --> B[Validate Incident]
    B --> C{Is Incident Valid?}
    C -->|Non| D[Prepare Rejection]
    D --> E[Respond Rejected]
    C -->|Oui| F[Classify Incident]
    F --> G[Identify Business Service]
    G --> H[Verify Service Context]
    H --> I[Evaluate OPA Policy]
    I --> J[Verify OPA Decision]
    J --> K{Is Escalation Required?}
    K -->|Non| L[No Crisis Escalation]
    L --> M[Respond No Escalation]
    K -->|Oui| N[Prepare Human Approval]
    N --> O[Respond Accepted]
    O --> P[Wait - Human Approval]
    P --> Q[Validate Human Decision]
    Q --> R{Route Human Decision}
    R -->|Approved| S[Record Approved Decision]
    R -->|Rejected| T[Record Rejected Decision]
    R -->|Invalid or expired| U[Block Invalid Decision]
```

### 24.3. Prerequis et demarrage

Composants necessaires :

- Docker et Docker Compose.
- n8n Community 2.49.9.
- Backend FastAPI et environnement Python du projet.
- OPA 1.23.0.
- Catalogue des services, registre des risques et BIA.
- Credentials locaux pour les communications authentifiees.

Demarrer n8n depuis la racine du depot :

```powershell
docker compose -f soar/compose.yaml up -d
```

Pour une premiere creation du conteneur OPA :

```powershell
docker run -d --name resilix-opa -p 127.0.0.1:8181:8181 --mount "type=bind,source=$($PWD.Path)/grc/policies,target=/policies,readonly" openpolicyagent/opa:1.23.0 run --server --addr=0.0.0.0:8181 /policies/classification.rego /policies/escalation.rego /policies/business_priority.rego
```

Si le conteneur existe deja et est arrete :

```powershell
docker start resilix-opa
```

Pour un conteneur local existant créé sans la politique de priorité, le
chargement HTTP suivant prend effet sans redémarrage et dure jusqu'au prochain
arrêt du conteneur. La commande de création ci-dessus inscrit la politique
dans le démarrage du serveur.

```powershell
Invoke-WebRequest -UseBasicParsing -Method Put -ContentType 'text/plain' -InFile 'grc/policies/business_priority.rego' -Uri 'http://127.0.0.1:8181/v1/policies/business_priority.rego'
(Invoke-RestMethod 'http://127.0.0.1:8181/v1/policies').result.id
```

Demarrer le backend selon sa configuration documentee,
avec un modele disponible, une base SQLite et un API_TOKEN
configure localement.

Les tests d'integration SOAR ont utilise un modele Random
Forest synthetique de test. Ils ne constituent pas une
validation des performances du modele ML final.

Verifier les composants :

```powershell
docker ps
Invoke-RestMethod http://127.0.0.1:8010/health
Invoke-RestMethod http://127.0.0.1:8181/health
```

### 24.4. Importation et configuration des credentials

Fichier versionne :

`soar/workflows/incident-intake.json`

Procedure :

1. Ouvrir http://localhost:5678.
2. Creer un nouveau workflow.
3. Importer le fichier JSON depuis le menu de l'editeur.
4. Verifier la presence des 21 noeuds.
5. Configurer les credentials locaux.
6. Enregistrer le workflow sans le publier.

| Noeud | Type de credential | Configuration |
|---|---|---|
| Webhook | Header Auth | X-Webhook-Token |
| Identify Business Service | Bearer Auth | API_TOKEN du backend |
| Evaluate OPA Policy | Bearer Auth | API_TOKEN du backend |
| Wait - Human Approval | Basic Auth | Identifiants locaux du decideur |

Les deux noeuds HTTP Request peuvent utiliser le meme
credential Bearer Auth.

Les secrets doivent etre generes et conserves localement.
Aucun token, mot de passe ou identifiant de credential
propre a une instance ne doit etre versionne.

Pour tester une copie temporaire, utiliser un chemin
de webhook distinct afin de ne pas modifier le workflow
principal.

### 24.5. Webhook et contrat JSON

| Parametre | Valeur |
|---|---|
| HTTP Method | POST |
| Path | resilix-incident |
| Authentication | Header Auth |
| Header | X-Webhook-Token |
| Response Mode | Respond to Webhook |
| Publication | Non publie |

URL de test :

`http://localhost:5678/webhook-test/resilix-incident`

URL nominale apres publication :

`http://localhost:5678/webhook/resilix-incident`

La publication n'est pas necessaire pour les tests locaux.

Contrat d'entree :

`docs/contracts/incident.schema.json`

Exemple de payload :

`docs/contracts/examples/incident-ddos.json`

Les 12 champs obligatoires sont verifies.
Les proprietes inconnues, versions non supportees,
services inconnus et horodatages invalides sont rejetes.

Contraintes obligatoires :

- schema_version = "1.0"
- workflow_action = "request_crisis_review"
- simulation = true
- human_approval_required = true

### 24.6. Integration Backend, GRC, BIA et OPA

Le workflow consulte le backend pour recuperer le contexte
metier associe au risque.

Endpoint GRC/BIA :

`GET /api/v1/grc/risks/{risk_id}/context`

Endpoint d'evaluation OPA :

`POST /api/v1/policies/evaluate`

Dans le laboratoire V3.5, les cinq appels du workflow ciblent
`http://host.docker.internal:8010`. Une requête sans authentification
sur l'API de lecture doit renvoyer HTTP 401 depuis le conteneur n8n.

Les URL doivent etre adaptees si la topologie de
deploiement change.

### Recette locale V3.5

Depuis la racine, ces commandes vérifient les accès et exécutent les cas
d'approbation, de refus, d'expiration et de synchronisation du rapport
sur le graphe exporté avec un backend et des données de test.

```powershell
docker exec resilix-soar-n8n-1 node -e 'fetch("http://host.docker.internal:8010/api/v1/live/overview",{redirect:"manual",signal:AbortSignal.timeout(3000)}).then(r=>{console.log(r.status);if(r.status!==401)process.exitCode=1}).catch(()=>{process.exitCode=1})'
(Invoke-WebRequest -UseBasicParsing http://127.0.0.1:5678/healthz).StatusCode
(Invoke-RestMethod http://127.0.0.1:8181/v1/policies).result.id
$py = 'D:\RESILIX_AI\cyberresilience-bp\.venv\Scripts\python.exe'
& $py -m pytest -q -p no:cacheprovider tests/test_soar_workflow.py -k 'preserve_sprint2 or human_decision or expiration or real_fastapi_status or final_acknowledgement'
```

### Raccordement Studio V3.6

L'export est inactif. Sa branche V3.6 identifie les incidents `SIM-INC-…`
et utilise les routes FastAPI `/api/v1/isolated-soar`. Elle relit la
décision dans le backend après la fenêtre de revue et lui transmet le
compte rendu corrélé. Le formulaire historique n8n reste réservé au
parcours antérieur. La preuve d'approbation préalable, les états et les
comptes rendus Studio sont conservés dans
`data/studio-isolated-simulation/incidents.sqlite3`.

Après autorisation, déployer l'export actualisé sur le webhook existant
`resilix-incident`. Associer au webhook le jeton correspondant au réglage
serveur `RESILIX_ISOLATED_N8N_WEBHOOK_TOKEN` et aux nœuds HTTP le
credential bearer de FastAPI, y compris le nouveau nœud de compte rendu.
Configurer `SIMULATION_MODE=true` et `RESILIX_ISOLATED_INCIDENTS=true`
pour FastAPI et Studio, puis autoriser explicitement la remise isolée
côté FastAPI avec `RESILIX_ISOLATED_SOAR_ENABLED=true` et
`RESILIX_ISOLATED_N8N_WEBHOOK_URL`. Le jeton, l'URL et l'éventuelle clé
API n8n restent côté serveur. La disponibilité du workflow est
vérifiable via le test de connexion avec `RESILIX_N8N_WORKFLOW_ID` et
`RESILIX_N8N_API_KEY` optionnels. Les comptes déjà habilités à la revue
et listés dans `RESILIX_SOAR_ADMIN_ACCOUNTS` peuvent tester la
connexion et suspendre les nouvelles remises. Les changements de
suspension sont journalisés. La durée de cinq minutes et le mode simulé
sont fixes. Aucun canal de notification externe n'est configuré.

La remise exige une qualification et une approbation Studio persistées,
une décision OPA de revue de crise réévaluée et une réservation atomique
unique. Une remise incertaine reste visible, sans renvoi automatique.
Les retours vérifient la corrélation et une décision humaine ou un
statut terminal déjà enregistré. Une préalerte seule ou un lot RF
expérimental ne suffit jamais.

Lors de la recette intégrée autorisée, utiliser trois incidents qualifiés
distincts dans ce dépôt dédié. Dans Studio, ouvrir **SOAR & OPA**, choisir
le dossier et utiliser **Transmettre la simulation approuvée**. Approuver
le premier depuis le dossier et vérifier, après la fenêtre de revue, le
compte rendu simulé corrélé. Refuser le deuxième et vérifier
`rejected_by_human`. Laisser expirer le troisième et vérifier `expired`
ainsi que le rejet d'une décision tardive. Vérifier aussi qu'une preuve
absente, un identifiant divergent ou une préalerte seule bloque la remise.

Le contexte metier comprend notamment :

- Identifiant et nom du service.
- Criticite metier.
- Score et niveau de risque.
- RTO et RPO.
- Solution de contournement.
- Indicateurs de simulation.

Les objectifs de reprise sont hypothetiques.

| Service | Criticite | RTO | RPO |
|---|---|---|---|
| SVC-PORTAL-DEMO | 4/5 | 240 min | 60 min |
| SVC-TRANSFER-DEMO | 5/5 | 60 min | 15 min |
| SVC-REPORTING-DEMO | 2/5 | 1440 min | 480 min |

Le workflow verifie la coherence des identifiants et des
indicateurs de securite avant de poursuivre le traitement.

Une incoherence ou une indisponibilite du contexte
GRC/BIA ou OPA bloque la poursuite du workflow.

### 24.7. Regles d'escalade

L'escalade repose sur la decision OPA version 1.0.0.

| Severite SOC | Classification OPA | Escalade | Recommandation |
|---|---|---|---|
| low | normal | false | continue_monitoring |
| medium | high | false | request_analyst_review |
| high | high | false | request_analyst_review |
| critical | critical | true | request_crisis_review |

La criticite metier et le score de risque enrichissent
la demande de decision humaine. Ils ne remplacent pas
la regle d'escalade OPA.

Les incidents non critiques ne declenchent pas de revue
de crise PCA/PRA.

Leur traitement direct dans n8n constitue un controle
defensif supplementaire. Le flux nominal commun prevoit
que le backend filtre les incidents avant leur envoi.

### 24.8. Validation humaine PCA/PRA

Le formulaire RESILIX AI - Crisis Review presente :

- Les informations de l'incident.
- La severite SOC.
- Le service metier concerne.
- La criticite et le niveau de risque.
- Les objectifs RTO et RPO.
- La solution de contournement.
- La recommandation et la justification OPA.

Le formulaire est protege par Basic Auth.

Le decideur doit selectionner approved ou rejected et
fournir une justification non vide.

Le delai de validation est fixe a cinq minutes pour
les besoins de la demonstration.

Les horodatages de demande, d'expiration, de soumission
et de fin de traitement sont exprimes en UTC.

Une decision absente, invalide ou hors delai ne permet
aucune activation.

L'authentification locale ne garantit pas l'identification
individuelle du decideur : identity_verified reste false.

### 24.9. Accuses de reception HTTP

Les branches Respond Accepted et Respond No Escalation
retournent un accuse de reception HTTP 200 conforme
a la structure WebhookAck :

```json
{
  "event_id": "EVT-001",
  "incident_id": "INC-001",
  "status": "accepted",
  "simulation": true
}
```

Cet accuse confirme la reception et le traitement initial.
Il ne constitue ni une approbation humaine ni une
autorisation d'execution du PCA/PRA.

| Situation | HTTP observe |
|---|---|
| Incident valide | 200 |
| Payload non conforme | 422 |
| Token webhook absent ou invalide | 403 |
| Certaines erreurs de dependance | 500 |

Les erreurs 422 utilisent la structure ErrorResponse
du contrat commun.

La normalisation complete des erreurs techniques et
la gestion des conflits d'idempotence restent a integrer.

### 24.10. Statuts de traitement

| Situation | processing_status | approval_status | final_status |
|---|---|---|---|
| Payload valide | validated | not_requested | - |
| Payload invalide | invalid_payload | not_requested | - |
| Classification initiale | classified | not_requested | - |
| Attente humaine | awaiting_approval | pending | - |
| Decision valide | decision_validated | approved ou rejected | - |
| Approbation | approved_simulation | approved | approved_simulation |
| Refus | rejected_by_human | rejected | rejected_by_human |
| Expiration | expired | expired | expired |
| Decision invalide | blocked | invalid | blocked |
| Absence d'escalade | not_escalated | not_requested | no_crisis_escalation |

Ces statuts sont internes au workflow.
Ils ne modifient pas le contrat externe WebhookAck.

Les resultats finaux maintiennent les contraintes :

- simulation = true
- human_approval_required = true
- execution_allowed = false
- automatic_activation = false

### 24.11. Procedure de test local

Configurer le token webhook dans une variable PowerShell
locale sans l'afficher ni le partager.

```powershell
$secureToken = Read-Host "Webhook token" -AsSecureString
$webhookToken = [System.Net.NetworkCredential]::new("", $secureToken).Password

$incident = Get-Content docs/contracts/examples/incident-ddos.json -Raw -Encoding UTF8 | ConvertFrom-Json
$incident.event_id = "EVT-" + [Guid]::NewGuid().ToString()
$incident.incident_id = "INC-" + [Guid]::NewGuid().ToString()
$incident.timestamp = [DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")
```

Dans n8n, cliquer sur Execute workflow pour activer
temporairement l'ecoute du webhook de test.

```powershell
$result = Invoke-WebRequest `
    -Uri "http://localhost:5678/webhook-test/resilix-incident" `
    -Method POST `
    -Headers @{"X-Webhook-Token" = $webhookToken} `
    -ContentType "application/json" `
    -Body ($incident | ConvertTo-Json -Depth 10) `
    -UseBasicParsing `
    -TimeoutSec 30

$result.StatusCode
$result.Content
```

Pour un incident critique, consulter la sortie du noeud
Prepare Human Approval dans l'editeur n8n afin d'acceder
au formulaire local de validation.

Ne jamais partager les URL de reprise ni les donnees
brutes du noeud Webhook contenant les headers.

Pour tester un incident non critique, utiliser severity
= "high" tout en conservant workflow_action =
"request_crisis_review", conformement au contrat d'entree.

Apres les tests :

```powershell
Remove-Variable webhookToken, secureToken -ErrorAction SilentlyContinue
```

### 24.12. Validation de la reimportation - RESILIXAI-123

Le JSON nettoye a ete importe dans un workflow temporaire
sur la meme instance n8n.

Chemin temporaire : resilix-incident-import-123.

| Test | Scenario | Resultat |
|---|---|---|
| T123-01 | Importation JSON | PASS |
| T123-02 | Configuration des credentials | PASS |
| T123-03 | Incident critique approuve | PASS |
| T123-04 | Incident critique rejete | PASS |
| T123-05 | Expiration du delai | PASS |
| T123-06 | Incident non critique | PASS apres correction du payload |
| T123-07 | Payload invalide | PASS |
| T123-08 | Token invalide | PASS |
| T123-09 | Preservation du workflow principal | PASS apres restauration du JSON |

Les neuf objectifs de test ont ete verifies.

Pour T123-06, un premier payload contenait une valeur
workflow_action non conforme. Le rejet HTTP 422 etait
attendu au regard du contrat. Le test corrige a reussi.

Pour T123-09, un export brut avait remplace le fichier
JSON local. La version nettoyee du commit 5886399 a ete
restauree et son integrite verifiee avec Git.

Les resultats internes des scenarios de rejet humain
et d'expiration ont ete observes, sans releve explicite
du code HTTP correspondant.

La portabilite a ete validee localement sur la meme
instance n8n, pas sur un environnement independant.

### 24.13. Securite et limites actuelles

Configuration actuelle de conservation :

| Parametre | Valeur |
|---|---|
| saveDataErrorExecution | none |
| saveDataSuccessExecution | none |
| saveManualExecutions | false |
| saveExecutionProgress | false |

Cette configuration remplace celle de la section 20.3.

Elle reduit la conservation des donnees d'execution,
mais egalement la tracabilite disponible dans n8n.

Limites restantes :

- Le token webhook peut rester visible dans les donnees
  d'une execution active, notamment pendant le Wait.
- La disparition d'une execution dans l'interface ne
  prouve pas sa suppression physique.
- L'authentification individuelle du decideur et la
  gestion des roles restent a integrer.
- La transmission et la persistance des decisions
  humaines dans le backend restent a implementer.
- L'audit metier centralise reste a implementer.
- La deduplication persistante reste a implementer.
- L'envoi automatique des incidents qualifies depuis
  le backend vers n8n reste a integrer.
- Certaines erreurs techniques retournent HTTP 500.
- Les controles OPA du workflow doivent rester
  synchronises avec la version des politiques.
- Les tests locaux ne constituent pas une validation
  de securite ou de disponibilite en production.

Le prototype ne doit pas etre expose publiquement
ni connecte a un systeme bancaire reel.

### 24.14. Bilan technique de RESILIXAI-113

| Ticket | Realisation |
|---|---|
| RESILIXAI-114 | Finalisation du workflow de reception |
| RESILIXAI-115 | Configuration du webhook authentifie |
| RESILIXAI-116 | Validation du contrat JSON |
| RESILIXAI-117 | Identification du service metier |
| RESILIXAI-118 | Enrichissement GRC/BIA |
| RESILIXAI-119 | Evaluation OPA et escalade conditionnelle |
| RESILIXAI-120 | Demande de validation humaine |
| RESILIXAI-121 | Accuse de reception conforme |
| RESILIXAI-122 | Statuts du cycle de traitement |
| RESILIXAI-123 | Exportation et reimportation du workflow |

Les preuves techniques sont conservees dans :

`docs/evidence/soar/`

Derniere regression automatisee avant la documentation :

- 323 tests reussis.
- 2 tests ignores.
- 27 sous-tests reussis.
- 2 avertissements.

La revue collective et la fusion de la branche Sprint 2
dans main restent a confirmer.

Aucune activation reelle du PCA/PRA n'est autorisee.

### 24.15. Preuves visuelles du Sprint 2

Les captures suivantes completent les preuves techniques
des tickets RESILIXAI-114 a RESILIXAI-123.

| Capture | Description |
|---|---|
| [26 - Architecture finale](../docs/evidence/soar/26_sprint2_complete_workflow.png) | Workflow complet de 21 noeuds |
| [27 - Escalade critique](../docs/evidence/soar/27_critical_incident_escalation.png) | Enrichissement GRC/BIA et decision OPA critique |
| [28 - Formulaire de revue de crise](../docs/evidence/soar/28_crisis_review_form.png) | Contexte metier et validation humaine |
| [29 - Approbation simulee](../docs/evidence/soar/29_approved_simulation.png) | Decision approuvee sans activation reelle |
| [30 - Absence d'escalade](../docs/evidence/soar/30_non_critical_no_escalation.png) | Incident non critique oriente vers une revue analyste |

Ces captures ont ete realisees dans un environnement
academique local, en mode simulation.

Elles illustrent les principaux resultats fonctionnels
sans constituer une validation de securite en production.

Aucun secret ni URL privee de reprise ne doit apparaitre
dans les preuves visuelles.

## 25. Orchestration Sprint 3 — RESILIXAI-127

Le workflow Sprint 2 est adapté dans le même export : ses 21 nœuds sont
conservés et six nœuds de préparation/routage sont ajoutés (27 au total).
Il exploite une réponse FastAPI SOC–GRC/BIA/OPA corrélée, sans calcul du risque
dans n8n, et conserve la validation humaine obligatoire en simulation.

La configuration, les contrats réellement disponibles et les interfaces
manquantes sont décrits dans
[Orchestration Sprint 3](../docs/soar/sprint3-orchestration.md).
Le [scénario de continuité et reprise](../docs/soar/continuity-recovery-scenario.md)
couvre le portail bancaire fictif.
Le [bilan par ticket](../docs/evidence/soar/RESILIXAI-127-validation.md)
distingue tests simulés et intégration réelle.

Les sections précédentes documentent l'état historique du Sprint 2.
Pour le Sprint 3, une alerte qualifiée enregistrée dans FastAPI est désormais
requise. L'attribution humaine vérifiée et la livraison des retours au backend
restent bloquées par les interfaces absentes ; aucun retour n'est envoyé.
Le workflow reste inactif et ne déclenche aucune procédure PCA/PRA réelle.

Le correctif du 14 décembre sépare les handoffs initiaux et finaux : après
`Wait - Human Approval`, le graphe termine sur `Prepare Final Backend Handoff`,
sans cycle ni accès à un `Respond to Webhook`. Les tests structurels et les
limites de validation du runtime réel sont détaillés dans la
[preuve du correctif Wait](../docs/evidence/soar/RESILIXAI-127-wait-graph-fix.md).

### Validation locale consolidée après réimportation dans n8n 2.49.9

L'utilisatrice rapporte l'intégration FastAPI/GRC/OPA réussie et les résultats
PowerShell suivants : webhook critique HTTP 200 avec ACK JSON conforme ; incident
high avec escalation_required=false, recommended_action=request_analyst_review
et soar_payload=null ; payload incomplet HTTP 422, VALIDATION_ERROR et détails
des champs manquants. Les transcriptions brutes ne sont pas fournies.

L'ouverture du formulaire corrigé, l'approbation, le rejet et l'expiration après
cinq minutes sont **confirmés manuellement par l'utilisatrice**. Ces confirmations
ne sont pas présentées comme des sorties PowerShell observées par l'agent.
Les résultats automatisés précédents restent : **73 tests SOAR**, **537 tests
applicatifs réussis, 2 ignorés et 27 sous-tests réussis**. Aucun test n'est relancé
pour cette finalisation documentaire ; aucune capture ou trace manuelle n'est inventée.

Le [bilan des neuf sous-tâches au commit 157765a](../docs/evidence/soar/RESILIXAI-127-validation.md)
laisse explicitement ouverts les critères non satisfaits : dispatch automatique
absent (155), identité individuelle vérifiée absente (159), transmission et
persistance effective des décisions dans FastAPI absentes (160). Les handoffs
restent à not_sent. Le succès du formulaire ne vaut pas clôture de toute l'US.

Le token peut rester visible dans les données d'une exécution active, notamment
pendant le Wait. Les URL de reprise restent privées. La conservation d'historiques
est désactivée dans l'export ; cela réduit la traçabilité disponible sans garantir
l'effacement physique ni un audit immuable. Aucun secret, credential d'instance
ou lien privé ne doit être ajouté aux fichiers à versionner.

### Extension backend compatible — RESILIXAI-155/159/160

Après l'analyse préalable et le choix de conserver les interfaces communes,
FastAPI implémente POST/GET incident, un stockage SQLite additif et un dispatch
local après création, désactivé par défaut. La route SOC–GRC consultée par n8n
reste sans dispatch, et la réservation transactionnelle empêche un second envoi.
Le POST de décision prévu retourne 403 sans identité individuelle vérifiée.

L'utilisatrice a choisi de conserver ce refus et le blocage du handoff plutôt
que d'introduire une architecture d'authentification ou un nouveau callback de
statut. La persistance de fixtures de décisions est testée au niveau interne ;
aucune décision humaine authentifiée ni expiration n8n n'est reçue par FastAPI.
Le workflow et ses 27 nœuds ne sont pas modifiés pour cette extension.

Voir l'[analyse préalable](../docs/soar/backend-integration-analysis.md),
le [fonctionnement et la recette minimale](../docs/soar/backend-soar-integration.md)
et les [preuves backend/SOAR](../docs/evidence/soar/RESILIXAI-155-159-160-backend-validation.md).
Les essais n8n manuels rapportés plus haut précèdent cette extension et ne sont
pas présentés comme sa validation réseau réelle. Aucune publication automatique.

### Recette technique réelle RESILIXAI-155 — 14 décembre 2026

**Réussie, sous réserve de validation collective.** L'utilisatrice rapporte :

- Critique `INC-S3-DISPATCH-4dda1bfc` : HTTP 201 ; accepted/acknowledged,
  error_code=None ; durée 3,479 secondes ; rejeu identique HTTP 200.
  Dispatch automatique vers n8n et formulaire fonctionnel confirmés manuellement.
- High `INC-S3-HIGH-640b8216` : escalation_required=false, soar_payload=null ;
  tentative de création de revue de crise non critique HTTP 422.
- Webhook indisponible, `INC-S3-FAIL-fd3fee56` : HTTP 201 et incident conservé ;
  failed/dispatch_failed, SOAR_HTTP_ERROR ; durée 1,083 seconde ; rejeu HTTP 200.
- Après redémarrage de FastAPI : les deux incidents persistés restent consultables
  et leurs rejeux donnent chacun HTTP 200. Audit final : exactement une réservation
  dispatching par incident, pour le critique et l'incident en échec.

Les observations HTTP/SQLite sont le relevé fourni par l'utilisatrice, distinct
de ses confirmations manuelles. Aucune capture ou preuve brute supplémentaire
n'est inventée. Le [relevé détaillé](../docs/evidence/soar/RESILIXAI-155-159-160-backend-validation.md)
complète désormais les essais antérieurs et le bilan RESILIXAI-127.

La création explicite de l'incident reste nécessaire. Aucune garantie générale
de traitement exactement une fois dans n8n ni reprise automatique après livraison
incertaine n'est revendiquée. RESILIXAI-159 reste non terminé et RESILIXAI-160
partiel : identité vérifiée et transmission des décisions humaines restent bloquées.
Les 600 tests antérieurs sont conservés sans réexécution ; aucun code fonctionnel
n'est modifié. Seul `git diff --check` est exécuté après cette mise à jour.

## 26. Finalisation du Sprint 3 - RESILIXAI-127

### Architecture finale

Le workflow SOAR comporte 37 noeuds, dont 5 noeuds HTTP.

Il integre :
- FastAPI pour la gestion et la persistance des incidents.
- GRC et BIA pour le contexte metier et les objectifs de reprise.
- OPA pour les decisions de classification et d'escalade.
- n8n pour l'orchestration et la revue humaine.
- SQLite pour la persistance des statuts et des decisions.

### Validation humaine

Les incidents critiques necessitant une escalade sont soumis
a une revue humaine.

La decision est enregistree par FastAPI avec une authentification
individuelle du reviewer, une justification, un identifiant
de decideur et un horodatage serveur.

Le formulaire n8n ne constitue pas une preuve d'identite
et ne cree pas lui-meme la decision humaine.

### Synchronisation finale

Les statuts sont transmis au backend.
Le noeud Verify Final Status controle la coherence de
l'accuse de reception final.

Une reponse incoherente ne doit pas etre consideree
comme une synchronisation confirmee.

### Resultats des validations

| Verification | Resultat |
| --- | --- |
| Tests SOAR | 147 reussis |
| Tests applicatifs | 682 reussis |
| Echecs applicatifs | 0 |
| Tests applicatifs ignores | 4 |
| Sous-tests | 27 reussis |
| Approbation humaine | Validee manuellement |
| Rejet humain | Valide manuellement |
| Expiration | Validee manuellement |
| Verify Final Status | Execution reussie confirmee par l'utilisatrice |

Les suites experimentales IA a la racine presentent
10 erreurs de collecte liees aux dependances et imports.

### Garanties et limites

- Prototype academique exclusivement simule.
- simulation=true.
- execution_allowed=false.
- Aucune activation reelle du PCA/PRA.
- Authentification individuelle locale de demonstration.
- Pas de garantie de livraison exactly-once.
- Confidentialite et retention n8n limitees.
- Aucune garantie de suppression physique des traces.

Commit fonctionnel final : 6a80c00.
