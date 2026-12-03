
# RESILIX AI - Business Impact Analysis (BIA)

## 1. Objectif

La Business Impact Analysis (BIA) permet d'identifier
les services métier critiques et d'évaluer les
conséquences potentielles de leur interruption.

Elle constitue une base pour la préparation des
stratégies de continuité et de reprise d'activité
(PCA/PRA), ainsi que pour l'orchestration des
incidents dans n8n.

## 2. Périmètre et hypothèses générales

RESILIX AI est un prototype académique réalisé
dans le cadre d'un projet PFS.

Toutes les données métier, les infrastructures,
les dépendances et les valeurs d'impact sont
fictives ou hypothétiques.

Aucune connexion aux infrastructures réelles
de Banque Populaire n'est réalisée.

Les résultats de cette BIA ne constituent pas
une évaluation officielle d'un établissement
bancaire réel.

## 3. Services métier étudiés

| Identifiant | Service | Responsable fictif |
|---|---|---|
| SVC-PORTAL-DEMO | Portail de consultation bancaire | Responsable banque digitale |
| SVC-TRANSFER-DEMO | API de virements simulée | Responsable des opérations bancaires |
| SVC-REPORTING-DEMO | Reporting interne | Responsable du reporting |

Les identifiants doivent être conservés entre
les modules SOC, GRC, FastAPI et n8n.

## 4. Hypothèses relatives aux dépendances

### Portail de consultation bancaire

- Service d'authentification.
- Serveur applicatif.
- Base de données des comptes.
- Infrastructure réseau.

### API de virements simulée

- API Gateway.
- Service d'authentification.
- Système transactionnel.
- Base de données des transactions.
- Infrastructure réseau.

### Reporting interne

- Entrepôt de données.
- Pipeline ETL.
- Serveur de reporting.
- Service d'authentification.

Ces dépendances représentent une architecture
logique fictive et non une infrastructure
bancaire réelle.

## 5. Dimensions d'impact

Chaque service est évalué selon quatre dimensions :

- Impact opérationnel : perturbation des activités.
- Impact financier : pertes et coûts potentiels.
- Impact réputationnel : dégradation de la confiance.
- Impact de conformité : conséquences potentielles
  sur les obligations et engagements applicables.

Les impacts financiers ne sont pas quantifiés
en montants réels, faute de données métier vérifiées.

Les impacts de conformité sont hypothétiques et
ne constituent pas des constats de non-conformité.

## 6. Échelle d'évaluation

| Score | Niveau | Signification |
|---|---|---|
| 1 | Très faible | Conséquences négligeables |
| 2 | Faible | Perturbation limitée et maîtrisable |
| 3 | Modéré | Perturbation significative |
| 4 | Élevé | Perturbation majeure |
| 5 | Critique | Conséquences graves sur une activité essentielle |

## 7. Méthode de calcul de la criticité

La criticité métier est calculée à partir du maximum
des quatre scores d'impact.

C = MAX(I_op, I_fin, I_rep, I_conf)

Cette méthode permet de conserver l'impact le plus
grave sans le masquer par une moyenne.

Il s'agit d'un choix méthodologique pédagogique,
et non d'une formule imposée par une norme ISO.

La criticité métier est distincte de la sévérité SOC,
du score de risque GRC et du score de prédiction IA.

## 8. Résultats de criticité

| Service | Opérationnel | Financier | Réputationnel | Conformité | Criticité |
|---|---:|---:|---:|---:|---:|
| Portail bancaire | 4 | 3 | 4 | 3 | 4 |
| API de virements | 5 | 5 | 4 | 4 | 5 |
| Reporting interne | 2 | 2 | 1 | 2 | 2 |

Les scores individuels sont des hypothèses
qualitatives retenues pour le prototype.

### Justifications

- Le portail bancaire possède une criticité élevée
  en raison de l'importance de l'accès client.
- L'API de virements possède une criticité maximale
  car elle supporte une activité transactionnelle
  essentielle dans le scénario simulé.
- Le reporting interne possède une criticité faible
  car son interruption temporaire est considérée
  comme maîtrisable dans notre scénario.

## 9. Objectifs RTO et RPO

Le Recovery Time Objective (RTO) représente
la durée cible maximale d'interruption.

Le Recovery Point Objective (RPO) représente
la perte maximale de données admissible,
exprimée en durée.

| Service | RTO | RPO |
|---|---|---|
| Portail bancaire | 4 heures | 1 heure |
| API de virements | 1 heure | 15 minutes |
| Reporting interne | 24 heures | 8 heures |

Ces valeurs sont reprises du plan opérationnel
du projet.

Elles sont stockées en minutes sous forme
d'entiers dans grc/bia.csv.

Le champ recovery_objectives_hypothetical
doit être égal à true.

Ces objectifs ne constituent pas des garanties
de rétablissement effectif.

## 10. Justification des objectifs de reprise

### Portail bancaire

RTO : 240 minutes.
RPO : 60 minutes.

L'objectif est de rétablir rapidement l'accès
aux informations bancaires tout en limitant
la perte potentielle de données.

### API de virements simulée

RTO : 60 minutes.
RPO : 15 minutes.

Les objectifs sont plus stricts en raison de
l'importance des opérations transactionnelles.

### Reporting interne

RTO : 1440 minutes.
RPO : 480 minutes.

Les objectifs sont moins stricts car les
traitements non urgents peuvent être différés.

## 11. Solutions temporaires de continuité

### Portail bancaire

Consultation en lecture seule à partir d'une
copie sécurisée des données, si disponible,
avec indication de leur fraîcheur.

### API de virements

Mise en attente sécurisée des demandes simulées.

La reprise doit être précédée de contrôles
d'intégrité et de prévention des doublons.

### Reporting interne

Utilisation des derniers rapports disponibles
et report des traitements non urgents.

Ces solutions sont des stratégies proposées.

Leur faisabilité technique n'est pas encore
démontrée et aucune opération réelle n'est réalisée.

## 12. Exploitation dans n8n et PCA/PRA

Le workflow cible devra :

1. Recevoir un incident qualifié.
2. Identifier le service concerné.
3. Récupérer sa criticité et ses objectifs RTO/RPO.
4. Exploiter la recommandation GRC/OPA.
5. Préparer une recommandation de continuité.
6. Demander une validation humaine.
7. Transmettre la décision au backend.
8. Assurer la traçabilité de la décision.

Aucune activation réelle ou automatique
d'un PCA/PRA n'est autorisée.

## 13. Intégration avec le registre GRC

Le champ service_id constitue la référence commune
entre la BIA et les scénarios de risques GRC.

L'association définitive avec les identifiants
risk_id sera réalisée dans RESILIXAI-53,
en coordination avec le module GRC.

## 14. Limites de l'analyse

- Absence de données bancaires réelles.
- Absence d'entretiens avec des responsables métier.
- Absence d'analyse financière quantitative réelle.
- Dépendances techniques hypothétiques.
- Scores d'impact qualitatifs.
- Absence de mesure réelle des délais de reprise.
- Faisabilité des solutions temporaires non démontrée.
- Validation collective de la méthodologie restante.

## 15. Références internes

- Cahier des charges du projet RESILIX AI.
- Plan opérationnel du projet.
- Story Jira RESILIXAI-47.
- Fichier grc/bia.csv.

## 16. Statut de validation

BIA académique en cours de finalisation.

La cohérence technique des données est contrôlée
par des tests Python.

La validation collective et l'association aux
risques GRC restent nécessaires.
