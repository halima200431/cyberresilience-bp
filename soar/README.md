# RESILIX AI — Module SOAR et PCA/PRA

**Responsable :** Ikram Laabouki  
**Ticket Jira :** RESILIXAI-55  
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

La persistance des workflows sera vérifiée lors des prochaines étapes de développement.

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