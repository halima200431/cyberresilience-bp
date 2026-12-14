# RESILIX BANK - Laboratoire de cyberresilience

## Presentation

RESILIX BANK est une application bancaire fictive du projet
academique RESILIX AI / CyberResilience BP.

Elle fournit un environnement web de reference pour la collecte
des observations HTTP et applicatives et la preparation des
futures experimentations des modeles IA.

Aucune operation bancaire reelle n'est effectuee.

## Architecture

Navigateur local -> Nginx -> Flask/Gunicorn -> SQLite

- Nginx : 127.0.0.1:8080.
- Flask/Gunicorn : port interne 8000, non publie.
- Reseau frontend dedie a Nginx.
- Reseau backend isole.
- Volume SQLite persistant.
- Journaux HTTP et applicatifs JSON.

## Fonctionnalites

- Authentification et deconnexion.
- Tableau de bord bancaire.
- Consultation des comptes et soldes.
- Historique et filtrage des transactions.
- Virements fictifs avec confirmation.
- Recus des virements.
- Protection contre les doubles debits.
- Gestion du profil.
- Assistance et endpoint de sante.

## Prerequis

- Git.
- Python 3.12 recommande.
- Docker Desktop sous Windows.
- Docker Compose.
- Port 8080 disponible.

## Installation et demarrage

Depuis la racine du depot :

    python -c "from demo_lab.scripts.manage import initialize; initialize()"

    docker compose --env-file demo_lab/.env -f demo_lab/docker-compose.yml up -d --build --wait --wait-timeout 100 webapp nginx

Adresse du serveur :

    http://127.0.0.1:8080

Verification de la sante :

    Invoke-RestMethod "http://127.0.0.1:8080/health"

## Comptes de demonstration

Les identifiants fictifs sont generes localement dans :

    demo_lab/runtime/credentials.json

Ne jamais partager ni versionner ce fichier.
L'initialisation conserve les acces existants.

## Gestion du laboratoire

Afficher les services :

    docker compose --env-file demo_lab/.env -f demo_lab/docker-compose.yml ps

Arreter les services :

    docker compose --env-file demo_lab/.env -f demo_lab/docker-compose.yml stop

Redemarrer les services :

    docker compose --env-file demo_lab/.env -f demo_lab/docker-compose.yml up -d --wait webapp nginx

Ne pas supprimer le volume SQLite.
Ne pas utiliser down -v pour un arret normal.

## Journalisation

Les journaux HTTP contiennent notamment :

- Horodatage UTC.
- Identifiant de requete.
- Methode HTTP.
- Chemin normalise.
- Code de reponse.
- Duree en secondes.
- Taille de reponse en octets.
- Metadonnees reseau observees par Nginx.

Les journaux applicatifs contiennent notamment :

- Authentification et deconnexion.
- Consultation des comptes.
- Consultation des transactions.
- Preparation et confirmation des virements.
- Rejeu des confirmations.
- Evenements de profil.
- Erreurs applicatives.

La correlation repose sur request_id.

Les mots de passe, cookies et corps des formulaires
ne sont pas journalises volontairement.

## Exportation des observations

    python -m demo_lab.scripts.observations

Les exports sont conserves localement dans :

    demo_lab/observations/

Chaque export contient :

- http_access.jsonl
- application.jsonl
- diagnostics.log

Les observations brutes sont exclues de Git.

## Tests automatises

    docker compose --env-file demo_lab/.env -f demo_lab/docker-compose.yml --profile validation run --build --rm --no-deps tests

## Validation technique complete

    python -m demo_lab.scripts.validate

Le script attend actuellement la branche
feature/resilix-demo-lab.

Il effectue un virement fictif de 1 MAD et redemarre
les services pour verifier la persistance SQLite.

Ne pas lancer plusieurs validations simultanement.

## Resultats de validation du 13 decembre 2026

- 28 tests automatises reussis.
- 27 requetes HTTP de validation.
- Deux conteneurs healthy.
- 38 observations HTTP.
- 15 evenements applicatifs.
- 11 evenements applicatifs correles.
- Aucun diagnostic d'erreur dans l'export final.
- Coherence des soldes validee.
- Absence de double debit validee.
- Persistance SQLite apres redemarrage validee.
- Absence des secrets connus dans les journaux validee.
- Empreinte SHA256 du modele Random Forest inchangee.
- Code de sortie global : 0.

Le 14 decembre 2026, les 28 tests ont egalement
ete executes avec succes en 90,084 secondes.

Deux ResourceWarning non bloquants concernant la
fermeture de fichiers statiques restent observes.

## Ressources mesurees

- Nginx : 2,422 Mio de RAM.
- Flask/Gunicorn : 51,98 Mio de RAM.
- Total : environ 54,4 Mio de RAM.
- Taille cumulee des images : environ 76,49 Mo.

Ces mesures ponctuelles ne constituent pas
un benchmark de charge.

## Mesures de securite

- Publication du serveur exclusivement sur localhost.
- Isolation du reseau backend.
- Conteneurs non-root.
- Systemes de fichiers en lecture seule.
- Capacites Linux retirees.
- Limitation des ressources.
- Rotation des journaux Docker.
- Hachage des mots de passe.
- Protection CSRF.
- Controle d'acces aux comptes.
- Gestion des sessions.
- Limitation du debit des requetes.
- Transactions SQLite atomiques.
- Secrets locaux exclus de Git.

## Preuves techniques

Les neuf rapports sont disponibles dans :

    docs/evidence/demo_lab/

Ils couvrent l'environnement, la construction Docker,
la sante des services, les tests fonctionnels,
le parcours HTTP, les journaux, la persistance SQLite,
les ressources et la validation finale.

## Limites et prochaines etapes

Ce laboratoire est exclusivement academique et local.
Il ne doit pas etre expose publiquement ni utiliser
de veritables donnees bancaires.

HTTP sur localhost est un choix de laboratoire.

Les integrations Tstat, Suricata, Wazuh, AMiner,
Splunk et les adaptateurs IA restent des travaux distincts.

Les observations HTTP et applicatives ne constituent
pas encore des vecteurs compatibles avec Random Forest E0
et le modele proactif V8.1.

Aucun resultat de performance IA sur le nouveau trafic
n'est revendique a ce stade.

## Projet

RESILIX AI / CyberResilience BP.

Developpement et validation : Halima Badr.
