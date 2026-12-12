# RESILIX AI — Splunk local pour toute l'équipe

Ce module initialise une **nouvelle instance locale de simulation**. Il ne remplace ni le connecteur FastAPI, ni le pipeline V8.1, ni les dashboards du dépôt. Il ne démarre pas GRC, SOAR ou un dispositif de collecte réseau. Les scores du test sont des résultats synthétiques déjà calculés, pas une nouvelle validation scientifique.

## Prérequis

- Windows PowerShell, Python 3.10+ et Docker Desktop démarré (conteneurs Linux, Compose v2). Internet nécessaire au premier téléchargement de l'image et espace disque/mémoire suffisants (voir les exigences Splunk officielles).
- Cloner/récupérer `main`. Le script utilise les fichiers du dépôt, notamment les deux dashboards et les 20 scores du test HEC 141. Il n'installe pas Python ni les dépendances du reste de la plateforme.
- Lire les conditions Splunk avant d'accepter : https://www.splunk.com/en_us/legal.html . Le script utilise la distribution Enterprise de laboratoire ; disponibilité de HEC et des recherches selon la licence locale. Ne pas basculer arbitrairement en licence Free.
- Ports TCP 8000 (Web), 8088 (HEC HTTPS), 8089 (management HTTPS) libres. **Si tu as déjà une instance Splunk fonctionnelle, garde-la.** Ne lance pas ce script dessus ; il crée un projet Compose indépendant. Arrêter un autre service seulement si tu le souhaites, sans supprimer ses volumes. FastAPI doit écouter sur 8010 ou un autre port libre.

## Démarrage (à la racine du dépôt)

```powershell
git pull --ff-only origin main
# Vérifier Docker Desktop
docker info
# Après lecture et acceptation des conditions Splunk :
powershell -NoProfile -ExecutionPolicy Bypass -File .\splunk\setup.ps1 -AcceptLicense
```

`ExecutionPolicy Bypass` est limité au processus ci-dessus, pas à la machine. Si Python n'est pas dans PATH, utiliser `-Python 'C:\chemin\python.exe'`. Le script Python est aussi utilisable directement : `python splunk/setup_local.py --accept-license`.

Le script génère un mot de passe aléatoire pour `admin` dans `splunk/.env`, lance `splunk/splunk:10.2.11-rhel9` (version de l'instance du projet), crée les volumes persistants du projet `resilix-soc-team`, attend l'API, crée les index `resilix_alerts` et `resilix_ai`, active HEC en HTTPS, crée un token local limité à `resilix_alerts`, et importe les dashboards Classic V8.1 et Studio DDoS via REST. Les ports sont publiés uniquement sur la boucle locale. Les certificats des deux ports HTTPS sont récupérés **depuis le conteneur Docker sélectionné** puis comparés avant l'envoi d'un secret (pas de désactivation globale de la vérification TLS). La configuration HEC du `.env` racine est mise à jour après succès ; les autres réglages sont conservés, sauf `API_PORT` absent ou 8000 qui devient 8010. Si un processus avait déjà chargé l'ancien environnement, le redémarrer. Les valeurs HEC et le mot de passe ne sont pas affichés par le script.

## Recette automatique

Le script transmet les 20 scores déjà versionnés dans `docs/evidence/sprint3/hec141-20261212-180244-eb631c82/scores.jsonl` via le publisher existant, avec un nouveau `run_id=team-smoke-...`, `test_only=true` et `simulation=true`. Il vérifie l'indexation par SPL, pas seulement HTTP 200. Attendu : `SMOKE PASS: 20 indexed, 20 unique IDs, 20 matching timestamps.` puis `SETUP COMPLETE`. Aucun appel à FastAPI ou n8n et aucun incident métier. Un nouvel essai crée un run distinct ; en cas d'échec de transport, inspecter le run affiché avant de relancer. Pas de retransmission automatique.

Ouvrir http://localhost:8000, utilisateur `admin`. Lire localement le mot de passe dans `splunk/.env` avec un éditeur (ne pas le partager ni le copier dans une capture). Dans Search & Reporting > Dashboards, ouvrir `soc_proactive_v81` et sélectionner Tout le temps et le dernier run `team-smoke-...`. Le dashboard DDoS `soc_overview_studio_v2` est aussi importé. Les deux restent dans le contexte Search & Reporting/admin.

Le dashboard DDoS n'affichera des statistiques de trafic qu'après import de `splunk_events.csv` : le dataset et les événements historiques de Hidaya ne sont pas dans Git. Si le dataset CICIDS2017 autorisé est disponible au chemin prévu par `splunk/prepare_splunk_data.py`, exécuter `python splunk/prepare_splunk_data.py` dans l'environnement principal, puis importer `data/processed/splunk_events.csv` via Settings > Add Data > Upload, index `resilix_ai`, source `splunk_events.csv`, sourcetype `cicids2017:flow` (créer ce sourcetype CSV à partir de `splunk/config/props.conf`, utiliser l'extraction CSV et timestamp actuel comme dans ce fichier). Vérifier l'aperçu des champs et éviter les réimports qui dupliqueraient les événements. Les recherches `splunk/searches/` sont disponibles pour exécution manuelle. Le rejeu AIT complet nécessite ses données/artefacts et l'environnement V8.1 gelé, voir `README_REPLAY_146.md`.

## Connexion à la plateforme

La configuration locale du connecteur actuel est injectée dans le `.env` racine : `SPLUNK_ENABLED=true`, URL HTTPS HEC, token, pin SHA-256, index `resilix_alerts`, sourcetype `resilix:alert`. Les scores V8.1 gardent leur sourcetype `resilix:v81:score`. L'API et Streamlit ne sont pas démarrés par ce script. Dans le venv du backend, utiliser votre token API local et les autres paramètres de l'équipe :

```powershell
python -m uvicorn api.main:app --host 127.0.0.1 --port 8010 --env-file .env
```

Adapter le port et l'URL Streamlit si vous avez déjà un port API personnalisé. Ne jamais utiliser 8000 pour FastAPI dans cette configuration.

## Arrêt, reprise et mise à jour

Depuis la racine :

```powershell
docker compose --project-name resilix-soc-team --env-file splunk/.env -f splunk/compose.yaml ps
docker compose --project-name resilix-soc-team --env-file splunk/.env -f splunk/compose.yaml stop
docker compose --project-name resilix-soc-team --env-file splunk/.env -f splunk/compose.yaml start
```

Ne pas utiliser `down -v` : cela détruirait les données et les configurations. Ne pas supprimer `splunk/.env` pendant que les volumes existent. Relancer setup pour vérifier la configuration ; les index, token et dashboards existants sont conservés. Pour réimporter explicitement les versions Git des deux dashboards : `powershell -NoProfile -ExecutionPolicy Bypass -File .\splunk\setup.ps1 -AcceptLicense -UpdateDashboards` (écrase leurs modifications locales). L'option `-SkipSmoke` omet l'indexation de test ; l'installation n'est alors pas complètement recettée. Après une modification de certificat, refaire le setup pour mettre à jour le pin local. En cas de conflit de port, arrêter uniquement le service concerné après vérification ou garder votre ancienne instance. Consulter localement `docker compose --project-name resilix-soc-team --env-file splunk/.env -f splunk/compose.yaml logs --tail 100 splunk` sans publier de secrets.

## Git et limites

Ne jamais committer `.env`, `splunk/.env`, mots de passe, tokens, volumes Docker, données brutes ou export de `docker inspect`/`docker compose config` (ces commandes peuvent révéler des secrets). Le `.gitignore` existant contient `.env` et couvre aussi `splunk/.env`. Ne pas utiliser `git add .`.

Le package est préparé sur le dernier ZIP de `main` disponible et s'appuie sur les API Splunk documentées. Tests unitaires et contrôle statique possibles hors Docker ; démarrage, REST, import Studio et recette HEC doivent être validés sur un PC Windows réel. Aucun résultat de recette Docker n'est revendiqué avant `SMOKE PASS`. Ce déploiement est local et académique, pas une configuration de production.

Références : https://github.com/splunk/docker-splunk/blob/develop/docs/SETUP.md ; https://help.splunk.com/en/splunk-enterprise/rest-api-reference/10.4/input-endpoints/input-endpoint-descriptions ; https://help.splunk.com/en/splunk-enterprise/create-dashboards-and-reports/dashboard-studio/9.4/manage-dashboards/create-a-dashboard-using-rest-api-endpoints .
