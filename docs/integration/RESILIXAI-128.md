# RESILIXAI-128 — Intégration et recette collective

Base examinée : archive `cyberresilience-bp-main (2).zip`, commit `d89fe8550679b97c49ee399e9a1f73c12468ab9e` (14 décembre 2026). Ce patch est additif sauf remplacement de la page Streamlit initiale, ajout de l'appel d'enregistrement dans `api/main.py` et deux exclusions Git. Aucun changement de modèle, de seuil, de scoring GRC, de workflow original, de contrat SOC/SOAR existant ou de données historiques.

## 1. Périmètre et correspondance avec Jira

| Exigence | Implémentation | Vérification restant sur le PC |
|---|---|---|
| 129 — Initialiser Streamlit, navigation, connexion FastAPI | `app/main.py`, `app/integration.py`; 6 vues, client local authentifié, erreurs explicites | Démarrer l'interface réelle |
| 130 — IA/SOC et indicateurs expérimentaux | RF, alertes, surveillance V8.1 paginés, scores et seuil, comparaison scientifique issue des preuves versionnées | Captures avec services réels |
| 131 — GRC/BIA/OPA | Appel à l'évaluation SOC existante, lecture du snapshot d'incident, contexte et décision réels | Exécuter avec OPA réel |
| 132 — SOAR, escalade, validations humaines | Liste d'incidents, états GET existants, décision via authentification individuelle existante, aucun faux ACK ni approbation | n8n et compte individuel locaux |
| 133 — DDoS et WEB de bout en bout | RF via POST détection sur CSV E0; WEB via rejeu de sorties V8.1, qualification explicite, évaluation puis création d'incident simulé | RF E0 réel et données compatibles; démonstration n8n réelle |
| Autres critères de 128 visibles dans la User Story | Corrélation event_id/alert_id/incident_id/score_id, horodatages, export des réponses API observées, MTTD et simulation métier RTO, guide de recette | Exécution collective et rapport de preuves |

Seuls les intitulés des tickets 129 à 133 ont été visibles dans la capture; les trois derniers sous-tickets ne sont pas attribués artificiellement. Cette livraison couvre les critères fonctionnels visibles, mais ne clôture pas les tickets avant recette sur le poste d'intégration. Pas de Blind Test, ni de collecte live, ni de mesure réelle d'indisponibilité bancaire.

## 2. Nouveaux endpoints additifs (Bearer de service, lecture seule)

- `GET /api/v1/dashboard/detections?limit=100&offset=0` : liste paginée des résultats RF réellement enregistrés, sans variables d'entrée.
- `GET /api/v1/dashboard/incidents?limit=100&offset=0` : incidents de revue de crise persistés; les évaluations sans escalade ne sont pas des incidents SOAR.
- `GET /api/v1/dashboard/incidents/{incident_id}/evaluation` : snapshot GRC/BIA/OPA de l'incident à sa création, 404 si absent.

Les GET existants de surveillance, alertes, contexte risque et statut SOAR sont réutilisés. Aucune écriture SQLite depuis Streamlit. `/openapi.json` généré par FastAPI décrit les trois lectures; le contrat commun statique historique n'est pas remplacé (extension à faire approuver collectivement). Les vues affichent les pages chargées, pas un total fictif. L'évaluation non critique est en mémoire de session; pas de persistance inventée.

## 3. Installation Windows (racine du dépôt)

Extraire le patch uniquement sur le `main` indiqué ou une branche basée dessus; vérifier les différences si des collègues ont modifié `app/main.py` ou `api/main.py`. Sauvegarder le travail local. Ne pas copier les secrets ni écraser les preuves existantes.

Dans le venv backend déjà fonctionnel :

```powershell
python -m pip install streamlit python-dotenv
python -m pytest tests/test_dashboard_integration_128.py -q
```

Sur une nouvelle installation, suivre `docs/backend-api.md`, `models/requirements-rf-e0.txt` et `splunk/README.md`. Le modèle RF E0 versionné a son environnement dédié (voir les versions exactes). Ne pas désérialiser le modèle avec une version scikit-learn différente; conserver le venv backend opérationnel et le venv V8.1 distinct. Le CSV E0 n'est pas dans Git. Préparer `data/processed/test.csv` via la procédure ML E0 si nécessaire; ne pas entraîner de nouveau modèle pour la recette.

### Configuration privée

Conserver le `.env` racine existant. Définir `API_TOKEN` non vide, `SIMULATION_MODE=true`, `API_PORT=8010`, `RESILIX_API_URL=http://127.0.0.1:8010`, `OPA_URL=http://127.0.0.1:8181`. Configurer HEC via `splunk/setup.ps1` uniquement pour une nouvelle instance; garder les tokens et le pin TLS existants si Splunk fonctionne déjà. Pour une revue de crise réelle dans le moteur n8n de simulation, activer explicitement `SOAR_DISPATCH_ENABLED=true`, `N8N_WEBHOOK_URL=http://127.0.0.1:5678/webhook-test/resilix-incident` (ou chemin nominal du workflow local publié), et `N8N_WEBHOOK_TOKEN` identique au credential Header Auth n8n. Ne publier aucun secret ni export d'exécution n8n contenant des headers.

Le backend actuel exige un compte individuel pour une décision humaine. Si aucun compte de démonstration n'est configuré, créer un fichier local uniquement, sans écraser un fichier existant :

```powershell
python -m app.create_reviewer --username reviewer-demo --decider-id DEMO-REVIEWER-01
$env:REVIEWER_ACCOUNTS_PATH = "$PWD\data\reviewers.local.json"
```

Choisir un mot de passe personnel de simulation (12 caractères minimum), saisi masqué. Les comptes de simulation ne certifient pas une identité réelle. Si le groupe dispose déjà de comptes habilités, réutiliser leur configuration. Le jeton de service n'est pas un compte de décideur.

### Démarrage des services (terminaux séparés)

1. Splunk : garder l'instance locale existante (8000/8088/8089) ou suivre `splunk/README.md`. Ne pas réinitialiser ses volumes.
2. OPA : depuis la racine, `opa run --server --addr 127.0.0.1:8181 grc/policies/classification.rego grc/policies/escalation.rego` (ou conteneur OPA déjà configuré selon la doc GRC).
3. n8n : `docker compose -f soar/compose.yaml up -d`. Le workflow versionné cible encore le port 8000. Créer une copie locale adaptée, sans modifier l'original :

```powershell
python -m app.prepare_workflow --port 8010
```

Importer `data/integration128/incident-intake-8010.json` dans n8n en suivant les instructions SOAR; conserver un seul workflow de test actif sur le chemin attendu. Configurer le credential Webhook et tous les nœuds HTTP Request avec le jeton backend local; aucune valeur secrète dans le JSON. Le script adapte les cinq URL HTTP existantes, pas les décisions, le graphe ni les credentials. Vérifier depuis le conteneur n8n que `http://host.docker.internal:8010/health` est joignable (Docker Desktop). Si la topologie ne permet pas cet accès, arrêter la recette SOAR et convenir d'un réseau local isolé avec l'équipe; ne pas exposer l'API HTTP au LAN et ne pas désactiver l'authentification. Les anciens exports/docs peuvent encore mentionner 8000.

4. FastAPI : utiliser une nouvelle base dédiée pour la recette. Conserver les preuves historiques dans leur base actuelle.

```powershell
$env:API_DB_PATH = "$PWD\data\integration128_demo.sqlite3"
$env:SIMULATION_MODE = 'true'
python -m uvicorn api.main:app --host 127.0.0.1 --port 8010 --env-file .env
```

5. Streamlit : nouveau terminal dans le même venv, avec `.env` racine. Si le jeton était seulement une variable du premier terminal, configurer localement le même jeton pour le second, sans l'afficher.

```powershell
python -m streamlit run app/main.py --server.address 127.0.0.1 --server.port 8501
```

Ouvrir http://127.0.0.1:8501. L'interface ne doit jamais être exposée à d'autres machines sans une architecture d'authentification et de TLS adaptée. Le service partagé ne constitue pas une autorisation nominative SOC. Le backend vérifie l'identité locale individuelle uniquement pour la revue de crise.

## 4. Recette des deux parcours, sans édition manuelle des messages JSON

### DDoS (RF E0)

Préparer deux exemples sélectionnés d'un CSV E0 existant (le label sert uniquement à sélectionner les exemples, jamais à l'inférence) :

```powershell
python -m app.prepare_demo rf --source data/processed/test.csv --out data/integration128/rf_examples
```

Dans **Scénarios de recette**, importer `rf_benign.csv`, laisser le contexte DDoS non confirmé, exécuter RF, vérifier la réponse réelle; si BENIGN, aucune alerte. Importer `rf_ddos.csv`, confirmer le contexte DDoS de l'exercice, choisir une gravité SOC (critical pour démontrer le parcours de crise). Lancer RF. Si la prédiction n'est pas ATTACK, consigner le résultat et ne pas la forcer. Le timestamp enregistré est celui de la soumission, pas celui de la capture historique. Ce test sélectionné n'est pas une mesure de performance ni une évaluation indépendante.

Dans **GRC / BIA / OPA**, choisir l'alerte générée, évaluer le risque. Vérifier RISK-001, score inhérent 16, BIA/RTO et réponse OPA. Si l'OPA recommande la revue de crise, écouter le webhook n8n de test puis cliquer sur création de l'incident. Le payload SOAR provient directement du backend. Dans **SOAR et revue humaine**, vérifier la livraison et les statuts, puis soumettre une décision individuelle authentifiée avant échéance; `execution_allowed=false` reste imposé. L'ACK ne prouve pas une approbation. Si la livraison est incertaine, pas de renvoi automatique; inspecter la trace n8n.

### WEB (V8.1)

Dans **Scénarios de recette**, choisir Wheeler ou Wilson. Le logiciel extrait sept fenêtres historiques autour de la première décision V8.1, déjà calculées et versionnées. Ce choix délibérément ciblé facilite une démonstration technique et n'est pas une nouvelle inférence ni une validation scientifique. Utiliser un `run_id` nouveau, transmettre à FastAPI puis, si HEC configuré, confirmer que ce run n'a jamais été indexé et publier le même run dans Splunk. Le publisher existant conserve les identifiants et horodatages. Une réservation locale empêche le renvoi du même run depuis l'interface; elle ne garantit pas la déduplication globale de Splunk. Confirmer les résultats dans Splunk à partir du run ID et de `splunk/searches/17_v81_final_acceptance.spl` (pour cet extrait, 7 fenêtres et le nombre de priorités affiché par Streamlit, pas les 31 114 du replay complet). Un ACK HEC n'est pas une preuve d'indexation.

Alternative, pour réellement recalculer V8.1 sur des fenêtres déjà agrégées : utiliser le venv V8.1 gelé et le CLI existant (sans réentraînement), par exemple les fenêtres synthétiques versionnées :

```powershell
$py = 'D:\RESILIX_AI\proactive_ait_v7\.venv-v7\Scripts\python.exe'
$input = "$PWD\docs\evidence\sprint3\RESILIXAI-144_20261212_174343\synthetic_windows.csv"
New-Item -ItemType Directory -Force data/integration128 | Out-Null
$out = "$PWD\data\integration128\new_scores_$(Get-Date -Format yyyyMMdd_HHmmss).jsonl"
& $py .\ai\proactive_v81\inference_v81.py --input $input --out $out
```

Importer le JSONL dans **Scénarios de recette**, option sortie JSONL. Adapter `$py` au PC. Les fenêtres synthétiques sont une recette d'inférence, pas du nouveau trafic réel. Pour le rejeu historique complet, conserver les scripts `replay_146.py`, `publish_replay_146.py`, `adapt_v81.py`, `publish_api_v81.py` existants et leurs guides. L'interface limite une démonstration importée à 1000 fenêtres.

Dans **SOC et IA**, filtrer le run, choisir Prioritaires et examiner une priorité. Une priorité seule ne produit pas d'incident. Une qualification SOC explicite (simulation) crée l'alerte corrélée; la gravité vient du SOC et non du score. Dans GRC, RISK-011, score 12, puis poursuivre uniquement si OPA recommande la crise. Une gravité high doit rester sans escalade SOAR. Toute décision authentifiée est simulée. Ne pas essayer d'ouvrir un incident sous un autre identifiant pour relancer un dispatch déjà tenté.

## 5. Comparaison et RTO

La page lit le rapport historique V8.1 et la synthèse scientifique V7/V8.1 du dépôt. MTTD apparié 60 s vs 195 s, réduction 69,23 %, couverture 2/2. La référence est une règle hors ligne, pas un benchmark de Splunk live. Les scénarios AIT réutilisés ne valident pas la généralisation. La phase webshell annotée n'est pas une interruption bancaire. Les résultats RF E0 et WEB ne doivent pas être comparés comme une tâche identique.

Le calcul métier prend un RTO du BIA et des hypothèses déclarées de préparation, interruption et durée de récupération. Pour chaque méthode : `preparation = detection + downstream`; `indisponibilite = max(interruption, preparation) + recovery - interruption`. Comparer cette durée hypothétique au RTO BIA. Si la préparation des deux méthodes est terminée avant l'interruption, le temps de reprise simulé est identique. L'exercice n'établit pas une réduction réelle du RTO. Exporter les hypothèses et résultats JSON. Le RTO réel est à évaluer séparément avec une interruption/rétablissement de service de laboratoire mesurés.

## 6. Rapport de recette à remplir (preuve réelle)

| Contrôle | Attendu | Preuve à joindre | Statut poste réel |
|---|---|---|---|
| Streamlit et API | Pages disponibles et valeurs API | Capture vue générale | À exécuter |
| RF BENIGN et DDoS | Résultats réels, pas de prédiction imposée | Réponse RF + alerte si ATTACK | À exécuter |
| WEB | Surveillance stockée, aucune promotion automatique | Capture SOC, run et score_id | À exécuter |
| Splunk | Même run/identifiants et horodatages, aucun doublon | Export SPL et capture | À exécuter |
| GRC/OPA | RISK-001 ou 011, contexte BIA, décision corrélée | Snapshot/API | À exécuter |
| SOAR | Un seul dispatch pour incident, ACK distinct d'une décision | État API et exécution n8n | À exécuter |
| Validation humaine | Compte individuel valide, décision persistée, refus des identifiants invalides | Statut API assaini | À exécuter |
| Non critique | Pas de payload SOAR | Réponse OPA | À exécuter |
| OPA/n8n indisponible | Erreur explicite/état incertain, pas de succès fictif | Codes et statut | À exécuter |
| MTTD/RTO | Indicateurs historiques et simulation clairement étiquetés | Capture et export JSON | À exécuter |
| Corrélation et reproductibilité | IDs, dates originales et dates de traitement distinguées | Export de session et état API | À exécuter |

Exporter les preuves de session depuis la barre latérale (réponses API effectivement reçues, non journal durable complet). Le backend conserve les incidents et décisions; les lectures restent disponibles après redémarrage. Ne jamais publier de données sensibles ou de comptes réels; assainir les identifiants de démonstration avant de partager les preuves. Ne pas committer les fichiers locaux générés sous `data/integration128/`, les secrets ou SQLite. La validation réelle reste distincte des tests avec transports simulés.
